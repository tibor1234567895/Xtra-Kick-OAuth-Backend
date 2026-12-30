import {
  VOD_RETENTION_SEC,
  computeVodExpirySec,
  normalizeSlug,
  normalizeUuidV7,
  validateMasterUrl,
} from "./subvod-mint.js";

function lruSet(map, key, value, maxSize) {
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    map.delete(oldest);
  }
}

async function cancelBody(res) {
  try {
    await res?.body?.cancel?.();
  } catch {}
}

async function readBoundedText(response, maxBytes) {
  const contentLength = Number(response.headers?.get?.("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await cancelBody(response);
    throw Object.assign(new Error("response_too_large"), { code: "response_too_large" });
  }
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw Object.assign(new Error("response_too_large"), { code: "response_too_large" });
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw Object.assign(new Error("response_too_large"), { code: "response_too_large" });
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock?.();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

export function createSubVodFallback({
  baseUrl = "",
  fetchFn = globalThis.fetch,
  budgetPerMin = 30,
  timeoutMs = 1_500,
  maxBytes = 65_536,
  negativeTtlMs = 10 * 60_000,
  maxCacheEntries = 10_000,
  breakerThreshold = 3,
  breakerBaseMs = 60_000,
  breakerMaxMs = 15 * 60_000,
  logger,
  nowFn = Date.now,
} = {}) {
  const normalizedBaseUrl = typeof baseUrl === "string" ? baseUrl.trim().replace(/\/+$/, "") : "";
  let enabled = normalizedBaseUrl.length > 0;

  const negativeCache = new Map(); // ulid -> expiresAtMs
  const expiredCache = new Map(); // ulid -> true
  const inFlight = new Map(); // ulid -> Promise

  let tokens = budgetPerMin;
  let lastRefillMs = nowFn();

  let consecutiveErrors = 0;
  let breakerUntilMs = 0;
  let currentBreakerMs = 0;
  let halfOpenProbing = false;

  const counters = {
    hit: 0,
    miss: 0,
    expired: 0,
    error: 0,
    invalidPayload: 0,
    breakerOpen: 0,
    budgetExhausted: 0,
  };

  function consumeBudget() {
    const now = nowFn();
    const elapsed = Math.max(0, now - lastRefillMs);
    lastRefillMs = now;
    tokens = Math.min(budgetPerMin, tokens + (elapsed / 60_000) * budgetPerMin);
    if (tokens < 1) return false;
    tokens -= 1;
    return true;
  }

  function getBreakerState() {
    if (breakerUntilMs === 0) return "closed";
    if (nowFn() < breakerUntilMs) return "open";
    return "half_open";
  }

  function recordSuccess(isProbe = false) {
    if (!isProbe && breakerUntilMs > 0) return;
    if (isProbe) halfOpenProbing = false;
    consecutiveErrors = 0;
    breakerUntilMs = 0;
    currentBreakerMs = 0;
  }

  function recordError(reason, isProbe = false) {
    counters.error += 1;
    const now = nowFn();
    if (isProbe) {
      halfOpenProbing = false;
      currentBreakerMs = Math.min(breakerMaxMs, Math.max(breakerBaseMs, currentBreakerMs * 2));
      breakerUntilMs = now + currentBreakerMs;
      consecutiveErrors = 0;
    } else if (breakerUntilMs === 0) {
      consecutiveErrors += 1;
      if (consecutiveErrors >= breakerThreshold) {
        currentBreakerMs = breakerBaseMs;
        breakerUntilMs = now + currentBreakerMs;
        consecutiveErrors = 0;
      }
    }
    logger?.warn(
      {
        reason,
        consecutiveErrors,
        breakerState: getBreakerState(),
      },
      "subvod_fallback_error"
    );
  }

  function setEnabled(next) {
    if (!normalizedBaseUrl) {
      enabled = false;
      return false;
    }
    enabled = Boolean(next);
    return enabled;
  }

  function isEnabled() {
    return enabled && normalizedBaseUrl.length > 0;
  }

  async function lookup(ulid) {
    if (!isEnabled()) {
      return { status: "disabled" };
    }

    if (expiredCache.has(ulid)) {
      return { status: "expired" };
    }

    const negUntil = negativeCache.get(ulid);
    if (negUntil !== undefined) {
      if (nowFn() < negUntil) {
        return { status: "miss", cached: true };
      }
      negativeCache.delete(ulid);
    }

    if (inFlight.has(ulid)) {
      return inFlight.get(ulid);
    }

    const bState = getBreakerState();
    if (bState === "open" || (bState === "half_open" && halfOpenProbing)) {
      counters.breakerOpen += 1;
      return { status: "breaker_open" };
    }

    if (!consumeBudget()) {
      counters.budgetExhausted += 1;
      return { status: "budget_exhausted" };
    }

    const isProbe = bState === "half_open";
    if (isProbe) {
      halfOpenProbing = true;
    }

    const promise = (async () => {
      try {
        // Disallow 3xx redirects so a compromised/misconfigured fallback cannot SSRF into internal/HTTP hosts.
        const res = await fetchFn(`${normalizedBaseUrl}/rid/${encodeURIComponent(ulid)}`, {
          method: "GET",
          redirect: "error",
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(timeoutMs),
        });

        if (res.status === 404 || res.status === 422) {
          await cancelBody(res);
          recordSuccess(isProbe);
          counters.miss += 1;
          lruSet(negativeCache, ulid, nowFn() + negativeTtlMs, maxCacheEntries);
          return { status: "miss" };
        }

        if (res.status === 410) {
          await cancelBody(res);
          recordSuccess(isProbe);
          counters.expired += 1;
          lruSet(expiredCache, ulid, true, maxCacheEntries);
          return { status: "expired" };
        }

        if (res.status === 429 || res.status >= 500 || !res.ok) {
          await cancelBody(res);
          recordError(`http_${res.status}`, isProbe);
          return { status: "error" };
        }

        const text = await readBoundedText(res, maxBytes);
        let data;
        try {
          data = JSON.parse(text);
        } catch {
          counters.invalidPayload += 1;
          logger?.warn({ ulid, reason: "invalid_json" }, "invalid_fallback_payload");
          recordError("invalid_json", isProbe);
          return { status: "invalid" };
        }

        const validUrl = validateMasterUrl(data?.url);
        const rawExpiresAt = Number(data?.expires_at);
        const startedAtMs = typeof data?.started_at === "string" ? Date.parse(data.started_at) : NaN;
        const ulidMismatch = data?.ulid != null && normalizeUuidV7(data.ulid) !== ulid;
        const ulidExpiry = computeVodExpirySec(ulid);
        const nowSec = Math.floor(nowFn() / 1000);
        const maxExpiresAt = Number.isFinite(startedAtMs)
          ? Math.floor(startedAtMs / 1000) + VOD_RETENTION_SEC
          : NaN;

        if (
          !validUrl ||
          !Number.isInteger(rawExpiresAt) ||
          !Number.isFinite(startedAtMs) ||
          ulidMismatch ||
          ulidExpiry === null
        ) {
          counters.invalidPayload += 1;
          logger?.warn({ ulid, reason: "validation_failed" }, "invalid_fallback_payload");
          recordError("validation_failed", isProbe);
          return { status: "invalid" };
        }

        // Clamp to both started_at + 30d and UUIDv7 timestamp + 30d.
        const clampedExpiry = Math.min(rawExpiresAt, maxExpiresAt, ulidExpiry);
        if (clampedExpiry <= nowSec) {
          recordSuccess(isProbe);
          counters.expired += 1;
          lruSet(expiredCache, ulid, true, maxCacheEntries);
          return { status: "expired" };
        }

        recordSuccess(isProbe);
        counters.hit += 1;
        return {
          status: "hit",
          url: validUrl,
          expiresAt: clampedExpiry,
          startedAt: new Date(startedAtMs).toISOString(),
          slug: normalizeSlug(data?.channel_slug),
        };
      } catch (err) {
        if (err?.code === "response_too_large") {
          counters.invalidPayload += 1;
          logger?.warn({ ulid, reason: "response_too_large" }, "invalid_fallback_payload");
          recordError("response_too_large", isProbe);
          return { status: "invalid" };
        }
        recordError(err?.name === "TimeoutError" ? "timeout" : "network", isProbe);
        return { status: "error" };
      } finally {
        inFlight.delete(ulid);
      }
    })();

    inFlight.set(ulid, promise);
    return promise;
  }

  function stats() {
    return {
      configured: normalizedBaseUrl.length > 0,
      enabled: isEnabled(),
      breakerState: getBreakerState(),
      breakerUntil: breakerUntilMs > nowFn() ? new Date(breakerUntilMs).toISOString() : null,
      negativeCacheSize: negativeCache.size,
      expiredCacheSize: expiredCache.size,
      counters: { ...counters },
    };
  }

  return {
    lookup,
    setEnabled,
    isEnabled,
    stats,
  };
}
