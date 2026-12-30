import http2 from "node:http2";

export const UUID_V7_REGEX =
  /^[a-f0-9]{8}-[a-f0-9]{4}-7[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

export const SLUG_REGEX = /^[a-z0-9][a-z0-9_.-]{0,63}$/;

export const IVS_MASTER_PATH_REGEX =
  /^\/[0-9a-f]+\/ivs\/v1\/\d+\/[A-Za-z0-9]+\/\d{4}\/\d{1,2}\/\d{1,2}\/\d{1,2}\/\d{1,2}\/[A-Za-z0-9]+\/media\/hls\/master\.m3u8$/;

const IVS_DVR_OR_MASTER_PATH_REGEX =
  /^\/[0-9a-f]+\/ivs\/v1\/\d+\/[A-Za-z0-9]+\/\d{4}\/\d{1,2}\/\d{1,2}\/\d{1,2}\/\d{1,2}\/[A-Za-z0-9]+\/media\/hls\/(?:byte-range-multivariant|master)\.m3u8$/;

export const VOD_RETENTION_SEC = 30 * 86400;
export const EXPIRED_FAST_REJECT_SEC = 31 * 86400;

const KICK_HOME_URL = "https://kick.com/";
const KICK_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
const DEFAULT_COOKIE_TTL_MS = 25 * 60_000;
const PLAYBACK_BODY = JSON.stringify({
  video_player: { player: {} },
  video_session: {},
  user_session: { non_personalised_ads: true },
});

export function normalizeUuidV7(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  return UUID_V7_REGEX.test(trimmed) ? trimmed : null;
}

export function normalizeSlug(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  return SLUG_REGEX.test(trimmed) ? trimmed : null;
}

export function ulidTimestampMs(id) {
  const normalized = normalizeUuidV7(id);
  if (!normalized) return null;
  const hex48 = normalized.replace(/-/g, "").slice(0, 12);
  const ms = Number.parseInt(hex48, 16);
  return Number.isSafeInteger(ms) && ms > 0 ? ms : null;
}

export function computeVodExpirySec(id) {
  const startMs = ulidTimestampMs(id);
  if (startMs === null) return null;
  return Math.floor(startMs / 1000) + VOD_RETENTION_SEC;
}

function parseKickStreamUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.includes("?") || trimmed.includes("#")) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== "stream.kick.com" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    return null;
  }
  return parsed;
}

export function validateMasterUrl(rawUrl) {
  const parsed = parseKickStreamUrl(rawUrl);
  if (!parsed || !IVS_MASTER_PATH_REGEX.test(parsed.pathname)) return null;
  return parsed.toString();
}

export function deriveMasterUrl(dvrUrl) {
  const parsed = parseKickStreamUrl(dvrUrl);
  if (!parsed || !IVS_DVR_OR_MASTER_PATH_REGEX.test(parsed.pathname)) return null;
  parsed.pathname = parsed.pathname.replace(
    /\/(?:byte-range-multivariant|master)\.m3u8$/,
    "/master.m3u8"
  );
  return IVS_MASTER_PATH_REGEX.test(parsed.pathname) ? parsed.toString() : null;
}

export function parseSetCookies(response, nowMs) {
  const raw =
    typeof response?.headers?.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : [];
  const jar = {};
  for (const header of raw) {
    const parts = String(header).split(";").map((p) => p.trim());
    if (!parts.length) continue;
    const eqIdx = parts[0].indexOf("=");
    if (eqIdx <= 0) continue;
    const name = parts[0].slice(0, eqIdx).trim();
    const value = parts[0].slice(eqIdx + 1).trim();
    if (name !== "__cf_bm" && name !== "_cfuvid") continue;

    let expiresAt = nowMs + DEFAULT_COOKIE_TTL_MS;
    let deleted = !value;
    for (const attr of parts.slice(1)) {
      const lower = attr.toLowerCase();
      if (lower.startsWith("max-age=")) {
        const secs = Number(attr.slice(8).trim());
        if (Number.isFinite(secs)) {
          if (secs <= 0) {
            deleted = true;
          } else {
            expiresAt = nowMs + secs * 1000;
          }
        }
      } else if (lower.startsWith("expires=")) {
        const parsed = Date.parse(attr.slice(8).trim());
        if (Number.isFinite(parsed)) {
          if (parsed <= nowMs) {
            deleted = true;
          } else {
            expiresAt = parsed;
          }
        }
      }
    }
    jar[name] = deleted ? { deleted: true } : { value, expiresAt };
  }
  return jar;
}

async function cancelBody(res) {
  try {
    await res?.body?.cancel?.();
  } catch {}
}

const DEFAULT_MAX_H2_RESPONSE_BYTES = 262_144;

/**
 * Minimal fetch-compatible HTTP/2 transport using Node's built-in `node:http2`.
 * Kick/Cloudflare blocks HTTP/1.1 requests carrying a browser User-Agent (Node's
 * default undici fetch uses HTTP/1.1), while genuine ALPN `h2` succeeds.
 */
export function createHttp2Fetch({
  maxResponseBytes = DEFAULT_MAX_H2_RESPONSE_BYTES,
  connectOptions = {},
} = {}) {
  const sessions = new Map(); // origin -> ClientHttp2Session

  function evictSession(origin, session) {
    if (sessions.get(origin) === session) {
      sessions.delete(origin);
    }
  }

  function getSession(origin) {
    const existing = sessions.get(origin);
    if (existing && !existing.closed && !existing.destroyed) {
      return existing;
    }
    const session = http2.connect(origin, connectOptions);
    session.unref();
    session.on("error", () => evictSession(origin, session));
    session.on("goaway", () => evictSession(origin, session));
    session.on("close", () => evictSession(origin, session));
    sessions.set(origin, session);
    return session;
  }

  function openRequest(origin, reqHeaders) {
    let session = getSession(origin);
    try {
      return session.request(reqHeaders);
    } catch {
      evictSession(origin, session);
      try { session.destroy(); } catch {}
      session = getSession(origin);
      return session.request(reqHeaders);
    }
  }

  function fetchH2(url, options = {}) {
    const parsed = new URL(url);
    const origin = parsed.origin;
    const method = (options.method || "GET").toUpperCase();
    const signal = options.signal;
    const bodyBuf =
      options.body == null
        ? null
        : Buffer.isBuffer(options.body)
          ? options.body
          : Buffer.from(String(options.body), "utf8");

    if (signal?.aborted) {
      return Promise.reject(
        signal.reason ?? Object.assign(new Error("The operation was aborted"), { name: "AbortError" })
      );
    }

    const reqHeaders = {
      ":method": method,
      ":path": `${parsed.pathname}${parsed.search}`,
    };
    if (options.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (v === undefined || v === null) continue;
        const lower = k.toLowerCase();
        if (lower === "host" || lower === "connection") continue;
        reqHeaders[lower] = v;
      }
    }
    if (bodyBuf !== null) {
      reqHeaders["content-length"] = bodyBuf.byteLength;
    }

    return new Promise((resolve, reject) => {
      let req;
      try {
        req = openRequest(origin, reqHeaders);
      } catch (err) {
        reject(err);
        return;
      }

      let settled = false;
      let bodySettled = false;
      let bodyResolved = false;
      let bodyError = null;
      const chunks = [];
      let totalBytes = 0;
      let bodyWaiters = null;

      function abortReason() {
        return (
          signal?.reason ??
          Object.assign(new Error("The operation was aborted"), { name: "AbortError" })
        );
      }

      function cleanupAbort() {
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
      }

      function finishBodyError(err) {
        if (bodySettled) return;
        bodySettled = true;
        bodyError = err;
        chunks.length = 0;
        cleanupAbort();
        if (bodyWaiters) {
          const { rejectBody } = bodyWaiters;
          bodyWaiters = null;
          rejectBody(err);
        }
      }

      function finishBodySuccess() {
        if (bodySettled) return;
        bodySettled = true;
        bodyResolved = true;
        cleanupAbort();
        if (bodyWaiters) {
          const { resolveBody } = bodyWaiters;
          bodyWaiters = null;
          resolveBody(Buffer.concat(chunks, totalBytes).toString("utf8"));
        }
      }

      function onAbort() {
        const err = abortReason();
        try {
          req.close(http2.constants.NGHTTP2_CANCEL);
        } catch {
          try { req.destroy(); } catch {}
        }
        if (!settled) {
          settled = true;
          cleanupAbort();
          reject(err);
        } else {
          finishBodyError(err);
        }
      }

      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }

      req.on("data", (chunk) => {
        if (bodySettled) return;
        totalBytes += chunk.byteLength;
        if (totalBytes > maxResponseBytes) {
          const err = Object.assign(new Error("response_too_large"), { code: "response_too_large" });
          try { req.close(http2.constants.NGHTTP2_CANCEL); } catch {}
          finishBodyError(err);
          return;
        }
        chunks.push(chunk);
      });

      req.on("end", finishBodySuccess);

      req.on("error", (err) => {
        if (!settled) {
          settled = true;
          cleanupAbort();
          reject(err);
        } else {
          finishBodyError(err);
        }
      });

      req.on("close", () => {
        cleanupAbort();
        if (!settled) {
          settled = true;
          reject(new Error(`HTTP/2 stream closed before response (rstCode=${req.rstCode})`));
        } else if (!bodySettled) {
          finishBodyError(new Error(`HTTP/2 stream closed prematurely (rstCode=${req.rstCode})`));
        }
      });

      req.on("response", (resHeaders) => {
        if (settled) return;
        settled = true;
        const status = Number(resHeaders[":status"] || 0);
        const setCookieRaw = resHeaders["set-cookie"];
        const setCookies = Array.isArray(setCookieRaw)
          ? setCookieRaw.map(String)
          : setCookieRaw != null
            ? [String(setCookieRaw)]
            : [];

        const readText = () => {
          if (bodyResolved) {
            return Promise.resolve(Buffer.concat(chunks, totalBytes).toString("utf8"));
          }
          if (bodySettled) {
            return Promise.reject(bodyError);
          }
          return new Promise((resolveBody, rejectBody) => {
            bodyWaiters = { resolveBody, rejectBody };
          });
        };

        resolve({
          status,
          ok: status >= 200 && status < 300,
          headers: {
            get(name) {
              const val = resHeaders[String(name).toLowerCase()];
              if (val === undefined) return null;
              return Array.isArray(val) ? val.join(", ") : String(val);
            },
            getSetCookie() {
              return setCookies;
            },
          },
          body: {
            async cancel() {
              if (!bodySettled) {
                bodySettled = true;
                bodyError = new Error("response_cancelled");
                chunks.length = 0;
                cleanupAbort();
                try {
                  req.close(http2.constants.NGHTTP2_CANCEL);
                } catch {}
              }
            },
          },
          text: readText,
          async json() {
            return JSON.parse(await readText());
          },
        });
      });

      if (bodyBuf !== null) {
        req.end(bodyBuf);
      } else {
        req.end();
      }
    });
  }

  fetchH2.close = () => {
    for (const session of sessions.values()) {
      try {
        session.destroy();
      } catch {}
    }
    sessions.clear();
  };

  return fetchH2;
}

export function createSubVodMintClient({
  fetchFn = null,
  logger,
  nowFn = Date.now,
  cookieWarmCooldownMs = 30_000,
  resolveTimeoutMs = 5_000,
  mintTimeoutMs = 5_000,
  breakerThreshold = 3,
  breakerBaseMs = 60_000,
  breakerMaxMs = 15 * 60_000,
} = {}) {
  const ownHttp2Fetch = fetchFn ? null : createHttp2Fetch();
  const transport = fetchFn || ownHttp2Fetch;
  const cookies = new Map();
  let warmPromise = null;
  let lastWarmAttemptMs = 0;
  let cookieGeneration = 0;

  let consecutiveCfErrors = 0;
  let pausedUntilMs = 0;
  let currentPauseMs = 0;
  let halfOpenProbing = false;

  function getBreakerState() {
    if (pausedUntilMs === 0) return "closed";
    if (nowFn() < pausedUntilMs) return "open";
    return "half_open";
  }

  function isOutboundPaused() {
    const state = getBreakerState();
    return state === "open" || (state === "half_open" && halfOpenProbing);
  }

  function acquireOutboundSlot() {
    const state = getBreakerState();
    if (state === "open") return { allowed: false, isProbe: false };
    if (state === "half_open") {
      if (halfOpenProbing) return { allowed: false, isProbe: false };
      halfOpenProbing = true;
      return { allowed: true, isProbe: true };
    }
    return { allowed: true, isProbe: false };
  }

  function recordCfSuccess(isProbe) {
    if (!isProbe && pausedUntilMs > 0) return;
    if (isProbe) halfOpenProbing = false;
    consecutiveCfErrors = 0;
    pausedUntilMs = 0;
    currentPauseMs = 0;
  }

  function recordCfBlock(status, op, isProbe) {
    const now = nowFn();
    if (isProbe) {
      halfOpenProbing = false;
      currentPauseMs = Math.min(breakerMaxMs, Math.max(breakerBaseMs, currentPauseMs * 2));
      pausedUntilMs = now + currentPauseMs;
      logger?.warn(
        { op, status, consecutiveCfErrors, pauseSec: Math.round(currentPauseMs / 1000) },
        "subvod_outbound_paused"
      );
      return;
    }
    // Ignore trailing failures from concurrent in-flight calls that started before the breaker opened.
    if (pausedUntilMs > 0) return;
    consecutiveCfErrors += 1;
    if (consecutiveCfErrors >= breakerThreshold) {
      currentPauseMs =
        currentPauseMs > 0
          ? Math.min(breakerMaxMs, currentPauseMs * 2)
          : breakerBaseMs;
      pausedUntilMs = now + currentPauseMs;
      consecutiveCfErrors = 0;
      logger?.warn(
        {
          op,
          status,
          pauseSec: Math.round(currentPauseMs / 1000),
          pausedUntil: new Date(pausedUntilMs).toISOString(),
        },
        "subvod_outbound_paused"
      );
    }
  }

  function releaseProbeWithoutOutcome(isProbe) {
    if (isProbe) halfOpenProbing = false;
  }

  function getCookieHeader() {
    const now = nowFn();
    const pairs = [];
    for (const [name, entry] of cookies) {
      if (entry.expiresAt <= now) {
        cookies.delete(name);
      } else {
        pairs.push(`${name}=${entry.value}`);
      }
    }
    return pairs.length > 0 ? pairs.join("; ") : null;
  }

  async function warmCookies() {
    const now = nowFn();
    if (warmPromise) return warmPromise;
    // Skip and return false on cooldown so caller does not repeat an identical failing POST.
    if (lastWarmAttemptMs > 0 && now - lastWarmAttemptMs < cookieWarmCooldownMs) {
      return false;
    }
    lastWarmAttemptMs = now;
    warmPromise = (async () => {
      try {
        const res = await transport(KICK_HOME_URL, {
          method: "GET",
          redirect: "follow",
          headers: {
            Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "User-Agent": KICK_USER_AGENT,
          },
          signal: AbortSignal.timeout(resolveTimeoutMs),
        });
        await cancelBody(res);
        const parsed = parseSetCookies(res, nowFn());
        let added = 0;
        for (const [name, entry] of Object.entries(parsed)) {
          if (entry.deleted) {
            cookies.delete(name);
          } else {
            cookies.set(name, entry);
            added += 1;
          }
        }
        if (added > 0) {
          cookieGeneration += 1;
        }
        return added > 0;
      } catch {
        return false;
      } finally {
        warmPromise = null;
      }
    })();
    return warmPromise;
  }

  async function doResolveGet(slug) {
    const headers = {
      Accept: "application/json",
      Origin: "https://kick.com",
      Referer: "https://kick.com/",
      "User-Agent": KICK_USER_AGENT,
    };
    const cookieHeader = getCookieHeader();
    if (cookieHeader) {
      headers.Cookie = cookieHeader;
    }
    return transport(`https://web.kick.com/api/v1/channels/${encodeURIComponent(slug)}/livestream`, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(resolveTimeoutMs),
    });
  }

  async function resolveLiveUlid(slug) {
    const slot = acquireOutboundSlot();
    if (!slot.allowed) {
      return { ok: false, reason: "outbound_paused", retryable: false };
    }
    let res;
    try {
      const genBefore = cookieGeneration;
      res = await doResolveGet(slug);
      if (res.status === 403) {
        await cancelBody(res);
        const warmed = await warmCookies();
        if (warmed || cookieGeneration !== genBefore) {
          res = await doResolveGet(slug);
        }
      }
    } catch (err) {
      releaseProbeWithoutOutcome(slot.isProbe);
      const reason = err?.name === "TimeoutError" ? "resolve_timeout" : "resolve_network";
      return { ok: false, reason, retryable: true };
    }

    if (res.status === 403 || res.status === 429) {
      await cancelBody(res);
      recordCfBlock(res.status, "resolve", slot.isProbe);
      return { ok: false, status: res.status, reason: `resolve_${res.status}`, retryable: false };
    }
    if (res.status === 404) {
      await cancelBody(res);
      recordCfSuccess(slot.isProbe);
      return { ok: false, status: 404, reason: "stream_not_live", retryable: false };
    }
    if (!res.ok) {
      await cancelBody(res);
      releaseProbeWithoutOutcome(slot.isProbe);
      return {
        ok: false,
        status: res.status,
        reason: `resolve_${res.status}`,
        retryable: res.status >= 500,
      };
    }

    recordCfSuccess(slot.isProbe);
    let json;
    try {
      json = await res.json();
    } catch {
      return { ok: false, reason: "resolve_parse_error", retryable: true };
    }

    const livestream = json?.data?.livestream;
    if (!livestream || typeof livestream !== "object") {
      return { ok: false, reason: "stream_not_live", retryable: false };
    }
    const ulid = normalizeUuidV7(livestream.id);
    if (!ulid) {
      return { ok: false, reason: "non_v7_livestream_id", retryable: false };
    }
    return {
      ok: true,
      ulid,
      startTime: typeof livestream.start_time === "string" ? livestream.start_time : null,
      channelId: livestream.channel_id != null ? String(livestream.channel_id) : null,
    };
  }

  async function doMintPost(ulid) {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
      Origin: "https://kick.com",
      Referer: "https://kick.com/",
      "User-Agent": KICK_USER_AGENT,
    };
    const cookieHeader = getCookieHeader();
    if (cookieHeader) {
      headers.Cookie = cookieHeader;
    }
    return transport(`https://web.kick.com/api/v1/stream/${encodeURIComponent(ulid)}/playback`, {
      method: "POST",
      headers,
      body: PLAYBACK_BODY,
      signal: AbortSignal.timeout(mintTimeoutMs),
    });
  }

  async function mintPlayback(ulid) {
    const slot = acquireOutboundSlot();
    if (!slot.allowed) {
      return { ok: false, reason: "outbound_paused", retryable: false };
    }
    let res;
    try {
      const genBefore = cookieGeneration;
      res = await doMintPost(ulid);
      if (res.status === 400 || res.status === 403) {
        await cancelBody(res);
        const warmed = await warmCookies();
        if (warmed || cookieGeneration !== genBefore) {
          res = await doMintPost(ulid);
        }
      }
    } catch (err) {
      releaseProbeWithoutOutcome(slot.isProbe);
      const reason = err?.name === "TimeoutError" ? "mint_timeout" : "mint_network";
      return { ok: false, reason, retryable: true };
    }

    if (res.status === 403 || res.status === 429) {
      await cancelBody(res);
      recordCfBlock(res.status, "mint", slot.isProbe);
      return { ok: false, status: res.status, reason: `mint_${res.status}`, retryable: false };
    }
    if (res.status === 400) {
      await cancelBody(res);
      releaseProbeWithoutOutcome(slot.isProbe);
      return { ok: false, status: 400, reason: "mint_400", retryable: true };
    }
    if (!res.ok) {
      await cancelBody(res);
      releaseProbeWithoutOutcome(slot.isProbe);
      return {
        ok: false,
        status: res.status,
        reason: `mint_${res.status}`,
        retryable: res.status >= 500,
      };
    }

    recordCfSuccess(slot.isProbe);
    let json;
    try {
      json = await res.json();
    } catch {
      return { ok: false, reason: "mint_parse_error", retryable: true };
    }

    // Read playback_url.dvr ONLY; live playback_url.vod is a ~1h signed manifest and must never be persisted.
    const dvr =
      json?.playback_url?.dvr ??
      json?.data?.playback_url?.dvr ??
      null;
    if (typeof dvr !== "string" || !dvr.trim()) {
      return { ok: false, reason: "empty_dvr", retryable: true };
    }

    const masterUrl = deriveMasterUrl(dvr);
    if (!masterUrl) {
      return { ok: false, reason: "invalid_dvr", retryable: false };
    }
    return { ok: true, masterUrl };
  }

  function getOutboundStatus() {
    return {
      breakerState: getBreakerState(),
      pausedUntil: pausedUntilMs > nowFn() ? new Date(pausedUntilMs).toISOString() : null,
      consecutiveFailures: consecutiveCfErrors,
    };
  }

  function close() {
    ownHttp2Fetch?.close();
  }

  return {
    resolveLiveUlid,
    mintPlayback,
    warmCookies,
    isOutboundPaused,
    getOutboundStatus,
    close,
  };
}
