import {
  EXPIRED_FAST_REJECT_SEC,
  computeVodExpirySec,
  normalizeSlug,
  normalizeUuidV7,
  ulidTimestampMs,
} from "./subvod-mint.js";

const DEFAULT_RETRY_DELAYS_MS = [5_000, 20_000, 60_000, 180_000];
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const PENDING_ULID_MAX_AGE_MS = 10 * 60_000;
const MAX_RECENT_FAILURES = 20;
const MAX_EXPIRED_CACHE = 10_000;

function lruAdd(map, key, maxSize) {
  if (map.has(key)) map.delete(key);
  map.set(key, true);
  while (map.size > maxSize) {
    map.delete(map.keys().next().value);
  }
}

export function createSubVodCapture({
  config,
  store,
  mintClient,
  fallback = null,
  fcmStore = null,
  pollerEnabled = false,
  logger,
  nowFn = Date.now,
  retryDelaysMs = DEFAULT_RETRY_DELAYS_MS,
} = {}) {
  const captureEnabled = Boolean(config?.captureEnabled);
  const concurrency = config?.captureConcurrency ?? 4;
  const budgetPerMin = config?.captureBudgetPerMin ?? 60;
  const slugCooldownMs = (config?.slugCooldownSec ?? 60) * 1000;
  const queueMax = config?.queueMax ?? 100;
  const reportDistinctSlugsPerHour = config?.reportDistinctSlugsPerHour ?? 120;

  let closed = false;
  const queue = [];
  // Isolate untrusted client reports from trusted webhook/poller/manual triggers so a hostile
  // client cannot suppress legitimate captures for any channel via cooldown or in-flight locks.
  const trustedQueuedSlugs = new Set();
  const clientQueuedSlugs = new Set();
  const trustedInFlightSlugs = new Set();
  const clientInFlightSlugs = new Set();
  const trustedSlugCooldownUntil = new Map();
  const clientSlugCooldownUntil = new Map();

  const reportHourSlugs = new Map(); // slug -> firstSeenMs
  const pendingUlids = new Map(); // ulid -> startedMs
  const expiredUlids = new Map(); // ulid -> true (bridges day 30..31 expiry gap)
  const retryTimers = new Set();
  let activeWorkers = 0;

  let budgetTokens = budgetPerMin;
  let budgetTimer = null;
  let lastBudgetRefillMs = nowFn();

  let consecutiveCaptureFailures = 0;
  let degradedLoggedUntilMs = 0;

  const captures = {
    ok: 0,
    failedByReason: Object.create(null),
    bySource: Object.create(null),
  };

  const triggers = {
    accepted: 0,
    deduped: 0,
    missingSlug: 0,
    invalidSlug: 0,
    invalidUlid: 0,
    staleClientUlid: 0,
    droppedQueueFull: 0,
    budgetWaits: 0,
    reportHourCap: 0,
    outboundPaused: 0,
  };

  const recentFailures = [];

  function refillBudget() {
    const now = nowFn();
    const elapsed = Math.max(0, now - lastBudgetRefillMs);
    lastBudgetRefillMs = now;
    budgetTokens = Math.min(budgetPerMin, budgetTokens + (elapsed / 60_000) * budgetPerMin);
  }

  function pruneReportHourSlugs(now) {
    for (const [slug, ts] of reportHourSlugs) {
      if (now - ts < HOUR_MS) break;
      reportHourSlugs.delete(slug);
    }
  }

  function pruneCooldownMap(map, now) {
    if (map.size <= 500) return;
    for (const [key, until] of map) {
      if (until <= now) map.delete(key);
    }
    while (map.size > 5_000) {
      map.delete(map.keys().next().value);
    }
  }

  function isPendingUlid(ulid) {
    const startedMs = pendingUlids.get(ulid);
    if (startedMs === undefined) return false;
    if (nowFn() - startedMs > PENDING_ULID_MAX_AGE_MS) {
      pendingUlids.delete(ulid);
      return false;
    }
    return true;
  }

  function recordFailure(reason, job) {
    captures.failedByReason[reason] = (captures.failedByReason[reason] || 0) + 1;
    recentFailures.push({
      at: new Date(nowFn()).toISOString(),
      reason,
      source: job.source,
      slug: job.slug,
    });
    if (recentFailures.length > MAX_RECENT_FAILURES) {
      recentFailures.shift();
    }
    // Untrusted client reports must not poison server-health failure alerts.
    if (job.source !== "client") {
      consecutiveCaptureFailures += 1;
      if (consecutiveCaptureFailures >= 10 && nowFn() >= degradedLoggedUntilMs) {
        degradedLoggedUntilMs = nowFn() + 15 * 60_000;
        logger?.error(
          { consecutiveCaptureFailures, lastReason: reason },
          "subvod_capture_degraded"
        );
      }
    }
    logger?.warn(
      { reason, source: job.source, slug: job.slug, ulid: job.ulid ?? null },
      "subvod_capture_failed"
    );
  }

  function enqueue(event) {
    if (closed || !captureEnabled) return;
    const source = event?.source || "unknown";
    const isClient = source === "client";
    const rawSlug = event?.slug;
    if (typeof rawSlug !== "string" || !rawSlug.trim()) {
      triggers.missingSlug += 1;
      return;
    }
    const slug = normalizeSlug(rawSlug);
    if (!slug) {
      triggers.invalidSlug += 1;
      return;
    }

    const now = nowFn();
    let ulid = null;
    if (event?.ulid !== undefined && event?.ulid !== null && event?.ulid !== "") {
      ulid = normalizeUuidV7(event.ulid);
      if (!ulid) {
        triggers.invalidUlid += 1;
        return;
      }
      if (isClient) {
        const tsMs = ulidTimestampMs(ulid);
        if (tsMs === null || now - tsMs > DAY_MS || tsMs - now > HOUR_MS) {
          triggers.staleClientUlid += 1;
          return;
        }
      }
    }

    if (ulid && store.has(ulid)) {
      triggers.deduped += 1;
      logger?.debug({ slug, source, ulid, reason: "already_stored" }, "subvod_trigger_deduped");
      return;
    }

    const cooldownMap = isClient ? clientSlugCooldownUntil : trustedSlugCooldownUntil;
    const ownInFlight = isClient ? clientInFlightSlugs : trustedInFlightSlugs;
    const ownQueued = isClient ? clientQueuedSlugs : trustedQueuedSlugs;
    pruneCooldownMap(cooldownMap, now);

    // Client reports defer to trusted in-flight/cooldown; trusted events NEVER defer to client locks.
    if (ownInFlight.has(slug) || (isClient && trustedInFlightSlugs.has(slug))) {
      triggers.deduped += 1;
      logger?.debug({ slug, source, reason: "in_flight" }, "subvod_trigger_deduped");
      return;
    }
    const ownCoolUntil = cooldownMap.get(slug);
    const trustedCoolUntil = isClient ? trustedSlugCooldownUntil.get(slug) : 0;
    if ((ownCoolUntil && now < ownCoolUntil) || (trustedCoolUntil && now < trustedCoolUntil)) {
      triggers.deduped += 1;
      logger?.debug({ slug, source, reason: "cooldown" }, "subvod_trigger_deduped");
      return;
    }

    if (ownQueued.has(slug) || (isClient && trustedQueuedSlugs.has(slug))) {
      triggers.deduped += 1;
      return;
    }

    let shouldTrackReportSlug = false;
    if (isClient) {
      pruneReportHourSlugs(now);
      if (!reportHourSlugs.has(slug)) {
        if (reportHourSlugs.size >= reportDistinctSlugsPerHour) {
          triggers.reportHourCap += 1;
          return;
        }
        shouldTrackReportSlug = true;
      }
    }

    const job = {
      slug,
      channelId: event?.channelId ? String(event.channelId) : null,
      userId: event?.userId ? String(event.userId) : null,
      ulid,
      source,
      isClient,
      attempt: 0,
    };

    if (!queueJob(job)) return;
    if (shouldTrackReportSlug) {
      reportHourSlugs.set(slug, now);
    }
    if (slugCooldownMs > 0) {
      cooldownMap.set(slug, now + slugCooldownMs);
    }
    triggers.accepted += 1;
    if (ulid && !isClient) {
      pendingUlids.set(ulid, now);
    }
    queueMicrotask(pump);
  }

  function queueJob(job) {
    const { isClient, slug, source } = job;
    if (queue.length >= queueMax) {
      if (isClient) {
        triggers.droppedQueueFull += 1;
        return false;
      }
      let displaced = false;
      for (let i = queue.length - 1; i >= 0; i--) {
        if (queue[i].isClient) {
          const [removed] = queue.splice(i, 1);
          if (removed) {
            clientQueuedSlugs.delete(removed.slug);
            if (removed.attempt > 0) {
              releaseJobLocks(removed);
            }
          }
          triggers.droppedQueueFull += 1;
          displaced = true;
          break;
        }
      }
      if (!displaced) {
        triggers.droppedQueueFull += 1;
        logger?.warn({ slug, source, queueMax }, "subvod_queue_full_event_dropped");
        return false;
      }
    }

    if (isClient) {
      clientQueuedSlugs.add(slug);
      queue.push(job);
    } else {
      trustedQueuedSlugs.add(slug);
      const firstClientIndex = queue.findIndex((entry) => entry.isClient);
      if (firstClientIndex === -1) {
        queue.push(job);
      } else {
        queue.splice(firstClientIndex, 0, job);
      }
    }
    return true;
  }

  function releaseJobLocks(job) {
    if (!job.isClient && job.ulid) pendingUlids.delete(job.ulid);
    if (job.isClient) {
      clientInFlightSlugs.delete(job.slug);
    } else {
      trustedInFlightSlugs.delete(job.slug);
    }
  }

  function scheduleRetry(job) {
    // Untrusted client reports with supplied ULIDs must not amplify into multi-minute retry loops.
    if (closed || (job.isClient && job.suppliedUlid) || job.attempt >= retryDelaysMs.length) {
      releaseJobLocks(job);
      return false;
    }
    const delayMs = retryDelaysMs[job.attempt];
    job.attempt += 1;
    const timer = setTimeout(() => {
      retryTimers.delete(timer);
      if (closed || !queueJob(job)) {
        releaseJobLocks(job);
        return;
      }
      pump();
    }, delayMs);
    timer.unref?.();
    retryTimers.add(timer);
    return true;
  }

  async function processJob(job) {
    const startMs = nowFn();
    let keepTracking = false;
    try {
      if (closed) return;
      if (job.suppliedUlid && job.ulid && store.has(job.ulid)) {
        triggers.deduped += 1;
        return;
      }
      if (mintClient.isOutboundPaused()) {
        triggers.outboundPaused += 1;
        return;
      }
      budgetTokens -= 1;

      let ulid = job.ulid;
      let channelId = job.channelId;

      if (!ulid || job.attempt > 0) {
        if (!job.suppliedUlid) {
          const resolved = await mintClient.resolveLiveUlid(job.slug);
          if (closed) return;
          if (!resolved.ok) {
            if (resolved.reason === "stream_not_live") {
              return;
            }
            if (resolved.reason === "outbound_paused") {
              triggers.outboundPaused += 1;
              return;
            }
            recordFailure(resolved.reason, job);
            if (resolved.retryable && scheduleRetry(job)) {
              keepTracking = true;
            }
            return;
          }
          // Clean up any previous ULID if a stream restarted across retries.
          if (!job.isClient && job.ulid && job.ulid !== resolved.ulid) {
            pendingUlids.delete(job.ulid);
          }
          ulid = resolved.ulid;
          job.ulid = ulid;
          if (!channelId && resolved.channelId) {
            channelId = resolved.channelId;
            job.channelId = channelId;
          }
        }
      }

      if (!job.isClient) {
        pendingUlids.set(ulid, nowFn());
      }

      if (store.has(ulid)) {
        triggers.deduped += 1;
        return;
      }

      const mint = await mintClient.mintPlayback(ulid);
      if (closed) return;
      if (!mint.ok) {
        if (mint.reason === "outbound_paused") {
          triggers.outboundPaused += 1;
          return;
        }
        recordFailure(mint.reason, job);
        if (mint.retryable && scheduleRetry(job)) {
          keepTracking = true;
        }
        return;
      }

      const ulidStartMs = ulidTimestampMs(ulid);
      const expiresAt = computeVodExpirySec(ulid);
      if (ulidStartMs === null || expiresAt === null) {
        recordFailure("invalid_ulid_timestamp", job);
        return;
      }

      if (closed) return;
      const stored = store.put({
        id: ulid,
        url: mint.masterUrl,
        channelId,
        slug: job.slug,
        startedAt: new Date(ulidStartMs).toISOString(),
        expiresAt,
        capturedAt: nowFn(),
        source: job.source,
      });
      if (!stored) {
        recordFailure("store_rejected", job);
        return;
      }

      captures.ok += 1;
      captures.bySource[job.source] = (captures.bySource[job.source] || 0) + 1;
      if (!job.isClient) {
        consecutiveCaptureFailures = 0;
      }

      logger?.info(
        {
          id: ulid,
          slug: job.slug,
          source: job.source,
          ms: nowFn() - startMs,
        },
        "subvod_captured"
      );
    } catch (err) {
      recordFailure("unexpected_error", job);
      logger?.warn({ err: err?.message, slug: job.slug }, "subvod_worker_exception");
    } finally {
      if (!keepTracking) {
        releaseJobLocks(job);
      }
    }
  }

  function pump() {
    while (!closed && activeWorkers < concurrency && queue.length > 0) {
      refillBudget();
      if (budgetTokens < 1) {
        if (!budgetTimer) {
          triggers.budgetWaits += 1;
          budgetTimer = setTimeout(() => {
            budgetTimer = null;
            pump();
          }, Math.ceil((1 - budgetTokens) * 60_000 / budgetPerMin));
          budgetTimer.unref?.();
        }
        return;
      }
      const job = queue.shift();
      if (job.isClient) {
        clientQueuedSlugs.delete(job.slug);
      } else {
        trustedQueuedSlugs.delete(job.slug);
      }
      if (job.attempt === 0) {
        job.suppliedUlid = Boolean(job.ulid);
        if (job.isClient) {
          clientInFlightSlugs.add(job.slug);
        } else {
          trustedInFlightSlugs.add(job.slug);
        }
      }
      activeWorkers += 1;
      processJob(job)
        .catch(() => {})
        .finally(() => {
          activeWorkers -= 1;
          if (!closed && queue.length > 0) {
            pump();
          }
        });
    }
  }

  async function lookup(rawId) {
    const startMs = nowFn();
    const id = normalizeUuidV7(rawId);
    if (!id) {
      return { status: 400, body: { code: "invalid_id" } };
    }

    const nowSec = Math.floor(nowFn() / 1000);
    const hit = store.get(id);
    if (hit) {
      if (hit.expired) {
        lruAdd(expiredUlids, id, MAX_EXPIRED_CACHE);
        logger?.info({ id, status: 410, source: "store", ms: nowFn() - startMs }, "subvod_lookup");
        return { status: 410, body: { code: "expired" } };
      }
      const expiresIn = hit.expiresAt - nowSec;
      if (expiresIn <= 0) {
        lruAdd(expiredUlids, id, MAX_EXPIRED_CACHE);
        logger?.info({ id, status: 410, source: "store", ms: nowFn() - startMs }, "subvod_lookup");
        return { status: 410, body: { code: "expired" } };
      }
      logger?.info({ id, status: 200, source: hit.source, ms: nowFn() - startMs }, "subvod_lookup");
      return {
        status: 200,
        cacheMaxAge: Math.min(expiresIn, 3600),
        body: {
          url: hit.url,
          expires_at: hit.expiresAt,
          expires_in: expiresIn,
          source: hit.source,
        },
      };
    }

    if (expiredUlids.has(id)) {
      logger?.info({ id, status: 410, source: "expired_cache", ms: nowFn() - startMs }, "subvod_lookup");
      return { status: 410, body: { code: "expired" } };
    }

    // Fast-reject locally if the UUIDv7 start timestamp is already >31 days old.
    const ulidStartMs = ulidTimestampMs(id);
    if (ulidStartMs !== null && Math.floor(ulidStartMs / 1000) + EXPIRED_FAST_REJECT_SEC <= nowSec) {
      logger?.info({ id, status: 410, source: "ulid_age", ms: nowFn() - startMs }, "subvod_lookup");
      return { status: 410, body: { code: "expired" } };
    }

    if (isPendingUlid(id)) {
      logger?.info({ id, status: 404, source: "pending", ms: nowFn() - startMs }, "subvod_lookup");
      return { status: 404, body: { code: "not_captured", retry_after: 30 } };
    }

    if (fallback && fallback.isEnabled()) {
      const fb = await fallback.lookup(id);
      if (fb.status === "hit") {
        // Avoid writing duplicate NDJSON lines when concurrent lookups share one fallback hit.
        if (!store.has(id)) {
          store.put({
            id,
            url: fb.url,
            channelId: null,
            slug: fb.slug,
            startedAt: fb.startedAt,
            expiresAt: fb.expiresAt,
            capturedAt: nowFn(),
            source: "fallback",
          });
        }
        const expiresIn = fb.expiresAt - Math.floor(nowFn() / 1000);
        if (expiresIn <= 0) {
          lruAdd(expiredUlids, id, MAX_EXPIRED_CACHE);
          logger?.info({ id, status: 410, source: "fallback", ms: nowFn() - startMs }, "subvod_lookup");
          return { status: 410, body: { code: "expired" } };
        }
        logger?.info({ id, status: 200, source: "fallback", ms: nowFn() - startMs }, "subvod_lookup");
        return {
          status: 200,
          cacheMaxAge: Math.min(expiresIn, 3600),
          body: {
            url: fb.url,
            expires_at: fb.expiresAt,
            expires_in: expiresIn,
            source: "fallback",
          },
        };
      }
      if (fb.status === "expired") {
        lruAdd(expiredUlids, id, MAX_EXPIRED_CACHE);
        logger?.info({ id, status: 410, source: "fallback", ms: nowFn() - startMs }, "subvod_lookup");
        return { status: 410, body: { code: "expired" } };
      }
    }

    if (isPendingUlid(id)) {
      return { status: 404, body: { code: "not_captured", retry_after: 30 } };
    }

    logger?.info({ id, status: 404, source: "miss", ms: nowFn() - startMs }, "subvod_lookup");
    return { status: 404, body: { code: "not_captured" } };
  }

  function stats() {
    refillBudget();
    return {
      captureEnabled,
      store: store.stats(),
      queue: {
        depth: queue.length,
        inFlight: trustedInFlightSlugs.size + clientInFlightSlugs.size,
        pendingUlids: pendingUlids.size,
      },
      budget: {
        available: Math.floor(budgetTokens),
        capacity: budgetPerMin,
      },
      outbound: mintClient.getOutboundStatus(),
      captures: {
        ok: captures.ok,
        failedByReason: { ...captures.failedByReason },
        bySource: { ...captures.bySource },
      },
      triggers: { ...triggers },
      coverage: {
        activeChannels: fcmStore?.getActiveChannels?.().length ?? 0,
        pollerEnabled: Boolean(pollerEnabled),
      },
      fallback: fallback ? fallback.stats() : { configured: false, enabled: false },
      recentFailures: recentFailures.slice(),
    };
  }

  function close() {
    if (closed) return Promise.resolve();
    closed = true;
    clearTimeout(budgetTimer);
    for (const timer of retryTimers) {
      clearTimeout(timer);
    }
    retryTimers.clear();
    queue.length = 0;
    trustedQueuedSlugs.clear();
    clientQueuedSlugs.clear();
    pendingUlids.clear();
    trustedInFlightSlugs.clear();
    clientInFlightSlugs.clear();
    mintClient?.close?.();
    return Promise.resolve(store?.close?.()).catch(() => {});
  }

  function setFallbackEnabled(next) {
    return fallback ? fallback.setEnabled(next) : false;
  }

  return {
    enqueue,
    lookup,
    stats,
    close,
    setFallbackEnabled,
    isCaptureEnabled: () => captureEnabled,
  };
}
