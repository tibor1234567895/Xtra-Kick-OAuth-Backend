import crypto from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import WebSocket from "ws";
import admin from "firebase-admin";
import { getMessaging } from "firebase-admin/messaging";

const PUSHER_URL = "wss://ws-us2.pusher.com/app/32cbd69e4b950bf97679?protocol=7&client=js&version=8.5.0&flash=false";
export const channelResolutionCache = new Map(); // slug/id -> { channelId, userId, slug, expiresAt }
export const negativeResolutionCache = new Map(); // slug/id -> expiresAt
const RESOLUTION_TTL_MS = 24 * 60 * 60 * 1000;
const NEGATIVE_RESOLUTION_TTL_MS = 20 * 60 * 1000;

function cacheChannel(key, channel) {
  const normalized = String(key || "").trim().toLowerCase();
  if (!normalized) return;
  negativeResolutionCache.delete(normalized);
  channelResolutionCache.set(normalized, channel);
  while (channelResolutionCache.size > 5000) {
    channelResolutionCache.delete(channelResolutionCache.keys().next().value);
  }
}

export function cacheNegativeChannel(key, ttlMs = NEGATIVE_RESOLUTION_TTL_MS) {
  const normalized = String(key || "").trim().toLowerCase();
  if (!normalized) return;
  negativeResolutionCache.delete(normalized);
  negativeResolutionCache.set(normalized, Date.now() + ttlMs);
  while (negativeResolutionCache.size > 10000) {
    negativeResolutionCache.delete(negativeResolutionCache.keys().next().value);
  }
}

export function isNegativelyCachedChannel(key, now = Date.now()) {
  const normalized = String(key || "").trim().toLowerCase();
  const expiresAt = negativeResolutionCache.get(normalized);
  if (!expiresAt) return false;
  if (expiresAt <= now) {
    negativeResolutionCache.delete(normalized);
    return false;
  }
  return true;
}

async function fetchJsonWithTimeout(fetchFn, url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchFn(url, { ...options, signal: controller.signal });
    const body = response.ok ? await response.json() : null;
    if (!response.ok && typeof response.body?.cancel === "function") {
      await response.body.cancel();
    }
    return { ok: response.ok, status: response.status, headers: response.headers, body };
  } finally {
    clearTimeout(timer);
  }
}

export function clearChannelResolutionCache() {
  channelResolutionCache.clear();
  negativeResolutionCache.clear();
  cachedAppToken = null;
  tokenFetchPromise = null;
  clearKickPublicKeyCache();
}

let cachedAppToken = null; // { token, expiresAt }
let tokenFetchPromise = null;

export async function getKickAppAccessToken({
  fetchFn = globalThis.fetch,
  clientId = process.env.KICK_CLIENT_ID,
  clientSecret = process.env.KICK_CLIENT_SECRET,
  logger,
} = {}) {
  if (cachedAppToken && cachedAppToken.expiresAt > Date.now() + 60_000) {
    return cachedAppToken.token;
  }
  if (!clientId || !clientSecret) {
    return null;
  }
  if (tokenFetchPromise) {
    return tokenFetchPromise;
  }

  tokenFetchPromise = (async () => {
    try {
      const res = await fetchJsonWithTimeout(fetchFn, "https://id.kick.com/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "client_credentials",
          client_id: clientId,
          client_secret: clientSecret,
        }),
      }, 10_000);

      if (!res.ok) {
        logger?.warn({ status: res.status }, "kick_app_token_fetch_failed");
        return null;
      }
      const data = res.body;
      if (!data || !data.access_token) return null;

      const expiresInMs = (Number(data.expires_in) || 3600) * 1000;
      cachedAppToken = {
        token: data.access_token,
        expiresAt: Date.now() + expiresInMs,
      };
      logger?.info("kick_app_token_refreshed");
      return cachedAppToken.token;
    } catch (err) {
      logger?.warn({ err: err.message }, "kick_app_token_request_failed");
      return null;
    } finally {
      tokenFetchPromise = null;
    }
  })();

  return tokenFetchPromise;
}

export async function resolveKickBroadcasterUserIds(userIds, {
  fetchFn = globalThis.fetch,
  logger,
  clientId = process.env.KICK_CLIENT_ID,
  clientSecret = process.env.KICK_CLIENT_SECRET,
  appToken,
} = {}) {
  const uniqueIds = Array.from(new Set((userIds || []).map((id) => String(id).trim()).filter((id) => /^\d+$/.test(id))));
  if (uniqueIds.length === 0) return [];

  const results = [];
  const uncached = [];
  for (const id of uniqueIds) {
    const cached = channelResolutionCache.get(id);
    if (cached && cached.expiresAt > Date.now()) {
      results.push(cached);
    } else {
      uncached.push(id);
    }
  }

  if (uncached.length === 0) return results;

  const token = appToken || await getKickAppAccessToken({ fetchFn, clientId, clientSecret, logger });
  if (!token) return results;

  const BATCH_SIZE = 20;
  for (let i = 0; i < uncached.length; i += BATCH_SIZE) {
    const chunk = uncached.slice(i, i + BATCH_SIZE);
    try {
      const query = chunk.map((id) => `broadcaster_user_id=${encodeURIComponent(id)}`).join("&");
      const res = await fetchJsonWithTimeout(fetchFn, `https://api.kick.com/public/v1/channels?${query}`, {
        headers: {
          "Authorization": `Bearer ${token}`,
          "Accept": "application/json",
        },
      }, 10_000);

      if (res.ok) {
        const body = res.body;
        const data = Array.isArray(body?.data) ? body.data : [];
        for (const item of data) {
          const uId = item?.broadcaster_user_id ? String(item.broadcaster_user_id) : null;
          const slug = item?.slug ? String(item.slug).trim() : null;
          if (slug) {
            const channel = await resolveKickChannel(slug, { fetchFn, logger });
            if (channel) {
              if (uId) cacheChannel(uId, channel);
              results.push(channel);
            }
          }
        }
      }
    } catch (err) {
      logger?.warn({ err: err.message }, "kick_resolve_user_ids_batch_failed");
    }
  }

  return results;
}

export async function resolveKickChannel(slugOrId, { fetchFn = globalThis.fetch, logger } = {}) {
  const key = String(slugOrId || "").trim().toLowerCase();
  if (!key) return null;

  const cached = channelResolutionCache.get(key);
  if (cached && cached.expiresAt > Date.now()) {
    return cached;
  }
  if (isNegativelyCachedChannel(key)) {
    return null;
  }
  if (!/^[a-z0-9_.-]{1,100}$/i.test(key) || key === "." || key === ".." || key.includes("..")) {
    cacheNegativeChannel(key);
    return null;
  }

  try {
    const res = await fetchJsonWithTimeout(fetchFn, `https://kick.com/api/v2/channels/${encodeURIComponent(key)}`, {
      headers: {
        "Accept": "application/json",
      },
    }, 5000);

    if (!res.ok) {
      if (res.status === 404 || res.status === 400 || res.status === 422) {
        cacheNegativeChannel(key);
      }
      return null;
    }
    const body = res.body;
    if (!body || !body.id) {
      cacheNegativeChannel(key);
      return null;
    }

    const result = {
      channelId: String(body.id),
      userId: body.user_id ? String(body.user_id) : null,
      slug: body.slug ? String(body.slug).toLowerCase() : key,
      expiresAt: Date.now() + RESOLUTION_TTL_MS,
    };

    cacheChannel(key, result);
    cacheChannel(result.channelId, result);
    if (result.userId) cacheChannel(result.userId, result);
    if (result.slug) cacheChannel(result.slug, result);

    logger?.info({ key, channelId: result.channelId, slug: result.slug }, "kick_channel_resolved");
    return result;
  } catch (err) {
    logger?.warn({ key, err: err.message }, "kick_channel_resolve_failed");
    return null;
  }
}

export function loadFcmConfig(env = process.env) {
  const serviceAccountPath = env.FCM_SERVICE_ACCOUNT_KEY_PATH || "./firebase-service-account.json";
  const dataFile = env.FCM_DATA_FILE || "./data/fcm_subscriptions.json";
  const pusherRelayEnabled = env.FCM_PUSHER_RELAY_ENABLED === "true";
  return {
    serviceAccountPath,
    dataFile,
    pusherRelayEnabled,
  };
}

export function createFcmStore({ dataFile, logger, maxTokens = 100000, maxChannelsPerToken = 500 } = {}) {
  const tokens = new Map(); // token -> { kickUserId, channelIds: Set, updatedAt, lastActiveAt }
  const channelIndex = new Map(); // channelId -> Set<token>
  let pendingSave = null;
  let saveFailed = false;
  let nextRevision = 0;
  const deliveryStats = {
    since: new Date().toISOString(),
    alertsDispatched: 0,
    notificationsSent: 0,
    multicastSuccess: 0,
    multicastFailure: 0,
    tokensPruned: 0,
    retriesScheduled: 0,
    retriesAttempted: 0,
    sources: { webhook: 0, pusher: 0, poller: 0 },
    recentAlerts: [],
  };

  function load() {
    if (!dataFile || !existsSync(dataFile)) return;
    try {
      const raw = readFileSync(dataFile, "utf8");
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item && typeof item.token === "string") {
            const existing = tokens.get(item.token);
            if (!existing && tokens.size >= maxTokens) break;
            if (existing) {
              for (const ch of existing.channelIds) {
                const set = channelIndex.get(ch);
                if (set) {
                  set.delete(item.token);
                  if (set.size === 0) channelIndex.delete(ch);
                }
              }
            }
            const normalizedIds = Array.isArray(item.channelIds)
              ? Array.from(new Set(item.channelIds.map((id) => String(id).trim().toLowerCase()).filter(Boolean)))
                  .slice(0, maxChannelsPerToken)
              : [];
            const channelSet = new Set(normalizedIds);
            tokens.set(item.token, {
              kickUserId: item.kickUserId ? String(item.kickUserId).trim().slice(0, 64) : null,
              channelIds: channelSet,
              updatedAt: item.updatedAt || Date.now(),
              lastActiveAt: item.lastActiveAt || Date.now(),
              revision: ++nextRevision,
            });
            for (const ch of channelSet) {
              if (!channelIndex.has(ch)) channelIndex.set(ch, new Set());
              channelIndex.get(ch).add(item.token);
            }
          }
        }
      }
      logger?.info({ count: tokens.size, channels: channelIndex.size }, "fcm_store_loaded");
    } catch (err) {
      logger?.warn({ err: err.message }, "fcm_store_load_failed");
    }
  }

  function scheduleSave() {
    if (!dataFile || pendingSave) return;
    let finish;
    const done = new Promise((resolve) => { finish = resolve; });
    const timer = setTimeout(flushSave, 1000);
    timer.unref();
    pendingSave = { timer, finish, done };
  }

  function flushSave() {
    const pending = pendingSave;
    pendingSave = null;
    if (pending) clearTimeout(pending.timer);
    const saved = persist();
    saveFailed = !saved;
    pending?.finish(saved);
    return saved;
  }

  function persist() {
    if (!dataFile) return true;
    try {
      const dir = dirname(dataFile);
      if (!existsSync(dir)) {
        mkdirSync(dir, { recursive: true });
      }
      const data = [];
      for (const [token, info] of tokens.entries()) {
        data.push({
          token,
          kickUserId: info.kickUserId,
          channelIds: Array.from(info.channelIds),
          updatedAt: info.updatedAt,
          lastActiveAt: info.lastActiveAt,
        });
      }
      const tmpFile = `${dataFile}.${Date.now()}.tmp`;
      writeFileSync(tmpFile, JSON.stringify(data), { encoding: "utf8", mode: 0o600 });
      renameSync(tmpFile, dataFile);
      return true;
    } catch (err) {
      logger?.error({ err: err.message }, "fcm_store_persist_failed");
      return false;
    }
  }

  load();

  const store = {
    subscribe({ token, kickUserId, channelIds }) {
      const normalizedToken = String(token).trim();
      const normalizedChannels = new Set(
        Array.from(new Set((channelIds || []).map((id) => String(id).trim().toLowerCase()).filter(Boolean)))
          .slice(0, maxChannelsPerToken)
      );
      const now = Date.now();

      const existing = tokens.get(normalizedToken);
      if (!existing && tokens.size >= maxTokens) return { error: "subscription_capacity" };
      if (existing) {
        for (const oldCh of existing.channelIds) {
          if (!normalizedChannels.has(oldCh)) {
            const set = channelIndex.get(oldCh);
            if (set) {
              set.delete(normalizedToken);
              if (set.size === 0) channelIndex.delete(oldCh);
            }
          }
        }
      }

      for (const ch of normalizedChannels) {
        if (!channelIndex.has(ch)) channelIndex.set(ch, new Set());
        channelIndex.get(ch).add(normalizedToken);
      }

      tokens.set(normalizedToken, {
        revision: ++nextRevision,
        kickUserId: kickUserId ? String(kickUserId).trim().slice(0, 64) : null,
        channelIds: normalizedChannels,
        updatedAt: now,
        lastActiveAt: now,
      });

      scheduleSave();
      return { token: normalizedToken, subscribedChannels: normalizedChannels.size, revision: nextRevision };
    },

    unsubscribe({ token }) {
      const normalizedToken = String(token).trim();
      const existing = tokens.get(normalizedToken);
      if (!existing) return false;

      for (const ch of existing.channelIds) {
        const set = channelIndex.get(ch);
        if (set) {
          set.delete(normalizedToken);
          if (set.size === 0) channelIndex.delete(ch);
        }
      }
      tokens.delete(normalizedToken);
      scheduleSave();
      return true;
    },

    getTokensForChannel(channelId) {
      const normalized = String(channelId).trim().toLowerCase();
      const set = channelIndex.get(normalized);
      return set ? Array.from(set) : [];
    },

    getActiveChannels() {
      return Array.from(channelIndex.keys());
    },

    hasChannel(channelId) {
      const normalized = String(channelId).trim().toLowerCase();
      return Boolean(normalized && channelIndex.has(normalized));
    },

    hasToken(token) {
      return tokens.has(String(token).trim());
    },

    isCurrentSubscription(token, revision) {
      return tokens.get(String(token).trim())?.revision === revision;
    },

    addAliasesToToken(token, aliases, revision) {
      const normalizedToken = String(token).trim();
      const existing = tokens.get(normalizedToken);
      if (!existing || !Array.isArray(aliases) || aliases.length === 0) return 0;
      if (revision !== undefined && existing.revision !== revision) return 0;

      let addedCount = 0;
      for (const alias of aliases) {
        if (existing.channelIds.size >= maxChannelsPerToken) break;
        const normalized = String(alias).trim().toLowerCase();
        if (!normalized) continue;
        if (!existing.channelIds.has(normalized)) {
          existing.channelIds.add(normalized);
          if (!channelIndex.has(normalized)) channelIndex.set(normalized, new Set());
          channelIndex.get(normalized).add(normalizedToken);
          addedCount++;
        }
      }

      if (addedCount > 0) {
        existing.updatedAt = Date.now();
        scheduleSave();
      }
      return addedCount;
    },

    removeChannelsFromToken(token, channelIds, revision) {
      const normalizedToken = String(token).trim();
      const existing = tokens.get(normalizedToken);
      if (!existing || !Array.isArray(channelIds) || channelIds.length === 0) return 0;
      if (revision !== undefined && existing.revision !== revision) return 0;

      let removedCount = 0;
      for (const ch of channelIds) {
        const normalized = String(ch).trim().toLowerCase();
        if (!normalized || !existing.channelIds.has(normalized)) continue;
        existing.channelIds.delete(normalized);
        const set = channelIndex.get(normalized);
        if (set) {
          set.delete(normalizedToken);
          if (set.size === 0) channelIndex.delete(normalized);
        }
        removedCount++;
      }

      if (removedCount > 0) {
        existing.updatedAt = Date.now();
        scheduleSave();
      }
      return removedCount;
    },

    pruneInvalidTokens(invalidTokens) {
      if (!Array.isArray(invalidTokens) || invalidTokens.length === 0) return 0;
      let count = 0;
      for (const tok of invalidTokens) {
        if (store.unsubscribe({ token: tok })) count++;
      }
      deliveryStats.tokensPruned += count;
      return count;
    },

    recordDelivery({ source, channelSlug, title, recipients, successCount, failureCount, isRetry = false, alertEntry = null }) {
      const okCount = Number(successCount) || 0;
      const failCount = Number(failureCount) || 0;
      deliveryStats.multicastSuccess += okCount;
      deliveryStats.multicastFailure += failCount;
      if (isRetry) {
        deliveryStats.retriesAttempted++;
        if (alertEntry) {
          alertEntry.successCount += okCount;
          alertEntry.failureCount = Math.max(0, alertEntry.failureCount - okCount);
        }
        return alertEntry;
      }
      deliveryStats.alertsDispatched++;
      deliveryStats.notificationsSent += (Number(recipients) || 0);
      if (source && deliveryStats.sources[source] !== undefined) {
        deliveryStats.sources[source]++;
      }
      const entry = {
        source: source || "unknown",
        slug: channelSlug || "unknown",
        title: title || "",
        recipients: Number(recipients) || 0,
        successCount: okCount,
        failureCount: failCount,
        sentAt: new Date().toISOString(),
      };
      deliveryStats.recentAlerts.unshift(entry);
      if (deliveryStats.recentAlerts.length > 10) {
        deliveryStats.recentAlerts.pop();
      }
      return entry;
    },

    recordRetryScheduled() {
      deliveryStats.retriesScheduled++;
    },

    stats() {
      const streamers = new Set();
      let unresolvedChannelKeys = 0;
      const now = Date.now();
      for (const key of channelIndex.keys()) {
        const resolved = channelResolutionCache.get(key.toLowerCase());
        if (resolved && resolved.expiresAt > now) {
          const identity = resolved.userId ? `user:${resolved.userId}`
            : resolved.channelId ? `channel:${resolved.channelId}` : null;
          if (identity) {
            streamers.add(identity);
            continue;
          }
        }
        unresolvedChannelKeys++;
      }
      let dataFileSizeKb = null;
      if (dataFile && existsSync(dataFile)) {
        try {
          dataFileSizeKb = Math.round(statSync(dataFile).size / 1024);
        } catch {}
      }
      return {
        totalTokens: tokens.size,
        activeChannels: channelIndex.size,
        monitoredStreamers: streamers.size,
        unresolvedChannelKeys,
        dataFileSizeKb,
        delivery: {
          ...deliveryStats,
          pendingRetries: pendingRetryTimers.get(store)?.size ?? 0,
          sources: { ...deliveryStats.sources },
          recentAlerts: deliveryStats.recentAlerts.map((item) => ({ ...item })),
        },
      };
    },

    whenSaved() {
      if (saveFailed) scheduleSave();
      return pendingSave?.done ?? true;
    },

    flushSync: flushSave,

    close() {
      closedFcmStores.add(store);
      const retryTimers = pendingRetryTimers.get(store);
      if (retryTimers) {
        for (const timer of retryTimers) {
          clearTimeout(timer);
        }
        retryTimers.clear();
      }
      const syncState = subscriptionSyncStates.get(store);
      if (syncState?.timer) {
        clearTimeout(syncState.timer);
        syncState.timer = null;
      }
      flushSave();
    },
  };
  return store;
}

export function initFirebaseMessaging({ serviceAccountPath, logger } = {}) {
  if (!serviceAccountPath || !existsSync(serviceAccountPath)) {
    logger?.info({ path: serviceAccountPath }, "fcm_service_account_not_found_skipping");
    return null;
  }
  try {
    const raw = readFileSync(serviceAccountPath, "utf8");
    const serviceAccount = JSON.parse(raw);
    // firebase-admin v14 moved the app/credential helpers to top-level named
    // exports (admin.apps / admin.credential no longer exist).
    const app = admin.getApps().length > 0
      ? admin.getApp()
      : admin.initializeApp({
          credential: admin.cert(serviceAccount),
        });
    logger?.info("fcm_firebase_admin_initialized");
    return getMessaging(app);
  } catch (err) {
    logger?.error({ err: err.message }, "fcm_firebase_admin_init_failed");
    return null;
  }
}

function subscribedTokens(fcmStore, keys) {
  const tokens = new Set();
  for (const key of new Set(keys)) {
    for (const token of fcmStore?.getTokensForChannel(key) || []) tokens.add(token);
  }
  return tokens;
}

const pendingRetryTimers = new WeakMap();
const closedFcmStores = new WeakSet();
const MAX_PENDING_RETRY_TIMERS = 500;

const transientMessagingErrors = new Set([
  "messaging/server-unavailable", "messaging/internal-error", "messaging/unknown-error",
  "messaging/quota-exceeded", "messaging/message-rate-exceeded", "messaging/device-message-rate-exceeded",
  "app/network-error", "app/network-timeout",
]);

function defaultScheduleRetry(fcmStore) {
  return (fn, delay) => {
    let timers = fcmStore ? pendingRetryTimers.get(fcmStore) : null;
    if (fcmStore && !timers) {
      timers = new Set();
      pendingRetryTimers.set(fcmStore, timers);
    }
    if (timers && timers.size >= MAX_PENDING_RETRY_TIMERS) return null;
    const timer = setTimeout(() => {
      timers?.delete(timer);
      if (fcmStore && closedFcmStores.has(fcmStore)) return;
      fn();
    }, delay);
    if (typeof timer.unref === "function") timer.unref();
    timers?.add(timer);
    return timer;
  };
}

export async function sendLivePushNotification({
  messaging,
  tokens,
  channelId,
  userId,
  channelSlug,
  title,
  description,
  profilePicture,
  startTime,
  seenStartTime = startTime,
  logger,
  fcmStore,
  source = "unknown",
  candidateKeys,
  seenStreams,
  attempt = 0,
  anyDelivered = false,
  scheduledAt = Date.now(),
  expectedSessionId,
  alertEntry = null,
  scheduleRetry,
}) {
  if (!messaging || !tokens || tokens.length === 0) return { successCount: 0, failureCount: 0 };
  const cleanSlug = String(channelSlug || userId || "").trim().replace(/^\/+/, "");
  const payload = {
    data: {
      type: "stream_live",
      channel_id: String(channelId || ""),
      user_id: String(userId || ""),
      channel_slug: cleanSlug,
      title: String(title || `${cleanSlug} is live!`),
      description: String(description || ""),
      profile_picture: String(profilePicture || ""),
      start_time: String(startTime || ""),
      timestamp: String(Date.now()),
    },
    android: {
      priority: "high",
    },
  };

  const keys = candidateKeys ?? [channelId, userId, cleanSlug].filter(Boolean).map(String);
  const sessionId = expectedSessionId !== undefined
    ? expectedSessionId
    : findStreamSessionId(seenStreams, keys);
  const retry = new Set();
  const total = { successCount: 0, failureCount: 0, invalidTokens: [] };
  for (let offset = 0; offset < tokens.length; offset += 500) {
    if (offset > 0 && sessionId != null && !isStreamSessionActive(seenStreams, keys, seenStartTime, sessionId)) break;
    const batch = tokens.slice(offset, offset + 500);
    try {
      const response = await messaging.sendEachForMulticast({ ...payload, tokens: batch });
      const invalidTokens = [];
      response.responses.forEach((resp, idx) => {
        if (!resp.success && resp.error) {
          const code = resp.error.code;
          if (
            code === "messaging/invalid-registration-token" ||
            code === "messaging/registration-token-not-registered"
          ) {
            invalidTokens.push(batch[idx]);
          } else if (transientMessagingErrors.has(code)) {
            retry.add(batch[idx]);
          }
        }
      });

      if (invalidTokens.length > 0 && fcmStore) {
        fcmStore.pruneInvalidTokens(invalidTokens);
      }

      total.successCount += response.successCount;
      total.failureCount += response.failureCount;
      total.invalidTokens.push(...invalidTokens);
      logger?.info(
        {
          channel: cleanSlug,
          success: response.successCount,
          failure: response.failureCount,
          pruned: invalidTokens.length,
        },
        "fcm_live_notification_dispatched"
      );
    } catch (err) {
      const errCode = err?.code;
      const errMessage = err?.message || String(err);
      if (transientMessagingErrors.has(errCode)) batch.forEach(token => retry.add(token));
      total.failureCount += batch.length;
      total.error = errMessage;
      logger?.error({ err: errMessage, code: errCode, channel: cleanSlug }, "fcm_live_notification_failed");
    }
  }
  const recordedEntry = fcmStore?.recordDelivery?.({
    source,
    channelSlug: cleanSlug,
    title,
    recipients: tokens.length,
    successCount: total.successCount,
    failureCount: total.failureCount,
    isRetry: attempt > 0,
    alertEntry,
  }) ?? alertEntry;

  const delivered = anyDelivered || total.successCount > 0;
  // Poller full failures reopen seenStreams so the next poll retries; mixed deliveries and
  // one-shot webhook/pusher outages keep deduplication and retry only temporary failures.
  const isOneShotSource = source === "webhook" || source === "pusher";
  const isClosed = Boolean(fcmStore && closedFcmStores.has(fcmStore));
  if (retry.size && (delivered || attempt > 0 || isOneShotSource) && attempt < 2 && fcmStore?.getTokensForChannel && !isClosed) {
    const started = Number(streamStartKey(seenStartTime || startTime));
    const referenceStartedAt = started > 0 ? started : scheduledAt;
    const scheduler = scheduleRetry || defaultScheduleRetry(fcmStore);
    const scheduled = scheduler(async () => {
      try {
        if (fcmStore && closedFcmStores.has(fcmStore)) return;
        if (Date.now() - referenceStartedAt > 20 * 60_000) return;
        if (seenStreams && !isStreamSessionActive(seenStreams, keys, seenStartTime, sessionId)) return;
        const subscribed = subscribedTokens(fcmStore, keys);
        const pending = [...retry].filter(token => subscribed.has(token));
        if (!pending.length) return;
        await sendLivePushNotification({
          messaging, tokens: pending, channelId, userId, channelSlug, title, description, profilePicture,
          startTime, seenStartTime, logger, fcmStore, source, candidateKeys: keys, seenStreams, scheduleRetry,
          attempt: attempt + 1, anyDelivered: delivered, scheduledAt, expectedSessionId: sessionId,
          alertEntry: recordedEntry,
        });
      } catch (err) {
        logger?.error({ code: err?.code, err: err?.message || String(err), channel: cleanSlug }, "fcm_live_retry_failed");
      }
    }, 60_000 * (attempt + 1));
    if (scheduled !== null && scheduled !== undefined) {
      total.retryScheduled = true;
      fcmStore?.recordRetryScheduled?.();
    }
  }
  if (!total.retryScheduled && isOneShotSource && attempt > 0 && !delivered && total.failureCount > 0 && seenStreams) {
    clearFailedStream(seenStreams, keys, seenStartTime, sessionId);
  }
  return total;
}

const recentStreamSessions = new WeakMap();
const streamSessionIds = new WeakMap();
let nextStreamSessionId = 1;

function findStreamSessionId(seenStreams, keys) {
  const sessions = seenStreams ? streamSessionIds.get(seenStreams) : null;
  if (!sessions) return null;
  for (const key of keys) {
    if (key && sessions.has(key)) return sessions.get(key);
  }
  return null;
}

function isStreamSessionActive(seenStreams, keys, seenStartTime, expectedSessionId) {
  const sessions = streamSessionIds.get(seenStreams);
  if (expectedSessionId != null && keys.some(key => sessions?.get(key)?.sequence > expectedSessionId.sequence)) return false;
  return keys.some((key) => {
    if (!key || !seenStreams.has(key)) return false;
    if (expectedSessionId != null) {
      if (sessions?.get(key) !== expectedSessionId) return false;
      if (!seenStartTime) return true;
    }
    const current = seenStreams.get(key);
    return current === LIVE_FALLBACK_START_TIME || sameStreamStartTime(current, seenStartTime);
  });
}

function streamStartKey(value) {
  const text = String(value).trim();
  const unzoned = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(text);
  const timestamp = Date.parse(unzoned ? `${text.replace(" ", "T")}Z` : text);
  return Number.isFinite(timestamp) ? String(timestamp) : text;
}

function sameStreamStartTime(left, right) {
  return Boolean(left && right && streamStartKey(left) === streamStartKey(right));
}

const LIVE_FALLBACK_START_TIME = "__live__";

function hasSeenStream(seenStreams, keys, startTime) {
  if (!seenStreams) return false;
  if (!startTime) {
    return keys.some((key) => key && seenStreams.has(key));
  }
  const history = recentStreamSessions.get(seenStreams);
  const startKey = streamStartKey(startTime);
  return keys.some((key) => {
    if (!key) return false;
    const current = seenStreams.get(key);
    if (current === LIVE_FALLBACK_START_TIME || history?.has(`${key}\n${startKey}`)) return true;
    if (!current) return false;
    // Poll, Pusher and webhook events may arrive out of order.
    const currentKey = streamStartKey(current);
    return currentKey === startKey || Number(currentKey) > Number(startKey);
  });
}

function markStreamSeen(seenStreams, keys, startTime) {
  if (!seenStreams) return;
  const effectiveStartTime = startTime || LIVE_FALLBACK_START_TIME;
  let history = recentStreamSessions.get(seenStreams);
  if (!history) {
    history = new Map();
    recentStreamSessions.set(seenStreams, history);
  }
  let sessions = streamSessionIds.get(seenStreams);
  if (!sessions) {
    sessions = new Map();
    streamSessionIds.set(seenStreams, sessions);
  }
  const existingFallbackSession = startTime
    ? keys.map((k) => (k && seenStreams.get(k) === LIVE_FALLBACK_START_TIME ? sessions.get(k) : null)).find(Boolean)
    : null;
  const sessionId = existingFallbackSession || { sequence: nextStreamSessionId++, observedAt: Date.now() };
  const startKey = startTime ? streamStartKey(startTime) : null;
  for (const key of keys) {
    if (key) {
      seenStreams.set(key, effectiveStartTime);
      sessions.set(key, sessionId);
      // Keep session reservations when a delayed offline observation clears live state.
      if (startKey) {
        history.set(`${key}\n${startKey}`, true);
      }
    }
  }
  while (seenStreams.size > 5000) {
    const oldestKey = seenStreams.keys().next().value;
    seenStreams.delete(oldestKey);
    sessions.delete(oldestKey);
  }
  while (history.size > 5000) history.delete(history.keys().next().value);
  return sessionId;
}

function clearFailedStream(seenStreams, keys, startTime, expectedSessionId = null) {
  const effectiveStartTime = startTime || LIVE_FALLBACK_START_TIME;
  const sessions = seenStreams ? streamSessionIds.get(seenStreams) : null;
  const history = seenStreams ? recentStreamSessions.get(seenStreams) : null;
  for (const key of keys) {
    if (!key) continue;
    const current = seenStreams?.get(key);
    const matches = expectedSessionId == null
      ? current === effectiveStartTime || sameStreamStartTime(current, startTime)
      : sessions?.get(key) === expectedSessionId;
    if (matches) {
      seenStreams?.delete(key);
      sessions?.delete(key);
      if (current && current !== LIVE_FALLBACK_START_TIME) {
        history?.delete(`${key}\n${streamStartKey(current)}`);
      }
    }
    if (startTime) history?.delete(`${key}\n${streamStartKey(startTime)}`);
  }
}

export function createPusherRelay({ fcmStore, messaging, logger, seenStreams = new Map(), wsUrl = PUSHER_URL, scheduleRetry }) {
  let ws = null;
  let isClosed = false;
  let reconnectTimeout = null;
  let pingInterval = null;
  let pongTimeout = null;
  let subscribedChannels = new Set();
  let lastHeartbeatAt = null;

  function startHeartbeat(activityTimeoutSec = 120) {
    stopHeartbeat();
    const intervalMs = Math.max(10000, Math.floor((activityTimeoutSec * 1000) / 2));
    pingInterval = setInterval(() => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(JSON.stringify({ event: "pusher:ping", data: {} }));
          if (!pongTimeout) {
            pongTimeout = setTimeout(() => {
              logger?.warn("pusher_relay_pong_timeout_reconnecting");
              if (ws) {
                if (typeof ws.terminate === "function") ws.terminate();
                else ws.close();
              }
            }, 30000);
            if (typeof pongTimeout.unref === "function") pongTimeout.unref();
          }
        } catch (e) {
          logger?.debug({ err: e?.message }, "pusher_relay_ping_send_failed");
        }
      }
    }, intervalMs);
    if (typeof pingInterval.unref === "function") pingInterval.unref();
  }

  function stopHeartbeat() {
    if (pingInterval) {
      clearInterval(pingInterval);
      pingInterval = null;
    }
    if (pongTimeout) {
      clearTimeout(pongTimeout);
      pongTimeout = null;
    }
  }

  function connect() {
    if (isClosed) return;
    try {
      ws = new WebSocket(wsUrl);

      ws.on("open", () => {
        logger?.info("pusher_relay_connected");
        lastHeartbeatAt = Date.now();
        subscribedChannels.clear();
        startHeartbeat(120);
        syncSubscriptions();
      });

      ws.on("message", (raw) => {
        lastHeartbeatAt = Date.now();
        try {
          const msg = JSON.parse(raw.toString());
          if (msg.event === "pusher:ping") {
            ws.send(JSON.stringify({ event: "pusher:pong", data: {} }));
            return;
          }
          if (msg.event === "pusher:pong") {
            if (pongTimeout) {
              clearTimeout(pongTimeout);
              pongTimeout = null;
            }
            return;
          }
          if (msg.event === "pusher:connection_established") {
            let timeout = 120;
            try {
              const estData = typeof msg.data === "string" ? JSON.parse(msg.data) : msg.data;
              if (estData?.activity_timeout) timeout = Number(estData.activity_timeout);
            } catch (err) {
              logger?.debug({ err: err?.message }, "pusher_relay_connection_established_parse_failed");
            }
            startHeartbeat(timeout);
            syncSubscriptions();
            return;
          }
          if (
            msg.event === "NotifyFollowersStreamHasStarted" ||
            msg.event === "App\\Events\\NotifyFollowersStreamHasStarted"
          ) {
            handleLiveEvent(msg);
          }
        } catch (e) {
          logger?.debug({ err: e?.message }, "pusher_relay_message_parse_failed");
        }
      });

      ws.on("close", (code, reason) => {
        logger?.warn({ code, reason: reason?.toString() }, "pusher_relay_disconnected");
        stopHeartbeat();
        ws = null;
        scheduleReconnect();
      });

      ws.on("error", (err) => {
        logger?.warn({ err: err.message }, "pusher_relay_socket_error");
      });
    } catch (err) {
      scheduleReconnect();
    }
  }

  function scheduleReconnect() {
    if (isClosed || reconnectTimeout) return;
    reconnectTimeout = setTimeout(() => {
      reconnectTimeout = null;
      connect();
    }, 5000);
    if (typeof reconnectTimeout.unref === "function") reconnectTimeout.unref();
  }

  function syncSubscriptions() {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const activeChannels = fcmStore.getActiveChannels();
    const desiredChannels = new Set(activeChannels.map((channel) => `channel.${channel}`));
    for (const channel of subscribedChannels) {
      if (!desiredChannels.has(channel)) {
        ws.send(JSON.stringify({ event: "pusher:unsubscribe", data: { channel } }));
        subscribedChannels.delete(channel);
      }
    }
    let added = 0;
    for (const ch of activeChannels) {
      const pusherChannel = `channel.${ch}`;
      if (!subscribedChannels.has(pusherChannel)) {
        ws.send(
          JSON.stringify({
            event: "pusher:subscribe",
            data: { auth: "", channel: pusherChannel },
          })
        );
        subscribedChannels.add(pusherChannel);
        added++;
      }
    }
    logger?.info(
      { active: activeChannels.length, subscribed: subscribedChannels.size, added },
      "pusher_relay_subscriptions_synced"
    );
  }

  async function handleLiveEvent(msg) {
    try {
      const data = typeof msg.data === "string" ? JSON.parse(msg.data) : (msg.data || {});
      const channelFromPusher = typeof msg.channel === "string" ? msg.channel.replace(/^channel\./, "").trim() : null;
      const userId = data.user_id ? String(data.user_id).trim() : null;
      const channelIdFromData = data.channel_id ? String(data.channel_id).trim() : null;
      const slug = String(data.path || data.slug || data.channel_slug || "")
        .trim()
        .replace(/^\/+/, "")
        .toLowerCase();

      const candidateKeys = [channelFromPusher, channelIdFromData, userId, slug].filter(Boolean);
      const startTime = data.start_time || data.created_at || data.createdAt;
      if (hasSeenStream(seenStreams, candidateKeys, startTime)) return;
      const tokens = Array.from(subscribedTokens(fcmStore, candidateKeys));
      if (tokens.length === 0) {
        logger?.warn(
          {
            event: msg.event,
            pusherChannel: channelFromPusher,
            channelId: channelIdFromData,
            userId,
            slug,
          },
          "pusher_relay_live_event_no_subscribers"
        );
        return;
      }

      const sessionId = markStreamSeen(seenStreams, candidateKeys, startTime);
      const delivery = await sendLivePushNotification({
        messaging,
        tokens,
        channelId: channelFromPusher || channelIdFromData,
        userId,
        channelSlug: slug || channelFromPusher || userId,
        title: data.title,
        description: data.description,
        profilePicture: data.profile_picture,
        startTime,
        seenStartTime: startTime || null,
        logger,
        fcmStore,
        source: "pusher",
        candidateKeys, seenStreams, scheduleRetry,
      });
      if (delivery.successCount === 0 && delivery.failureCount > 0 && !delivery.retryScheduled) {
        clearFailedStream(seenStreams, candidateKeys, startTime, sessionId);
      }
    } catch (e) {
      logger?.warn({ err: e.message }, "pusher_relay_event_handling_failed");
    }
  }

  connect();

  return {
    syncSubscriptions,
    handleLiveEvent,
    getStatus() {
      let state = "offline";
      if (ws) {
        if (ws.readyState === WebSocket.OPEN) state = "connected";
        else if (ws.readyState === WebSocket.CONNECTING) state = "reconnecting";
      }
      return {
        state,
        subscribedChannels: subscribedChannels.size,
        lastHeartbeat: lastHeartbeatAt ? new Date(lastHeartbeatAt).toISOString() : null,
      };
    },
    close() {
      isClosed = true;
      stopHeartbeat();
      if (reconnectTimeout) clearTimeout(reconnectTimeout);
      if (ws) {
        ws.close();
        ws = null;
      }
    },
  };
}

export function createLiveStreamPoller({
  fcmStore,
  messaging,
  config,
  fetchFn = globalThis.fetch,
  pollIntervalMs = 60_000,
  maxCycleDurationMs = 45_000,
  maxSlugPollsPerCycle = 25,
  slugPollConcurrency = 5,
  logger,
  seenStreams = new Map(),
  onLiveStream,
} = {}) {
  let isClosed = false;
  let timer = null;
  let isPolling = false;
  let isFirstPoll = true;
  const status = { lastAttemptAt: null, lastSuccessAt: null, lastErrorAt: null, lastErrorCode: null, lastCycleSucceeded: null, failedCycles: 0 };

  async function checkLiveStreams() {
    if (isClosed || isPolling) return;
    if (!fcmStore || !messaging) return;

    isPolling = true;
    const cycleStartMs = Date.now();
    const isBudgetExhausted = () => Date.now() - cycleStartMs >= maxCycleDurationMs;
    status.lastAttemptAt = new Date().toISOString();
    let cycleError = null;
    let completed = false;
    try {
      const allActive = fcmStore.getActiveChannels();
      if (allActive.length === 0) return;

      const token = await getKickAppAccessToken({
        fetchFn,
        clientId: config?.kickClientId,
        clientSecret: config?.kickClientSecret,
        logger,
      });
      if (!token) {
        cycleError = "app_token_unavailable";
        logger?.warn("live_poller_skipped_no_app_token");
        return;
      }

      // Collect user IDs and slugs to poll
      const userIds = new Set();
      const slugs = new Set();
      const now = Date.now();

      for (const rawCh of allActive) {
        const ch = String(rawCh).trim().toLowerCase();
        if (!ch) continue;
        const cached = channelResolutionCache.get(ch);
        if (cached && cached.expiresAt > now && cached.userId) {
          userIds.add(cached.userId);
        } else if (/^\d+$/.test(ch)) {
          userIds.add(ch);
        } else if (!isNegativelyCachedChannel(ch, now)) {
          slugs.add(ch);
        }
      }

      const firstSessionAfterPollStart = nextStreamSessionId;
      const foundChannels = [];

      // 1. Batch poll userIds (up to 25 per request)
      const userIdsArr = Array.from(userIds);
      const BATCH_SIZE = 25;
      for (let i = 0; i < userIdsArr.length; i += BATCH_SIZE) {
        if (isClosed || isBudgetExhausted()) break;
        const chunk = userIdsArr.slice(i, i + BATCH_SIZE);
        const query = chunk.map((id) => `broadcaster_user_id=${encodeURIComponent(id)}`).join("&");
        try {
          const res = await fetchJsonWithTimeout(fetchFn, `https://api.kick.com/public/v1/channels?${query}`, {
            headers: {
              "Authorization": `Bearer ${token}`,
              "Accept": "application/json",
            },
          }, 10_000);

          if (res.ok) {
            const body = res.body;
            const data = Array.isArray(body?.data) ? body.data : [];
            for (const ch of data) {
              foundChannels.push(ch);
            }
          } else {
            cycleError = `upstream_http_${res.status}`;
            logger?.warn({ status: res.status }, "live_poller_batch_fetch_failed");
          }
        } catch (err) {
          cycleError = "upstream_request_failed";
          logger?.warn({ err: err.message }, "live_poller_batch_fetch_error");
        }
      }

      // 2. Poll any remaining non-numeric slugs not yet resolved (bounded concurrency & count)
      const foundSlugsSet = new Set(
        foundChannels
          .map((c) => (c.slug ? String(c.slug).toLowerCase() : null))
          .filter(Boolean)
      );
      const remainingSlugs = Array.from(slugs)
        .filter((s) => !foundSlugsSet.has(s.toLowerCase()) && !isNegativelyCachedChannel(s))
        .slice(0, maxSlugPollsPerCycle);
      const slugBatchSize = Math.max(1, slugPollConcurrency);

      for (let i = 0; i < remainingSlugs.length; i += slugBatchSize) {
        if (isClosed || isBudgetExhausted()) break;
        const batch = remainingSlugs.slice(i, i + slugBatchSize);
        await Promise.all(
          batch.map(async (slug) => {
            if (isClosed) return;
            try {
              const res = await fetchJsonWithTimeout(fetchFn, `https://api.kick.com/public/v1/channels?slug=${encodeURIComponent(slug)}`, {
                headers: {
                  "Authorization": `Bearer ${token}`,
                  "Accept": "application/json",
                },
              }, 8_000);

              if (res.ok) {
                const body = res.body;
                const data = Array.isArray(body?.data) ? body.data : [];
                for (const ch of data) {
                  foundChannels.push(ch);
                }
              } else {
                if (res.status === 404) {
                  cacheNegativeChannel(slug);
                }
                cycleError = `upstream_http_${res.status}`;
              }
            } catch (err) {
              cycleError = "upstream_request_failed";
              logger?.debug({ err: err?.message, slug }, "pusher_poll_slug_query_failed");
            }
          })
        );
      }

      // 3. Process channels and detect stream start transitions
      let liveCount = 0;
      let newStreamCount = 0;

      for (const ch of foundChannels) {
        const uId = ch.broadcaster_user_id ? String(ch.broadcaster_user_id) : null;
        const slug = ch.slug ? String(ch.slug).toLowerCase() : null;
        const channelKey = uId || slug;
        if (!channelKey) continue;

        const isLive = Boolean(ch.stream && ch.stream.is_live);
        const startTime = ch.stream?.start_time ? String(ch.stream.start_time) : null;
        const cached = channelResolutionCache.get(channelKey);
        const resolved = {
          channelId: ch.channel_id ? String(ch.channel_id) : cached?.userId === uId ? cached.channelId : null,
          userId: uId,
          slug,
          expiresAt: Date.now() + RESOLUTION_TTL_MS,
        };
        if (slug) cacheChannel(slug, resolved);
        if (uId) cacheChannel(uId, resolved);
        if (resolved.channelId) cacheChannel(resolved.channelId, resolved);

        if (isLive && startTime) {
          liveCount++;
          const seenKeys = [channelKey, slug, uId, ch.channel_id ? String(ch.channel_id) : null];
          if (!hasSeenStream(seenStreams, seenKeys, startTime)) {
            // Transition: stream just started (or first time seeing it)
            const sessionId = markStreamSeen(seenStreams, seenKeys, startTime);

            try {
              onLiveStream?.({
                slug,
                channelId: resolved.channelId,
                userId: uId,
                source: "poller",
              });
            } catch (err) {
              logger?.warn({ err: err?.message, slug }, "subvod_poller_hook_error");
            }

            // Skip notifications on the first cycle (warm-up: seed seenStreams only)
            if (isFirstPoll) continue;

            newStreamCount++;

            // Find all tokens registered to any of the streamer's keys
            const candidateKeys = [uId, slug, resolved.channelId].filter(Boolean);
            const tokens = Array.from(subscribedTokens(fcmStore, candidateKeys));

            if (tokens.length > 0) {
              logger?.info(
                { channelKey, slug, userId: uId, tokensCount: tokens.length, startTime },
                "live_poller_new_stream_detected"
              );
              const streamTitle = ch.stream_title || ch.title || ch.stream?.title || "";
              const profilePicture =
                ch.profile_picture ||
                ch.broadcaster?.profile_picture ||
                ch.user?.profile_picture ||
                ch.user?.profile_pic ||
                "";
              const delivery = await sendLivePushNotification({
                messaging,
                tokens,
                channelId: resolved.channelId || uId,
                userId: uId,
                channelSlug: slug || uId,
                title: streamTitle || `${slug || channelKey} is live!`,
                description: "",
                profilePicture,
                startTime,
                logger,
                fcmStore,
                source: "poller",
                candidateKeys, seenStreams,
              });
              if (delivery.successCount === 0 && delivery.failureCount > 0) {
                clearFailedStream(seenStreams, seenKeys, startTime, sessionId);
              }
            }
          }
        } else if (!isLive) {
          // A webhook may have announced a new stream while the poll was in flight.
          const sessions = streamSessionIds.get(seenStreams);
          for (const key of [uId, slug, resolved.channelId]) {
            if (!key || sessions?.get(key)?.sequence >= firstSessionAfterPollStart) continue;
            seenStreams.delete(key);
            sessions?.delete(key);
          }
        }
      }

      logger?.info(
        { queried: foundChannels.length, live: liveCount, newlyLive: newStreamCount, warmup: isFirstPoll },
        "live_poller_cycle_complete"
      );
      isFirstPoll = false;
      completed = true;
    } catch (err) {
      cycleError = "poll_failed";
      logger?.warn({ err: err.message }, "live_poller_cycle_failed");
    } finally {
      isPolling = false;
      if (cycleError) {
        status.lastCycleSucceeded = false;
        status.lastErrorAt = new Date().toISOString();
        status.lastErrorCode = cycleError;
        status.failedCycles++;
      } else if (completed) {
        status.lastCycleSucceeded = true;
        status.lastSuccessAt = new Date().toISOString();
      }
    }
  }

  function scheduleNext() {
    if (isClosed) return;
    timer = setTimeout(async () => {
      timer = null;
      await checkLiveStreams();
      scheduleNext();
    }, pollIntervalMs);
    if (typeof timer.unref === "function") timer.unref();
  }

  // Initial poll after 5 seconds to let backfill / subscriptions initialize
  timer = setTimeout(async () => {
    timer = null;
    await checkLiveStreams();
    scheduleNext();
  }, 5000);
  if (typeof timer.unref === "function") timer.unref();

  return {
    checkLiveStreams,
    getStatus() {
      return { ...status, active: !isClosed, running: isPolling, intervalSeconds: pollIntervalMs / 1000 };
    },
    getSeenStreams() {
      return seenStreams;
    },
    close() {
      isClosed = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    },
  };
}

let cachedKickPublicKey = null;
let kickPublicKeyPromise = null;

export function clearKickPublicKeyCache() {
  cachedKickPublicKey = null;
  kickPublicKeyPromise = null;
}

export async function getKickPublicKey({
  fetchFn = globalThis.fetch,
  kickApiBaseUrl = "https://api.kick.com",
  logger,
  ttlMs = 24 * 60 * 60 * 1000,
  staleGraceMs = 7 * 24 * 60 * 60 * 1000,
  staleRetryCooldownMs = 60 * 1000,
  forceRefresh = false,
  minRefreshIntervalMs = 5 * 60 * 1000,
  forceFailureCooldownMs = 15 * 1000,
  now = Date.now(),
} = {}) {
  const withinStaleGrace = () => Boolean(
    cachedKickPublicKey && now <= cachedKickPublicKey.expiresAt + staleGraceMs
  );
  if (cachedKickPublicKey) {
    if (!forceRefresh && cachedKickPublicKey.expiresAt > now) {
      return cachedKickPublicKey.key;
    }
    if (forceRefresh && now - cachedKickPublicKey.lastRefreshAt < minRefreshIntervalMs) {
      return cachedKickPublicKey.key;
    }
    if (forceRefresh && cachedKickPublicKey.forceRetryAfter && now < cachedKickPublicKey.forceRetryAfter) {
      return cachedKickPublicKey.key;
    }
    if (!forceRefresh && cachedKickPublicKey.retryAfter && now < cachedKickPublicKey.retryAfter &&
        withinStaleGrace()) {
      return cachedKickPublicKey.key;
    }
  }
  if (kickPublicKeyPromise) {
    return kickPublicKeyPromise;
  }
  const fallbackKey = () => {
    if (!withinStaleGrace()) return null;
    if (forceRefresh) {
      cachedKickPublicKey.forceRetryAfter = now + forceFailureCooldownMs;
    } else {
      cachedKickPublicKey.retryAfter = now + staleRetryCooldownMs;
    }
    return cachedKickPublicKey.key;
  };
  kickPublicKeyPromise = (async () => {
    try {
      const res = await fetchJsonWithTimeout(fetchFn, `${kickApiBaseUrl}/public/v1/public-key`, {
        headers: { Accept: "application/json" },
      }, 5000);
      if (!res.ok) {
        logger?.warn({ status: res.status }, "kick_public_key_fetch_failed");
        return fallbackKey();
      }
      const data = res.body?.data;
      const key = data?.public_key;
      if (typeof key === "string" && key.includes("PUBLIC KEY")) {
        cachedKickPublicKey = {
          key,
          fetchedAt: now,
          lastRefreshAt: now,
          expiresAt: now + ttlMs,
          retryAfter: 0,
          forceRetryAfter: 0,
        };
        logger?.info("kick_public_key_cached");
        return key;
      }
      logger?.warn({ body: res.body }, "kick_public_key_invalid_format");
      return fallbackKey();
    } catch (err) {
      logger?.warn({ err: err.message }, "kick_public_key_request_error");
      return fallbackKey();
    } finally {
      kickPublicKeyPromise = null;
    }
  })();
  return kickPublicKeyPromise;
}

export function verifyKickWebhookSignature({
  publicKey,
  messageId,
  timestamp,
  signature,
  rawBody,
  maxAgeMs = 5 * 60 * 1000,
  now = Date.now(),
} = {}) {
  if (!publicKey || !messageId || !timestamp || !signature || rawBody === undefined || rawBody === null) {
    return false;
  }

  let timestampMs;
  if (typeof timestamp === "number") {
    timestampMs = timestamp < 1e11 ? timestamp * 1000 : timestamp;
  } else if (typeof timestamp === "string") {
    const numeric = Number(timestamp);
    if (!Number.isNaN(numeric) && numeric > 0) {
      timestampMs = numeric < 1e11 ? numeric * 1000 : numeric;
    } else {
      timestampMs = Date.parse(timestamp);
    }
  }

  if (!Number.isFinite(timestampMs)) {
    return false;
  }

  if (Math.abs(now - timestampMs) > maxAgeMs) {
    return false;
  }

  try {
    const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), "utf8");
    const prefixBuf = Buffer.from(`${messageId}.${timestamp}.`, "utf8");
    const payloadBuf = Buffer.concat([prefixBuf, bodyBuf]);

    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(payloadBuf);
    return verifier.verify(publicKey, signature, "base64");
  } catch {
    return false;
  }
}

export async function handleWebhookLiveEvent({
  eventType,
  payload,
  fcmStore,
  messaging,
  seenStreams,
  logger,
  scheduleRetry,
  onLiveStream,
} = {}) {
  if (eventType !== "livestream.status.updated") {
    logger?.info({ eventType }, "kick_webhook_ignored_event_type");
    return { ignored: true, reason: "unsupported_event_type" };
  }

  const data = (payload && typeof payload === "object" && payload.data) ? payload.data : (payload || {});
  const broadcaster = data.broadcaster || {};
  const userId = broadcaster.user_id ? String(broadcaster.user_id).trim() : (data.user_id ? String(data.user_id).trim() : null);
  const slug = String(broadcaster.channel_slug || broadcaster.username || data.channel_slug || data.slug || "")
    .trim()
    .replace(/^\/+/, "")
    .toLowerCase();
  const isLive = Boolean(data.is_live);
  const rawStartTime = (data.started_at || data.start_time) ? String(data.started_at || data.start_time) : null;
  const startTime = rawStartTime || new Date().toISOString();
  const title = String(data.title || (slug ? `${slug} is live!` : "Stream is live!"));
  const profilePicture = String(broadcaster.profile_picture || data.profile_picture || "");

  const cached = (slug && channelResolutionCache.get(slug)) || (userId && channelResolutionCache.get(userId));
  const channelId = cached?.channelId || null;

  const candidateKeys = [userId, slug, channelId].filter(Boolean);
  // A replay of a previous stream must not identify or end a newer undated session.
  const history = recentStreamSessions.get(seenStreams);
  const knownStart = rawStartTime && streamStartKey(rawStartTime);
  const replayedStart = knownStart && candidateKeys.some(key => history?.has(`${key}\n${knownStart}`));
  if (!isLive) {
    const sessions = seenStreams ? streamSessionIds.get(seenStreams) : null;
    const endedAt = Number(streamStartKey(data.ended_at || data.end_time || ""));
    for (const key of candidateKeys) {
      const current = seenStreams?.get(key);
      if (!current) continue;
      if (current === LIVE_FALLBACK_START_TIME) {
        const observedAt = sessions?.get(key)?.observedAt;
        if (replayedStart || (endedAt > 0 && endedAt + 1000 < observedAt)) continue;
      } else {
        if (rawStartTime && !sameStreamStartTime(current, rawStartTime)) continue;
        if (endedAt > 0 && endedAt < Number(streamStartKey(current))) continue;
      }
      seenStreams.delete(key);
      sessions?.delete(key);
    }
    logger?.info({ userId, slug, channelId }, "kick_webhook_stream_ended");
    return { ok: true, is_live: false };
  }

  // Stream is live: check deduplication
  const streamKey = userId || slug;
  if (hasSeenStream(seenStreams, candidateKeys, rawStartTime)) {
    if (rawStartTime && !replayedStart && candidateKeys.some((k) => seenStreams?.get(k) === LIVE_FALLBACK_START_TIME)) {
      markStreamSeen(seenStreams, candidateKeys, rawStartTime);
    }
    try {
      onLiveStream?.({
        slug,
        channelId,
        userId,
        source: "webhook",
      });
    } catch (err) {
      logger?.warn({ err: err?.message, slug }, "subvod_webhook_hook_error");
    }
    logger?.info({ streamKey, startTime }, "kick_webhook_stream_already_seen");
    return { ok: true, duplicate: true };
  }

  // Mark as seen immediately across all identifiers
  const sessionId = markStreamSeen(seenStreams, candidateKeys, rawStartTime);

  try {
    onLiveStream?.({
      slug,
      channelId,
      userId,
      source: "webhook",
    });
  } catch (err) {
    logger?.warn({ err: err?.message, slug }, "subvod_webhook_hook_error");
  }

  // Update resolution cache
  const resolved = {
    channelId,
    userId,
    slug,
    expiresAt: Date.now() + RESOLUTION_TTL_MS,
  };
  if (slug) cacheChannel(slug, resolved);
  if (userId) cacheChannel(userId, resolved);

  // Find subscribers for candidate keys
  const tokens = Array.from(subscribedTokens(fcmStore, candidateKeys));

  if (tokens.length === 0) {
    logger?.info({ userId, slug, candidateKeys }, "kick_webhook_no_subscribers_found");
    return { ok: true, is_live: true, subscriberCount: 0 };
  }

  logger?.info(
    { userId, slug, tokensCount: tokens.length, title, startTime },
    "kick_webhook_sending_live_push"
  );

  const delivery = await sendLivePushNotification({
    messaging,
    tokens,
    channelId: channelId || userId,
    userId,
    channelSlug: slug || userId,
    title,
    description: "",
    profilePicture,
    startTime,
    seenStartTime: rawStartTime,
    logger,
    fcmStore,
    source: "webhook",
    candidateKeys, seenStreams, scheduleRetry,
  });
  if (delivery.successCount === 0 && delivery.failureCount > 0 && !delivery.retryScheduled) {
    clearFailedStream(seenStreams, candidateKeys, rawStartTime, sessionId);
  }

  return {
    ok: true,
    is_live: true,
    subscriberCount: tokens.length,
    delivery,
  };
}

const SUBSCRIPTION_RETRY_BASE_MS = 60_000;
const SUBSCRIPTION_RETRY_MAX_MS = 15 * 60_000;

function subscriptionRetryDelay(response) {
  const value = response?.headers?.get?.("retry-after")?.trim();
  const delay = value && /^\d+$/.test(value) ? Number(value) * 1000 : Date.parse(value) - Date.now();
  return Number.isFinite(delay)
    ? Math.min(24 * 60 * 60_000, Math.max(SUBSCRIPTION_RETRY_BASE_MS, delay))
    : SUBSCRIPTION_RETRY_BASE_MS;
}

export async function syncKickEventSubscriptions({
  fcmStore,
  fetchFn = globalThis.fetch,
  clientId = process.env.KICK_CLIENT_ID,
  clientSecret = process.env.KICK_CLIENT_SECRET,
  kickApiBaseUrl = "https://api.kick.com",
  logger,
  throttleMs = 250,
  retryDelayMs = 1000,
} = {}) {
  if (!fcmStore || !clientId || !clientSecret) return { synced: 0, added: 0 };

  const activeChannels = fcmStore.getActiveChannels();
  if (activeChannels.length === 0) return { synced: 0, added: 0 };

  const userIds = new Set();
  const unresolvedSlugs = [];

  for (const rawCh of activeChannels) {
    const ch = String(rawCh).trim().toLowerCase();
    if (!ch) continue;
    const cached = channelResolutionCache.get(ch);
    if (cached && cached.expiresAt > Date.now() && cached.userId) {
      userIds.add(cached.userId);
    } else if (/^\d+$/.test(ch)) {
      userIds.add(ch);
    } else if (!isNegativelyCachedChannel(ch)) {
      unresolvedSlugs.push(ch);
    }
  }

  for (const slug of unresolvedSlugs.slice(0, 25)) {
    const res = await resolveKickChannel(slug, { fetchFn, logger });
    if (res && res.userId) {
      userIds.add(res.userId);
    }
  }

  const targetUserIds = Array.from(userIds).filter((id) => /^\d+$/.test(id));
  if (targetUserIds.length === 0) return { synced: 0, added: 0 };

  const appToken = await getKickAppAccessToken({
    fetchFn,
    clientId,
    clientSecret,
    logger,
  });
  if (!appToken) {
    logger?.warn("kick_webhook_sync_skipped_no_app_token");
    return { synced: 0, added: 0, retryAfterMs: SUBSCRIPTION_RETRY_BASE_MS };
  }

  let existingSubscribedIds = new Set();
  try {
    const res = await fetchJsonWithTimeout(fetchFn, `${kickApiBaseUrl}/public/v1/events/subscriptions`, {
      headers: {
        Authorization: `Bearer ${appToken}`,
        Accept: "application/json",
      },
    }, 10000);

    if (res.ok) {
      if (!Array.isArray(res.body?.data)) {
        logger?.warn("kick_webhook_subscriptions_invalid_response");
        return { synced: 0, added: 0, retryAfterMs: SUBSCRIPTION_RETRY_BASE_MS };
      }
      const data = res.body.data;
      for (const sub of data) {
        if (sub?.event === "livestream.status.updated" && sub?.broadcaster_user_id) {
          existingSubscribedIds.add(String(sub.broadcaster_user_id));
        }
      }
    } else {
      logger?.warn({ status: res.status }, "kick_webhook_subscriptions_fetch_failed");
      return { synced: 0, added: 0, ...(res.status === 429 || res.status >= 500
        ? { retryAfterMs: subscriptionRetryDelay(res) } : {}) };
    }
  } catch (err) {
    logger?.warn({ err: err.message }, "kick_webhook_subscriptions_fetch_error");
    return { synced: 0, added: 0, retryAfterMs: SUBSCRIPTION_RETRY_BASE_MS };
  }

  let added = 0;
  let retryAfterMs = null;
  for (const userId of targetUserIds) {
    if (!existingSubscribedIds.has(userId)) {
      if (throttleMs > 0 && added > 0) {
        await new Promise((resolve) => setTimeout(resolve, throttleMs));
      }
      try {
        const payload = {
          method: "POST",
          headers: {
            Authorization: `Bearer ${appToken}`,
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({
            broadcaster_user_id: Number(userId),
            method: "webhook",
            events: [
              {
                name: "livestream.status.updated",
                version: 1,
              },
            ],
          }),
        };

        let subRes = await fetchJsonWithTimeout(fetchFn, `${kickApiBaseUrl}/public/v1/events/subscriptions`, payload, 10000);

        if (subRes.status === 429 && !subRes.headers?.get?.("retry-after")) {
          logger?.warn({ userId }, "kick_webhook_subscription_rate_limited_backing_off");
          if (retryDelayMs > 0) {
            await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
          }
          subRes = await fetchJsonWithTimeout(fetchFn, `${kickApiBaseUrl}/public/v1/events/subscriptions`, payload, 10000);
        }

        if (subRes.ok) {
          added++;
          existingSubscribedIds.add(userId);
          logger?.info({ userId }, "kick_webhook_subscription_created");
        } else {
          logger?.warn({ userId, status: subRes.status, body: subRes.body }, "kick_webhook_subscription_create_failed");
          if (subRes.status === 429 || subRes.status >= 500) {
            retryAfterMs = subscriptionRetryDelay(subRes);
            break;
          }
        }
      } catch (err) {
        logger?.warn({ userId, err: err.message }, "kick_webhook_subscription_create_error");
        retryAfterMs = SUBSCRIPTION_RETRY_BASE_MS;
        break;
      }
    }
  }

  logger?.info({ targetChannels: targetUserIds.length, existing: existingSubscribedIds.size, added },
    retryAfterMs ? "kick_webhook_sync_incomplete" : "kick_webhook_sync_complete");
  return { synced: targetUserIds.length, added, ...(retryAfterMs ? { retryAfterMs } : {}) };
}

const subscriptionSyncStates = new WeakMap();

export function scheduleKickSubscriptionSync(options) {
  if (!options?.fcmStore) return Promise.resolve({ synced: 0, added: 0 });
  let state = subscriptionSyncStates.get(options.fcmStore);
  if (!state) {
    state = { inProgress: null, timer: null, queued: false, failures: 0, result: null };
    subscriptionSyncStates.set(options.fcmStore, state);
  }
  state.options = options;
  if (state.inProgress) {
    state.queued = true;
    return state.inProgress;
  }
  if (state.timer) return Promise.resolve(state.result);

  state.inProgress = (async () => {
    let result;
    try {
      result = await syncKickEventSubscriptions(state.options);
    } catch (err) {
      state.options.logger?.warn({ err: err.message }, "kick_webhook_sync_failed");
      result = { synced: 0, added: 0, retryAfterMs: SUBSCRIPTION_RETRY_BASE_MS };
    }
    state.inProgress = null;
    state.result = result;
    if (result.retryAfterMs) {
      state.queued = false;
      state.failures = result.added > 0 ? 1 : Math.min(state.failures + 1, 5);
      const delayMs = Math.max(result.retryAfterMs,
        Math.min(SUBSCRIPTION_RETRY_MAX_MS, SUBSCRIPTION_RETRY_BASE_MS * 2 ** (state.failures - 1)));
      state.options.logger?.warn({ delayMs, nextRetryAt: new Date(Date.now() + delayMs).toISOString() },
        "kick_webhook_sync_retry_scheduled");
      state.timer = setTimeout(() => {
        state.timer = null;
        scheduleKickSubscriptionSync(state.options).catch(() => {});
      }, delayMs);
      state.timer.unref?.();
    } else {
      state.failures = 0;
      if (state.queued) {
        state.queued = false;
        scheduleKickSubscriptionSync(state.options).catch(() => {});
      }
    }
    return result;
  })();
  return state.inProgress;
}
