// Anonymous usage counters for the Kick OAuth backend.
//
// Storage shape on disk (single JSON object), schema version 2:
//   {
//     "version": 2,
//     "totalInstalls": 42,
//     "devices": { "2026-08": { "<pidHash>": { "v": "1.4.2", "d": 5, "n": 1, "os": "35", "cc": "DE", "s": 3 } } },
//     "accounts": { "2026-08": { "<subHash>": true } },
//     "everSeen": "<concatenated 16-hex pidHash prefixes, install dedup>",
//     "accountsEverSeen": "<concatenated 16-hex aidHash prefixes, reinstall dedup>",
//     "baselineDate": "2026-08-31",
//     "counters": { "2026-08-31": { "endpoints": {...}, "oauth": {...}, "ping": {...}, "account": {...} } }
//   }
//
// Per-device fields: `v` app version, `d` active-day bitmask (1..31), `n`
// new-install-day bitmask, `os` last-reported Android API level, `cc`
// last-reported coarse locale country, `s` last-reported sessions that day,
// `gc` approximated country from the ping request IP (IP itself is never
// persisted; disable with METRICS_GEOIP=off), `t` first-seen day (enables
// install revocation), `am` set when this device registered its account hash
// itself (exempt from revocation).
//
// Months not in `retentionMonths` are pruned on each write and on each stats
// call; daily counters are pruned after `COUNTER_DAYS`. All hashes are SHA-256
// over (raw + salt); no raw identifiers, IPs, or usage traces are persisted and
// the salt is not stored with the data. `everSeen` stores only 64-bit hash
// prefixes so returning devices are not recounted as installs; it is never
// used to track activity and is capped in size. `accountsEverSeen` mirrors
// that for account hashes derived from the ping's one-way `ah` field
// (sha256 of the logged-in user id, salted again server-side) so reinstalls
// by a known account revoke their recent install count instead of inflating
// it. `baselineDate` records when the store first saw traffic; installs
// counted on and shortly after that date include a one-time migration
// baseline of already-existing devices.
//
// Schema 1 files (monthly-rotating pids, no everSeen/counters) are migrated in
// place: existing buckets are kept, everSeen starts empty so every first v2
// ping counts once as an install (one-time baseline shift), then dedup applies.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export const SCHEMA_VERSION = 2;
export const COUNTER_DAYS = 35;
export const EVERSEEN_PREFIX_CHARS = 16;
export const INSTALL_REVOKE_DAYS = 7;
export const MAX_RECENT_CRASH_BUILDS = 32;
export const CRASH_BUILD_PATTERN = /^(\d{4}-\d{2}-\d{2})\|([A-Za-z0-9._+ -]{1,32})\|([1-9]\d{0,9})$/;

export function loadMetricsConfig(env = process.env) {
  const salt = (env.METRICS_SALT || "").trim();
  const accountSalt = (env.METRICS_ACCOUNT_SALT || salt).trim();
  const adminToken = (env.METRICS_ADMIN_TOKEN || "").trim();
  const dataPath = env.METRICS_DATA_FILE
    ? resolve(env.METRICS_DATA_FILE)
    : resolve("./data/metrics.json");
  const retentionMonths = Math.max(1, Number(env.METRICS_RETENTION_MONTHS || 3));
  const maxDevicesPerMonth = Math.max(1, Number(env.METRICS_MAX_DEVICES_PER_MONTH || 100_000));
  const maxEverSeen = Math.max(1000, Number(env.METRICS_MAX_EVERSEEN || 250_000));
  const dashPath = env.METRICS_DASHBOARD_FILE
    ? resolve(env.METRICS_DASHBOARD_FILE)
    : null;
  return {
    enabled: salt.length > 0,
    salt,
    accountSalt,
    adminToken,
    dataPath,
    retentionMonths,
    maxDevicesPerMonth,
    maxEverSeen,
    dashPath,
    geoipEnabled: (env.METRICS_GEOIP || "").trim().toLowerCase() !== "off",
  };
}

function monthKey(date) {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, "0");
  return `${year}-${month}`;
}

function dayKey(date) {
  return date.toISOString().slice(0, 10);
}

function dayIndexUtc(date) {
  return date.getUTCDate();
}

function addMonths(monthString, delta) {
  const [y, m] = monthString.split("-").map(Number);
  const date = new Date(Date.UTC(y, m - 1 + delta, 1));
  return monthKey(date);
}

function hashWithSalt(salt, value) {
  return createHash("sha256").update(salt).update(String(value)).digest("hex");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ah = createHash("sha256").update(a).digest();
  const bh = createHash("sha256").update(b).digest();
  if (ah.length !== bh.length) return false;
  return timingSafeEqual(ah, bh);
}

function emptyState() {
  return {
    version: SCHEMA_VERSION,
    totalInstalls: 0,
    devices: {},
    accounts: {},
    pingAccounts: {},
    everSeen: "",
    accountsEverSeen: "",
    baselineDate: null,
    counters: {},
  };
}

function ensureDir(filePath) {
  const dir = dirname(filePath);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

export function createMetricsStore(options = {}) {
  const { salt, accountSalt, dataPath } = options;
  let { retentionMonths, maxDevicesPerMonth, maxEverSeen } = options;
  if (!Number.isInteger(retentionMonths) || retentionMonths < 1) retentionMonths = 3;
  if (!Number.isInteger(maxDevicesPerMonth) || maxDevicesPerMonth < 1) maxDevicesPerMonth = 100_000;
  if (!Number.isInteger(maxEverSeen) || maxEverSeen < 1000) maxEverSeen = 250_000;
  if (!salt) {
    throw new Error("createMetricsStore: salt is required");
  }
  const accSalt = accountSalt || salt;

  let state = emptyState();
  let everSeenSet = new Set();
  let accountEverSeenSet = new Set();
  let pendingFlush = null;
  const monthCounts = { devices: new Map(), accounts: new Map(), pingAccounts: new Map() };
  const latencySamples = [];
  let latencyIndex = 0;
  const MAX_LATENCY_SAMPLES = 1000;

  function recordUpstreamLatency(durationMs) {
    if (typeof durationMs === "number" && durationMs >= 0) {
      const rounded = Math.round(durationMs);
      if (latencySamples.length < MAX_LATENCY_SAMPLES) {
        latencySamples.push(rounded);
      } else {
        latencySamples[latencyIndex] = rounded;
        latencyIndex = (latencyIndex + 1) % MAX_LATENCY_SAMPLES;
      }
    }
  }

  function computeLatencyPercentiles() {
    if (latencySamples.length === 0) {
      return { p50: null, p90: null, p95: null, p99: null, max: null, avg: null, count: 0 };
    }
    const sorted = [...latencySamples].sort((a, b) => a - b);
    const count = sorted.length;
    const pick = (pct) => sorted[Math.min(count - 1, Math.floor(count * pct))];
    const sum = sorted.reduce((a, b) => a + b, 0);
    return {
      p50: pick(0.5),
      p90: pick(0.9),
      p95: pick(0.95),
      p99: pick(0.99),
      max: sorted[count - 1],
      avg: Math.round(sum / count),
      count,
    };
  }

  if (dataPath && existsSync(dataPath)) {
    try {
      const raw = readFileSync(dataPath, "utf8");
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") {
        state = {
          version: SCHEMA_VERSION,
          totalInstalls: Number(parsed.totalInstalls) || 0,
          devices: parsed.devices && typeof parsed.devices === "object" ? parsed.devices : {},
          accounts: parsed.accounts && typeof parsed.accounts === "object" ? parsed.accounts : {},
          pingAccounts: parsed.pingAccounts && typeof parsed.pingAccounts === "object" ? parsed.pingAccounts : {},
          everSeen: typeof parsed.everSeen === "string" ? parsed.everSeen : "",
          accountsEverSeen: typeof parsed.accountsEverSeen === "string" ? parsed.accountsEverSeen : "",
          baselineDate: typeof parsed.baselineDate === "string" ? parsed.baselineDate : null,
          counters: parsed.counters && typeof parsed.counters === "object" ? parsed.counters : {},
        };
        for (let i = 0; i + EVERSEEN_PREFIX_CHARS <= state.everSeen.length; i += EVERSEEN_PREFIX_CHARS) {
          everSeenSet.add(state.everSeen.slice(i, i + EVERSEEN_PREFIX_CHARS));
        }
        for (let i = 0; i + EVERSEEN_PREFIX_CHARS <= state.accountsEverSeen.length; i += EVERSEEN_PREFIX_CHARS) {
          accountEverSeenSet.add(state.accountsEverSeen.slice(i, i + EVERSEEN_PREFIX_CHARS));
        }
        // First-seen traffic date marks the migration baseline for installs.
        if (!state.baselineDate) {
          const counterDays = Object.keys(state.counters).sort();
          state.baselineDate = counterDays.length > 0 ? counterDays[0] : null;
        }
      }
    } catch (error) {
      // Corrupt store: keep in-memory only, do not overwrite file until we get a successful write.
      state = emptyState();
      // eslint-disable-next-line no-console
      console.warn({ err: { message: error.message } }, "metrics: failed to load state, starting empty");
    }
  }

  function flushSync() {
    if (!dataPath) return;
    const scheduled = pendingFlush;
    try {
      ensureDir(dataPath);
      const tmp = `${dataPath}.tmp`;
      writeFileSync(tmp, JSON.stringify(state), { encoding: "utf8", mode: 0o600 });
      renameSync(tmp, dataPath);
      scheduled?.resolve(true);
    } catch (error) {
      scheduled?.resolve(false);
      throw error;
    } finally {
      if (scheduled) clearTimeout(scheduled.timer);
      pendingFlush = null;
    }
  }

  function scheduleFlush() {
    if (!dataPath) return Promise.resolve(true);
    if (pendingFlush) return pendingFlush.done;
    let resolve;
    const done = new Promise((complete) => { resolve = complete; });
    const timer = setTimeout(() => {
      try {
        flushSync();
      } catch {
        // Swallow: counters are best-effort.
      }
    }, 2_000);
    timer.unref();
    pendingFlush = { timer, done, resolve };
    return done;
  }

  function prune(retention = retentionMonths) {
    const today = new Date();
    const cutoff = addMonths(monthKey(today), -retention);
    for (const key of Object.keys(state.devices)) {
      if (key < cutoff) {
        delete state.devices[key];
        monthCounts.devices.delete(key);
      }
    }
    for (const key of Object.keys(state.accounts)) {
      if (key < cutoff) {
        delete state.accounts[key];
        monthCounts.accounts.delete(key);
      }
    }
    if (state.pingAccounts) {
      for (const key of Object.keys(state.pingAccounts)) {
        if (key < cutoff) {
          delete state.pingAccounts[key];
          monthCounts.pingAccounts.delete(key);
        }
      }
    }
    const counterCutoff = dayKey(new Date(today.getTime() - COUNTER_DAYS * 86_400_000));
    for (const key of Object.keys(state.counters)) {
      if (key < counterCutoff) delete state.counters[key];
    }
  }

  function ensureMonth(month, kind) {
    if (!state[kind]) state[kind] = {};
    if (!state[kind][month]) state[kind][month] = {};
    if (!monthCounts[kind]) monthCounts[kind] = new Map();
    if (!monthCounts[kind].has(month)) monthCounts[kind].set(month, Object.keys(state[kind][month]).length);
    return state[kind][month];
  }

  function noteTraffic(now) {
    if (!state.baselineDate) state.baselineDate = dayKey(now);
  }

  function counterBucket(now) {
    const key = dayKey(now);
    noteTraffic(now);
    if (!state.counters[key]) {
      state.counters[key] = { endpoints: {}, oauth: {}, ping: {}, account: {}, crashes: {}, engineSessions: {}, watchTime: {} };
    }
    const bucket = state.counters[key];
    for (const part of ["endpoints", "oauth", "ping", "account", "crashes", "engineSessions", "watchTime"]) {
      if (!bucket[part] || typeof bucket[part] !== "object") bucket[part] = {};
    }
    return { key, bucket };
  }

  function bump(map, name, field, amount = 1) {
    if (!Object.hasOwn(map, name) || typeof map[name] !== "object" || map[name] === null) {
      map[name] = Object.create(null);
    }
    const current = Object.hasOwn(map[name], field) ? Number(map[name][field]) || 0 : 0;
    map[name][field] = current + amount;
  }

  function bumpPlain(map, name, amount = 1) {
    const current = Object.hasOwn(map, name) ? Number(map[name]) || 0 : 0;
    map[name] = current + amount;
  }

  function countersEndpoint(endpoint, statusCode, detailCode) {
    const { bucket } = counterBucket(new Date());
    const entry = bucket.endpoints;
    if (!Object.hasOwn(entry, endpoint) || typeof entry[endpoint] !== "object" || entry[endpoint] === null) {
      entry[endpoint] = Object.create(null);
    }
    const status = Number(statusCode) || 0;
    if (status >= 200 && status < 400) bump(entry, endpoint, "ok");
    else if (status === 429) bump(entry, endpoint, "limited");
    else if (status >= 500) bump(entry, endpoint, "r5");
    else bump(entry, endpoint, "r4");
    if (detailCode && typeof detailCode === "string") {
      bumpPlain(entry[endpoint], detailCode, 1);
    }
    scheduleFlush();
  }

  function countersHmacRejected(endpoint) {
    const { bucket } = counterBucket(new Date());
    bump(bucket.endpoints, endpoint, "hmac", 1);
    scheduleFlush();
  }

  function countersOauth(code) {
    const { bucket } = counterBucket(new Date());
    bumpPlain(bucket.oauth, code, 1);
    scheduleFlush();
  }

  function countersPing(code) {
    const { bucket } = counterBucket(new Date());
    bumpPlain(bucket.ping, code, 1);
    scheduleFlush();
  }

  function countersAccount(code) {
    const { bucket } = counterBucket(new Date());
    bumpPlain(bucket.account, code, 1);
    scheduleFlush();
  }

  // Returns true only when this device hash was seen for the first time
  // (i.e. it is a genuine new install); false when known or at capacity.
  function markEverSeen(pidHash) {
    const prefix = pidHash.slice(0, EVERSEEN_PREFIX_CHARS);
    if (everSeenSet.has(prefix)) return false;
    if (everSeenSet.size >= maxEverSeen) return false;
    everSeenSet.add(prefix);
    state.everSeen += prefix;
    return true;
  }

  function markAccountEverSeen(aidHash) {
    const prefix = aidHash.slice(0, EVERSEEN_PREFIX_CHARS);
    if (accountEverSeenSet.has(prefix)) return false;
    if (accountEverSeenSet.size >= maxEverSeen) return false;
    accountEverSeenSet.add(prefix);
    state.accountsEverSeen += prefix;
    return true;
  }

  function recordPlaybackErrorBatch(pidHash, batch, now) {
    if (!batch || !/^[0-9a-f]{32}$/.test(batch.id) || !Number.isInteger(batch.count) || batch.count < 1 || batch.count > 100_000) return false;
    const safeIvs = batch.ivs === undefined ? 0 : batch.ivs;
    const safeExo = batch.exo === undefined ? 0 : batch.exo;
    if (!Number.isInteger(safeIvs) || safeIvs < 0 || !Number.isInteger(safeExo) || safeExo < 0 || safeIvs + safeExo > batch.count) {
      return false;
    }
    const date = new Date(`${batch.date}T00:00:00Z`);
    if (!Number.isFinite(date.getTime()) || dayKey(date) !== batch.date || batch.date > dayKey(now)) return false;
    const cutoff = dayKey(new Date(now.getTime() - COUNTER_DAYS * 86_400_000));
    if (batch.date < cutoff) return true; // The batch and its original counter are both outside retention.
    const { bucket } = counterBucket(date);
    const receipts = bucket.playbackErrorReceipts ??= { count: 0, ids: {} };
    const key = hashWithSalt(pidHash, batch.id);
    if (Object.hasOwn(receipts.ids, key)) return true;
    if (receipts.count >= maxDevicesPerMonth) return false;
    receipts.ids[key] = true;
    receipts.count += 1;
    bumpPlain(bucket.engineSessions, "errors", batch.count);
    if (safeIvs > 0) bumpPlain(bucket.engineSessions, "errorsIvs", safeIvs);
    if (safeExo > 0) bumpPlain(bucket.engineSessions, "errorsExo", safeExo);
    return true;
  }

  function recordPing({ pidHash, version, build, clientEpoch, os, cc, sessions, accountAid, geoCountry, pe, c, cb, wt, si, se, pb, abi, lang, signedIn }, now = new Date()) {
    if (typeof pidHash !== "string" || !/^[0-9a-f]{64}$/.test(pidHash)) {
      throw new Error("recordPing: invalid pidHash");
    }
    if (accountAid !== null && accountAid !== undefined && !/^[0-9a-f]{64}$/.test(accountAid)) {
      throw new Error("recordPing: invalid accountAid");
    }
    const serverEpoch = monthKey(now);
    if (clientEpoch !== null && clientEpoch !== undefined && clientEpoch !== serverEpoch) {
      const expectedPrev = addMonths(serverEpoch, -1);
      if (clientEpoch !== expectedPrev) {
        throw new Error("recordPing: epoch mismatch");
      }
    }
    const safeVersion = String(version || "").slice(0, 32) || "unknown";
    const safeBuild = Number.isInteger(build) && build >= 1 && build <= 2_147_483_647 ? build : null;
    const safeOs = typeof os === "string" && /^\d{1,3}$/.test(os) ? os.slice(0, 3) : null;
    const safeCc = typeof cc === "string" && /^[A-Za-z]{2}$/.test(cc) ? cc.toUpperCase() : null;
    const safeGeo = typeof geoCountry === "string" && /^[A-Za-z]{2}$/.test(geoCountry) ? geoCountry.toUpperCase() : null;
    const safeAbi = typeof abi === "string" && /^[A-Za-z0-9._-]{1,16}$/.test(abi) ? abi : null;
    const safeLang = typeof lang === "string" && /^[A-Za-z]{2,3}$/.test(lang) ? lang.toLowerCase() : null;
    const safeSessions = clampInt(sessions, 0, 100_000, null);
    const safePe = (pe === "ivs" || pe === "exo") ? pe : null;
    const safeWt = (wt === "0" || wt === "1" || wt === "2" || wt === "3") ? wt : null;
    const safeCrashes = clampInt(c, 0, 10_000, 0);
    const safeIvsStarts = clampInt(si, 0, 100_000, 0);
    const safeExoStarts = clampInt(se, 0, 100_000, 0);
    const today = dayKey(now);
    const dayBit = 1 << (dayIndexUtc(now) - 1);
    const recordDailyCounters = (entry) => {
      const firstWatchSample = safeWt && ((entry.wd || 0) & dayBit) === 0;
      if (safeCrashes <= 0 && safeIvsStarts <= 0 && safeExoStarts <= 0 && !firstWatchSample) return;
      const { bucket } = counterBucket(now);
      if (safeCrashes > 0) bumpPlain(bucket.crashes, "total", safeCrashes);
      if (safeIvsStarts > 0) bumpPlain(bucket.engineSessions, "ivs", safeIvsStarts);
      if (safeExoStarts > 0) bumpPlain(bucket.engineSessions, "exo", safeExoStarts);
      if (firstWatchSample) {
        entry.wd = (entry.wd || 0) | dayBit;
        bumpPlain(bucket.watchTime, safeWt, 1);
      }
    };
    const recordBuildCoverage = (entry) => {
      if (!Array.isArray(cb)) return;
      // One activity sample per device per UTC day. Crash records also cover builds
      // that crashed before they could send a ping, including before an upgrade.
      if (safeBuild !== null && ((entry.bd || 0) & dayBit) === 0) {
        const key = formatBuildKey({ v: safeVersion, b: safeBuild });
        const builds = entry.ba ??= {};
        builds[key] = (builds[key] || 0) | dayBit;
        entry.bd = (entry.bd || 0) | dayBit;
      }
      if (cb.length === 0) return;
      const oldest = dayKey(new Date(now.getTime() - 30 * 86_400_000));
      const records = new Set(entry.bc || []);
      for (const record of cb.slice(0, MAX_RECENT_CRASH_BUILDS)) {
        if (typeof record !== "string") continue;
        const match = CRASH_BUILD_PATTERN.exec(record);
        if (!match || match[1] < oldest || match[1] > today || Number(match[3]) > 2_147_483_647) continue;
        const date = new Date(`${match[1]}T00:00:00Z`);
        if (Number.isFinite(date.getTime()) && dayKey(date) === match[1]) records.add(record);
      }
      entry.bc = [...records].filter((record) => record.slice(0, 10) >= oldest)
        .sort().reverse().slice(0, MAX_RECENT_CRASH_BUILDS);
    };
    const aidHash = accountAid ? hashWithSalt(accSalt, accountAid) : null;
    const aidPrefix = aidHash ? aidHash.slice(0, EVERSEEN_PREFIX_CHARS) : null;
    const accountKnown = aidPrefix !== null && accountEverSeenSet.has(aidPrefix);
    prune();
    const month = ensureMonth(serverEpoch, "devices");
    const existing = month[pidHash];
    if (!existing && monthCounts.devices.get(serverEpoch) >= maxDevicesPerMonth) {
      const error = new Error("metrics device capacity reached");
      error.status = 429;
      error.code = "metrics_capacity_reached";
      throw error;
    }
    const pingMonth = aidHash ? ensureMonth(serverEpoch, "pingAccounts") : null;
    if (pingMonth && !pingMonth[aidHash] && monthCounts.pingAccounts.get(serverEpoch) >= maxDevicesPerMonth) {
      const error = new Error("metrics ping account capacity reached");
      error.status = 429;
      error.code = "metrics_capacity_reached";
      throw error;
    }
    noteTraffic(now);
    const playbackErrorBatchAccepted = recordPlaybackErrorBatch(pidHash, pb, now);
    if (pingMonth && !pingMonth[aidHash]) {
      pingMonth[aidHash] = true;
      monthCounts.pingAccounts.set(serverEpoch, monthCounts.pingAccounts.get(serverEpoch) + 1);
    }
    const isSignedIn = signedIn === true || Boolean(aidHash);
    if (existing) {
      existing.d |= dayBit;
      if (isSignedIn) existing.li = 1;
      if (safeVersion) {
        if (safeBuild === null && safeVersion !== existing.v) delete existing.b;
        existing.v = safeVersion;
      }
      if (safeBuild !== null) existing.b = safeBuild;
      if (safeOs) existing.os = safeOs;
      if (safeCc) existing.cc = safeCc;
      if (safeGeo) existing.gc = safeGeo;
      if (safeAbi) existing.abi = safeAbi;
      if (safeLang) existing.lang = safeLang;
      if (safePe) existing.pe = safePe;
      if (safeWt && (!existing.wt || Number(safeWt) > Number(existing.wt))) {
        existing.wt = safeWt;
      }
      if (safeSessions !== null) existing.s = safeSessions;
      recordDailyCounters(existing);
      recordBuildCoverage(existing);
      // Reinstall revocation: a recently counted install whose account turns
      // out to be a pre-existing one (device was not logged in on first ping)
      // gives its install count back.
      if (
        accountKnown &&
        existing.n &&
        !existing.am &&
        existing.t &&
        now.getTime() - Date.parse(`${existing.t}T00:00:00Z`) <= INSTALL_REVOKE_DAYS * 86_400_000
      ) {
        state.totalInstalls = Math.max(0, state.totalInstalls - 1);
        existing.n = 0;
      }
      if (aidPrefix && !accountKnown) {
        markAccountEverSeen(aidHash);
        existing.am = 1;
      }
      scheduleFlush();
      return { isNewInstall: false, month: serverEpoch, playbackErrorBatchAccepted };
    }
    const entry = { v: safeVersion, d: dayBit, t: today };
    if (isSignedIn) entry.li = 1;
    if (safeBuild !== null) entry.b = safeBuild;
    if (safeOs) entry.os = safeOs;
    if (safeCc) entry.cc = safeCc;
    if (safeGeo) entry.gc = safeGeo;
    if (safeAbi) entry.abi = safeAbi;
    if (safeLang) entry.lang = safeLang;
    if (safePe) entry.pe = safePe;
    if (safeWt) entry.wt = safeWt;
    if (safeSessions !== null) entry.s = safeSessions;
    recordDailyCounters(entry);
    recordBuildCoverage(entry);
    if (accountKnown) {
      // A device whose account is already known is a reinstall or an
      // additional device of an existing user, not a new install.
    } else {
      if (markEverSeen(pidHash)) {
        entry.n = dayBit;
        state.totalInstalls += 1;
      }
      if (aidPrefix) {
        markAccountEverSeen(aidHash);
        entry.am = 1;
      }
    }
    // If everSeen is at capacity the device is recorded for activity but not
    // counted as an install; install totals become best-effort at that point.
    month[pidHash] = entry;
    monthCounts.devices.set(serverEpoch, monthCounts.devices.get(serverEpoch) + 1);
    scheduleFlush();
    return { isNewInstall: Boolean(entry.n), month: serverEpoch, playbackErrorBatchAccepted };
  }

  function recordAccount({ sub }, now = new Date()) {
    if (typeof sub !== "string" || sub.length === 0) {
      throw new Error("recordAccount: invalid sub");
    }
    const subHash = hashSub(sub);
    const aidHash = hashWithSalt(accSalt, createHash("sha256").update(sub).digest("hex"));
    markAccountEverSeen(aidHash);
    noteTraffic(now);
    prune();
    const month = ensureMonth(monthKey(now), "accounts");
    if (month[subHash]) return { isNewSession: false };
    if (monthCounts.accounts.get(monthKey(now)) >= maxDevicesPerMonth) {
      const error = new Error("metrics account capacity reached");
      error.status = 429;
      error.code = "metrics_capacity_reached";
      throw error;
    }
    month[subHash] = true;
    monthCounts.accounts.set(monthKey(now), monthCounts.accounts.get(monthKey(now)) + 1);
    scheduleFlush();
    return { isNewSession: true };
  }

  function hashSub(rawSub) {
    return hashWithSalt(accSalt, rawSub);
  }

  function hashPid(rawPid) {
    return hashWithSalt(salt, rawPid);
  }

  function isKnownPid(pidHash) {
    if (typeof pidHash !== "string" || pidHash.length < EVERSEEN_PREFIX_CHARS) return false;
    if (everSeenSet.has(pidHash.slice(0, EVERSEEN_PREFIX_CHARS))) return true;
    for (const bucket of Object.values(state.devices)) {
      if (bucket && Object.hasOwn(bucket, pidHash)) return true;
    }
    return false;
  }

  function buildDauSeries(stateRef, now, days) {
    const today = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const dayCountsByMonth = {};
    const newCountsByMonth = {};

    // Single-pass bitmask aggregation per active month bucket: O(N) instead of O(days * N)
    for (const [month, bucket] of Object.entries(stateRef.devices)) {
      if (!bucket) continue;
      const counts = new Uint32Array(32);
      const newCounts = new Uint32Array(32);
      for (const entry of Object.values(bucket)) {
        if (!entry || !entry.d) continue;
        const mask = entry.d;
        for (let day = 1; day <= 31; day++) {
          if ((mask & (1 << (day - 1))) !== 0) counts[day]++;
        }
        const newMask = entry.n || 0;
        for (let day = 1; day <= 31; day++) {
          if ((newMask & (1 << (day - 1))) !== 0) newCounts[day]++;
        }
      }
      dayCountsByMonth[month] = counts;
      newCountsByMonth[month] = newCounts;
    }

    const series = [];
    for (let offset = days - 1; offset >= 0; offset -= 1) {
      const d = new Date(today);
      d.setUTCDate(today.getUTCDate() - offset);
      const m = monthKey(d);
      const day = dayIndexUtc(d);
      const dau = dayCountsByMonth[m] ? dayCountsByMonth[m][day] : 0;
      const fresh = newCountsByMonth[m] ? newCountsByMonth[m][day] : 0;
      const dateStr = d.toISOString().slice(0, 10);
      const pingBucket = stateRef.counters && stateRef.counters[dateStr] && stateRef.counters[dateStr].ping;
      const filteredEmulator = (pingBucket && pingBucket.filtered_emulator) || 0;
      const filteredBurst = (pingBucket && pingBucket.filtered_burst) || 0;
      series.push({
        date: dateStr,
        dau,
        new: fresh,
        returning: Math.max(0, dau - fresh),
        filteredEmulator,
        filteredBurst,
        filtered: filteredEmulator + filteredBurst,
      });
    }
    return series;
  }

  function formatBuildKey(entry) {
    const v = entry.v || "unknown";
    return entry.b ? `${v} (b${entry.b})` : `${v} (legacy)`;
  }

  function dayMasksByMonth(now, windowDays) {
    const masksByMonth = new Map();
    for (let offset = 0; offset < windowDays; offset += 1) {
      const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
      d.setUTCDate(d.getUTCDate() - offset);
      const month = monthKey(d);
      const dayBit = 1 << (dayIndexUtc(d) - 1);
      masksByMonth.set(month, (masksByMonth.get(month) || 0) | dayBit);
    }
    return masksByMonth;
  }

  function computeWeeklyActive(masksByMonth) {
    const active = new Set();
    const buildCounts = Object.create(null);
    // masksByMonth iterates newest month first, so devices spanning a month boundary
    // keep their latest build label and are counted once.
    for (const [month, mask] of masksByMonth) {
      const bucket = state.devices[month];
      if (!bucket) continue;
      for (const [hash, entry] of Object.entries(bucket)) {
        if (!entry || (entry.d & mask) === 0 || active.has(hash)) continue;
        active.add(hash);
        const buildKey = formatBuildKey(entry);
        buildCounts[buildKey] = (buildCounts[buildKey] || 0) + 1;
      }
    }
    return { count: active.size, buildCounts };
  }

  function computeBuildCrashHealth(now, weekMasks, todayBit) {
    const month = monthKey(now);
    const today = dayKey(now);
    const weekStart = dayKey(new Date(now.getTime() - 6 * 86_400_000));
    const windows = { dau: new Map(), wau: new Map(), mau: new Map() };
    function add(window, build, pid, crashed) {
      const builds = windows[window];
      if (!builds.has(build)) builds.set(build, { devices: new Set(), crashed: new Set() });
      const counts = builds.get(build);
      counts.devices.add(pid);
      if (crashed) counts.crashed.add(pid);
    }
    for (const [entryMonth, weekMask] of weekMasks) {
      for (const [pid, entry] of Object.entries(state.devices[entryMonth] || {})) {
        if (!entry) continue;
        if (entry.ba) {
          for (const [build, mask] of Object.entries(entry.ba)) {
            if (entryMonth === month && mask) add("mau", build, pid, false);
            if (entryMonth === month && (mask & todayBit)) add("dau", build, pid, false);
            if (mask & weekMask) add("wau", build, pid, false);
          }
        }
        for (const record of entry.bc || []) {
          const [day, version, code] = record.split("|");
          if (day > today || (day < weekStart && !day.startsWith(`${month}-`))) continue;
          const build = formatBuildKey({ v: version, b: Number(code) });
          if (day.startsWith(`${month}-`)) add("mau", build, pid, true);
          if (day === today) add("dau", build, pid, true);
          if (day >= weekStart) add("wau", build, pid, true);
        }
      }
    }
    return Object.fromEntries(Object.entries(windows).map(([window, builds]) => [window,
      Object.fromEntries([...builds].map(([build, counts]) => [build, {
        devices: counts.devices.size, crashed: counts.crashed.size,
      }])),
    ]));
  }

  function rollupCounters(now, days) {
    const rollup = { endpoints: {}, oauth: {}, ping: {}, account: {}, crashes: {}, engineSessions: {}, watchTime: {} };
    for (let offset = 0; offset < days; offset += 1) {
      const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
      d.setUTCDate(d.getUTCDate() - offset);
      const bucket = state.counters[dayKey(d)];
      if (!bucket) continue;
      for (const part of Object.keys(rollup)) {
        const source = bucket[part] || {};
        for (const [name, value] of Object.entries(source)) {
          if (typeof value !== "object" || value === null) {
            rollup[part][name] = (Number(rollup[part][name]) || 0) + (Number(value) || 0);
            continue;
          }
          if (!rollup[part][name] || typeof rollup[part][name] !== "object") rollup[part][name] = {};
          for (const [field, fieldValue] of Object.entries(value)) {
            rollup[part][name][field] = (rollup[part][name][field] || 0) + (Number(fieldValue) || 0);
          }
        }
      }
    }
    return rollup;
  }

  function computeRetention(now, days = 30) {
    const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    // pidHash -> { month -> day bitmask }, so cohorts can be followed across
    // month boundaries (same pidHash appears once per month bucket).
    const activityByDevice = new Map();
    const cohorts = new Map();
    for (const [month, bucket] of Object.entries(state.devices)) {
      if (!bucket) continue;
      for (const [pidHash, entry] of Object.entries(bucket)) {
        if (!entry) continue;
        let masks = activityByDevice.get(pidHash);
        if (!masks) {
          masks = {};
          activityByDevice.set(pidHash, masks);
        }
        masks[month] = entry.d || 0;
        const installMask = entry.n || 0;
        if (installMask) {
          for (let day = 1; day <= 31; day++) {
            if ((installMask & (1 << (day - 1))) !== 0) {
              const dateKey = `${month}-${String(day).padStart(2, "0")}`;
              let members = cohorts.get(dateKey);
              if (!members) {
                members = new Set();
                cohorts.set(dateKey, members);
              }
              members.add(pidHash);
            }
          }
        }
      }
    }
    const series = [];
    for (let offset = days - 1; offset >= 0; offset -= 1) {
      const cohortDay = new Date(today - offset * 86_400_000);
      const dateKey = cohortDay.toISOString().slice(0, 10);
      const members = cohorts.get(dateKey);
      if (!members || members.size === 0) continue;
      const rate = (offsetDays) => {
        const target = offsetDays * 86_400_000;
        if (cohortDay.getTime() + target > today) return null;
        const targetDate = new Date(cohortDay.getTime() + target);
        const m = monthKey(targetDate);
        const dayBit = 1 << (dayIndexUtc(targetDate) - 1);
        let active = 0;
        for (const pidHash of members) {
          const masks = activityByDevice.get(pidHash);
          if (masks && (masks[m] & dayBit) !== 0) active += 1;
        }
        return Math.round((active / members.size) * 1000) / 10;
      };
      series.push({ date: dateKey, size: members.size, d1: rate(1), d7: rate(7), d30: rate(30) });
    }
    return series;
  }

  function computeStats(now = new Date(), days = 60, { fcm, system } = {}) {
    prune();
    const seriesDays = clampInt(days, 1, 90, 60);
    const month = monthKey(now);
    const devicesBucket = state.devices[month] || {};
    const accountsBucket = state.accounts[month] || {};
    const pingAccountsBucket = state.pingAccounts ? (state.pingAccounts[month] || {}) : {};
    const todayBit = 1 << (dayIndexUtc(now) - 1);
    let dauToday = 0;
    let newToday = 0;
    let sessionsToday = 0;
    let signedInPingDevicesMau = 0;
    const versions = Object.create(null);
    const buildCounts = Object.create(null);
    const buildCountsDau = Object.create(null);
    const osCounts = Object.create(null);
    const abiCounts = Object.create(null);
    const langCounts = Object.create(null);
    const countryCounts = Object.create(null);
    const geoCountryCounts = Object.create(null);
    const playerEngines = { ivs: 0, exo: 0 };
    const watchTime = { "0": 0, "1": 0, "2": 0, "3": 0 };
    for (const entry of Object.values(devicesBucket)) {
      if (!entry) continue;
      const v = entry.v || "unknown";
      const buildKey = formatBuildKey(entry);
      if ((entry.d & todayBit) !== 0) {
        dauToday += 1;
        if (((entry.n || 0) & todayBit) !== 0) newToday += 1;
        sessionsToday += clampInt(entry.s, 0, 100_000, 0);
        buildCountsDau[buildKey] = (buildCountsDau[buildKey] || 0) + 1;
      }
      versions[v] = (versions[v] || 0) + 1;
      buildCounts[buildKey] = (buildCounts[buildKey] || 0) + 1;
      const osKey = entry.os || "unknown";
      osCounts[osKey] = (osCounts[osKey] || 0) + 1;
      if (entry.abi) abiCounts[entry.abi] = (abiCounts[entry.abi] || 0) + 1;
      if (entry.lang) langCounts[entry.lang] = (langCounts[entry.lang] || 0) + 1;
      const ccKey = entry.cc || "unknown";
      countryCounts[ccKey] = (countryCounts[ccKey] || 0) + 1;
      const gcKey = entry.gc || "unknown";
      geoCountryCounts[gcKey] = (geoCountryCounts[gcKey] || 0) + 1;
      if (entry.pe && Object.hasOwn(playerEngines, entry.pe)) {
        playerEngines[entry.pe]++;
      }
      if (entry.li === 1) signedInPingDevicesMau += 1;
      if (entry.wt && Object.hasOwn(watchTime, entry.wt)) {
        watchTime[entry.wt]++;
      }
    }
    const mau = Object.keys(devicesBucket).length;
    const accountsMau = Object.keys(accountsBucket).length;
    const pingAccountsMau = Object.keys(pingAccountsBucket).length;
    const dauSeries = buildDauSeries(state, now, seriesDays);
    const toRanked = (counts) =>
      Object.entries(counts)
        .map(([label, count]) => ({ label, count }))
        .sort((a, b) => b.count - a.count);

    let dataFileSizeKb = null;
    if (dataPath && existsSync(dataPath)) {
      try {
        dataFileSizeKb = Math.round(statSync(dataPath).size / 1024);
      } catch {}
    }
    const storage = {
      dataFileSizeKb,
      totalDevicesEverSeen: everSeenSet.size,
      maxEverSeen,
      maxDevicesPerMonth,
    };

    const weekMasks = dayMasksByMonth(now, 7);
    const weekly = computeWeeklyActive(weekMasks);

    return {
      generatedAt: now.toISOString(),
      currentMonth: month,
      totalInstalls: state.totalInstalls,
      baselineDate: state.baselineDate,
      mau,
      wau: weekly.count,
      dauToday,
      newToday,
      sessionsToday,
      stickiness: mau > 0 ? Math.round((dauToday / mau) * 1000) / 1000 : 0,
      accountsMau,
      pingAccountsMau,
      signedInPingDevicesMau,
      telemetryCoverage: null,
      versions: Object.entries(versions)
        .map(([version, count]) => ({ version, count }))
        .sort((a, b) => b.count - a.count),
      builds: toRanked(buildCounts),
      buildsDau: toRanked(buildCountsDau),
      buildsWau: toRanked(weekly.buildCounts),
      buildCrashHealth: computeBuildCrashHealth(now, weekMasks, todayBit),
      os: toRanked(osCounts),
      abis: toRanked(abiCounts),
      languages: toRanked(langCounts),
      countries: toRanked(countryCounts),
      geoCountries: toRanked(geoCountryCounts),
      playerEngines: [
        { label: "Amazon IVS", code: "ivs", count: playerEngines.ivs },
        { label: "Media3 / ExoPlayer", code: "exo", count: playerEngines.exo },
      ],
      watchTime: [
        { label: "< 15 min", code: "0", count: watchTime["0"] },
        { label: "15 min – 1 hr", code: "1", count: watchTime["1"] },
        { label: "1 hr – 3 hr", code: "2", count: watchTime["2"] },
        { label: "3 hr or more", code: "3", count: watchTime["3"] },
      ],
      upstreamLatency: computeLatencyPercentiles(),
      storage,
      fcm: fcm || null,
      system: system || null,
      dauSeries,
      retention: computeRetention(now, 30),
      counters: {
        today: rollupCounters(now, 1),
        week: rollupCounters(now, 7),
      },
    };
  }

  function close() {
    try {
      flushSync();
    } catch {
      // ignore
    }
  }

  return {
    recordPing,
    recordAccount,
    recordUpstreamLatency,
    hashSub,
    hashPid,
    isKnownPid,
    computeStats,
    countersEndpoint,
    countersHmacRejected,
    countersOauth,
    countersPing,
    countersAccount,
    prune,
    flushSync,
    waitForFlush: scheduleFlush,
    close,
    get state() {
      return state;
    },
  };
}

export function requireAdminToken(metricsConfig) {
  return function checkAdmin(req, res, next) {
    if (!metricsConfig.adminToken) {
      return res.status(404).json({ code: "not_found", message: "Not found" });
    }
    const header = String(req.get("authorization") || "");
    const provided = header.toLowerCase().startsWith("bearer ")
      ? header.slice(7).trim()
      : String(req.get("x-admin-token") || "").trim();
    if (!safeEqual(provided, metricsConfig.adminToken)) {
      return res.status(401).json({ code: "unauthorized", message: "Invalid admin token" });
    }
    return next();
  };
}

export function generateSalt(byteCount = 32) {
  return randomBytes(byteCount).toString("hex");
}

const EMULATOR_UA_PATTERN =
  /\b(sdk_gphone(?:64)?(?:_[a-z0-9_]+)?|generic_x86(?:_64)?|android sdk built for|vbox86p?|cuttlefish|cutf_cvm|vsoc_x86(?:_64)?)\b/i;

export function isEmulatorUserAgent(userAgent) {
  return typeof userAgent === "string" && EMULATOR_UA_PATTERN.test(userAgent);
}

// Normalizes IPv4-mapped IPv6 addresses to IPv4 and collapses native IPv6
// addresses to their /64 prefix so a single cloud VM cannot rotate host bits
// within its /64 allocation to bypass the burst limiter.
export function normalizeBurstKey(rawIp) {
  const ip = String(rawIp || "").trim().replace(/^::ffff:/i, "").toLowerCase();
  if (!ip) return "";
  if (!ip.includes(":")) return ip;
  const noZone = ip.split("%")[0];
  const [leftRaw, rightRaw] = noZone.split("::");
  const left = leftRaw ? leftRaw.split(":").filter(Boolean) : [];
  const right = rightRaw ? rightRaw.split(":").filter(Boolean) : [];
  const missing = Math.max(0, 8 - left.length - right.length);
  const full = noZone.includes("::")
    ? [...left, ...Array(missing).fill("0"), ...right]
    : left;
  if (full.length !== 8) return noZone;
  return `${full.slice(0, 4).map((h) => h.padStart(4, "0")).join(":")}::/64`;
}

// Transient in-memory sliding window that caps brand-new unseen PIDs per IP
// (or IPv6 /64) without ever persisting raw IP addresses. Returning devices
// bypass this check so households, CGNAT, and VPN exit nodes are unaffected.
export function createNewInstallBurstLimiter({
  maxPerIp = 3,
  windowMs = 60 * 60 * 1000,
  maxTrackedIps = 10_000,
} = {}) {
  const recentByIp = new Map();

  function pruneAndGet(key, nowMs) {
    const cutoff = nowMs - windowMs;
    const existing = recentByIp.get(key);
    return existing ? existing.filter((ts) => ts > cutoff) : [];
  }

  function touch(key, recent) {
    recentByIp.delete(key);
    recentByIp.set(key, recent);
    if (recentByIp.size > maxTrackedIps) {
      const oldestKey = recentByIp.keys().next().value;
      if (oldestKey !== undefined) recentByIp.delete(oldestKey);
    }
  }

  return {
    retryAfterMs(rawIp, nowMs = Date.now()) {
      const key = normalizeBurstKey(rawIp);
      if (!key) return 0;
      const recent = pruneAndGet(key, nowMs);
      if (recent.length >= maxPerIp) {
        touch(key, recent);
        return recent[recent.length - maxPerIp] + windowMs - nowMs;
      }
      if (recent.length === 0) {
        recentByIp.delete(key);
      } else {
        recentByIp.set(key, recent);
      }
      return 0;
    },
    record(rawIp, nowMs = Date.now()) {
      const key = normalizeBurstKey(rawIp);
      if (!key) return;
      const recent = pruneAndGet(key, nowMs);
      recent.push(nowMs);
      touch(key, recent);
    },
  };
}

export { safeEqual, hashWithSalt };
