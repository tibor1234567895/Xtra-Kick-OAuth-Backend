import "dotenv/config";
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import pino from "pino";
import pinoHttp from "pino-http";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { isIP } from "node:net";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import geoip from "geoip-country";
import { crashReportSchema, createCrashReportStore } from "./crash-reports.js";
import {
  CRASH_BUILD_PATTERN,
  MAX_RECENT_CRASH_BUILDS,
  createMetricsStore,
  createNewInstallBurstLimiter,
  isEmulatorUserAgent,
  loadMetricsConfig,
  requireAdminToken,
} from "./metrics.js";
import {
  channelResolutionCache,
  createFcmStore,
  createLiveStreamPoller,
  createPusherRelay,
  getKickPublicKey,
  handleWebhookLiveEvent,
  initFirebaseMessaging,
  isNegativelyCachedChannel,
  loadFcmConfig,
  resolveKickBroadcasterUserIds,
  resolveKickChannel,
  scheduleKickSubscriptionSync,
  verifyKickWebhookSignature,
} from "./fcm.js";
import { SLUG_REGEX, UUID_V7_REGEX, createSubVodMintClient } from "./subvod-mint.js";
import { createSubVodStore } from "./subvod-store.js";
import { createSubVodFallback } from "./subvod-fallback.js";
import { createSubVodCapture } from "./subvod-capture.js";

const KICK_TOKEN_URL = "https://id.kick.com/oauth/token";
const KICK_REVOKE_URL = "https://id.kick.com/oauth/revoke";
const KICK_INTROSPECT_URL = "https://id.kick.com/oauth/token/introspect";
const TIMEOUT_MESSAGE = "Kick OAuth request timed out";
const REDACTED = "[REDACTED]";

export const redactPaths = [
  "req.headers.authorization",
  "req.headers['x-admin-token']",
  "req.body.code_verifier",
  "req.body.refresh_token",
  "req.body.code",
  "req.body.codeVerifier",
  "req.body.refreshToken",
  "req.body.token",
  "res.body.access_token",
  "res.body.refresh_token",
  "res.body.token",
  "access_token",
  "refresh_token",
  "token",
  "code",
  "codeVerifier",
  "refreshToken",
  "client_secret",
  "clientSecret",
];

function parseBoundedInt(raw, name, defaultVal, min, max) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return defaultVal;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

function isBlockedIpv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true; // unspecified, RFC1918, loopback, multicast/reserved
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking RFC2544
  return false;
}

function isBlockedFallbackHost(hostname) {
  const host = String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    return true;
  }
  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    return isBlockedIpv4(host);
  }
  if (ipVersion === 6) {
    if (host === "::" || host === "::1") return true;
    // IPv4-mapped IPv6 (both dotted ::ffff:127.0.0.1 and hex-normalized ::ffff:7f00:1)
    if (host.startsWith("::ffff:")) {
      const rest = host.slice(7);
      if (isIP(rest) === 4) return isBlockedIpv4(rest);
      const hexPair = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest);
      if (hexPair) {
        const hi = Number.parseInt(hexPair[1], 16);
        const lo = Number.parseInt(hexPair[2], 16);
        const mapped = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isBlockedIpv4(mapped);
      }
      return true;
    }
    // Deprecated IPv4-compatible IPv6 ::/96 (::127.0.0.1, ::7f00:1, or ::100)
    if (/^::(?:\d+\.\d+\.\d+\.\d+|[0-9a-f]{1,4}(?::[0-9a-f]{1,4})?)$/i.test(host)) {
      return true;
    }
    // NAT64 well-known 64:ff9b::/96 & local-use 64:ff9b:1::/48, discard 100::/64
    if (/^64:ff9b(?::1)?:/i.test(host) || /^100::/i.test(host)) {
      return true;
    }
    // Unique local fc00::/7, link-local fe80::/10, multicast ff00::/8
    if (/^f[cd][0-9a-f]{0,2}:/i.test(host) || /^fe[89ab][0-9a-f]?:/i.test(host) || /^ff[0-9a-f]{0,2}:/i.test(host)) {
      return true;
    }
    return false;
  }
  return false;
}

function loadSubVodConfig(env) {
  const captureEnabled = String(env.SUBVOD_CAPTURE_ENABLED || "false").trim().toLowerCase() === "true";
  const dataDir = String(env.SUBVOD_DATA_DIR || "./data/subvod").trim() || "./data/subvod";
  const fallbackUrlRaw = String(env.SUBVOD_FALLBACK_URL || "").trim();
  let fallbackUrl = "";
  if (fallbackUrlRaw) {
    let parsed;
    try {
      parsed = new URL(fallbackUrlRaw);
    } catch {
      throw new Error("SUBVOD_FALLBACK_URL must be a valid https:// URL without credentials");
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      fallbackUrlRaw.includes("?") ||
      fallbackUrlRaw.includes("#") ||
      isBlockedFallbackHost(parsed.hostname)
    ) {
      throw new Error("SUBVOD_FALLBACK_URL must be a valid public https:// URL without credentials");
    }
    fallbackUrl = parsed.toString().replace(/\/+$/, "");
  }
  return {
    captureEnabled,
    dataDir,
    fallbackUrl,
    captureConcurrency: parseBoundedInt(env.SUBVOD_CAPTURE_CONCURRENCY, "SUBVOD_CAPTURE_CONCURRENCY", 4, 1, 16),
    captureBudgetPerMin: parseBoundedInt(env.SUBVOD_CAPTURE_BUDGET_PER_MIN, "SUBVOD_CAPTURE_BUDGET_PER_MIN", 60, 1, 600),
    slugCooldownSec: parseBoundedInt(env.SUBVOD_SLUG_COOLDOWN_SEC, "SUBVOD_SLUG_COOLDOWN_SEC", 60, 0, 3600),
    queueMax: parseBoundedInt(env.SUBVOD_QUEUE_MAX, "SUBVOD_QUEUE_MAX", 100, 10, 1000),
    reportDistinctSlugsPerHour: parseBoundedInt(
      env.SUBVOD_REPORT_DISTINCT_SLUGS_PER_HOUR,
      "SUBVOD_REPORT_DISTINCT_SLUGS_PER_HOUR",
      120,
      1,
      1000
    ),
    lookupLimit: parseBoundedInt(env.SUBVOD_LOOKUP_LIMIT, "SUBVOD_LOOKUP_LIMIT", 120, 1, 1000),
    reportLimit: parseBoundedInt(env.SUBVOD_REPORT_LIMIT, "SUBVOD_REPORT_LIMIT", 30, 1, 1000),
    fallbackBudgetPerMin: parseBoundedInt(
      env.SUBVOD_FALLBACK_BUDGET_PER_MIN,
      "SUBVOD_FALLBACK_BUDGET_PER_MIN",
      30,
      1,
      600
    ),
    maxEntries: parseBoundedInt(env.SUBVOD_MAX_ENTRIES, "SUBVOD_MAX_ENTRIES", 250_000, 100, 2_000_000),
  };
}

export function loadConfig(env = process.env) {
  const logger = pino({
    level: env.LOG_LEVEL || "info",
    redact: { paths: redactPaths, censor: REDACTED },
  });

  const port = Number(env.PORT || 8080);
  const upstreamTimeoutMs = Number(env.UPSTREAM_TIMEOUT_MS || 10_000);
  const allowedRedirectUris = parseAllowedRedirectUris(env.ALLOWED_REDIRECT_URIS);
  const appHmacSecret = (env.APP_HMAC_SECRET || "").trim();
  const allowUnauthenticatedOAuth = env.ALLOW_UNAUTHENTICATED_OAUTH === "true";
  const hmacToleranceSeconds = Number(env.HMAC_TIMESTAMP_TOLERANCE_SECONDS || 300);
  const metrics = loadMetricsConfig(env);
  const fcm = loadFcmConfig(env);

  if (!Number.isInteger(port) || port <= 0) {
    throw new Error("PORT must be a positive integer");
  }
  if (!Number.isInteger(upstreamTimeoutMs) || upstreamTimeoutMs <= 0) {
    throw new Error("UPSTREAM_TIMEOUT_MS must be a positive integer");
  }
  if (!Number.isInteger(hmacToleranceSeconds) || hmacToleranceSeconds <= 0) {
    throw new Error("HMAC_TIMESTAMP_TOLERANCE_SECONDS must be a positive integer");
  }
  if (!env.KICK_CLIENT_ID || !env.KICK_CLIENT_SECRET) {
    throw new Error("KICK_CLIENT_ID and KICK_CLIENT_SECRET are required");
  }
  if (allowedRedirectUris.size === 0) {
    throw new Error("ALLOWED_REDIRECT_URIS must contain at least one HTTPS URI");
  }
  if (!appHmacSecret && !allowUnauthenticatedOAuth) {
    throw new Error("APP_HMAC_SECRET is required unless ALLOW_UNAUTHENTICATED_OAUTH=true");
  }

  const subvod = loadSubVodConfig(env);

  return {
    port,
    logger,
    kickClientId: env.KICK_CLIENT_ID,
    kickClientSecret: env.KICK_CLIENT_SECRET,
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    upstreamTimeoutMs,
    allowedRedirectUris,
    appHmacSecret,
    allowUnauthenticatedOAuth,
    hmacToleranceSeconds,
    metrics,
    fcm,
    subvod,
  };
}

export const KNOWN_ENDPOINTS = new Set([
  "POST /v1/kick/oauth/exchange",
  "POST /v1/kick/oauth/refresh",
  "POST /v1/kick/oauth/revoke",
  "POST /v1/kick/oauth/introspect",
  "POST /v1/metrics/ping",
  "POST /v1/metrics/crash",
  "POST /v1/metrics/crash/dismiss",
  "POST /v1/metrics/crash/min-build",
  "GET /v1/metrics/stats",
  "GET /v1/metrics/dashboard",
  "GET /v1/metrics/dashboard/v2",
  "POST /v1/fcm/subscribe",
  "POST /v1/fcm/unsubscribe",
  "GET /v1/fcm/stats",
  "GET /v1/vod/:id",
  "POST /v1/vod/report",
  "GET /v1/vod/stats",
  "POST /v1/vod/fallback",
  "GET /healthz",
  "POST /api/events/webhook",
  "POST /v1/events/webhook",
]);

export function bucketEndpoint(method, originalUrl, { normalize = false } = {}) {
  let pathname;
  try {
    pathname = new URL(originalUrl, "http://internal").pathname;
  } catch {
    return "OTHER / 404";
  }
  const candidatePath = normalize
    ? pathname.replace(/\/$/, "").toLowerCase()
    : pathname;
  const upperMethod = String(method || "").toUpperCase();
  const exact = `${upperMethod} ${candidatePath}`;
  if (KNOWN_ENDPOINTS.has(exact)) return exact;
  if (upperMethod === "GET" || upperMethod === "HEAD") {
    const vodPath = pathname.replace(/\/$/, "").toLowerCase();
    if (vodPath === "/v1/vod/stats") return "GET /v1/vod/stats";
    if (/^\/v1\/vod\/[^/]+$/.test(vodPath)) return "GET /v1/vod/:id";
  }
  return "OTHER / 404";
}

const BLOCKED_PROBE_REGEX = /(\.env|\.git|\.php|\.bak|\.asp|\.jsp|graphql|wp-admin|phpmyadmin|\.\.)/i;

function isCrashReportRequest(req) {
  return /^\/v1\/metrics\/crash\/?$/i.test(req.path);
}

function isSubVodReportRequest(req) {
  return /^\/v1\/vod\/report\/?$/i.test(req.path);
}

function isSubVodLookupRequest(req) {
  return (
    (req.method === "GET" || req.method === "HEAD") &&
    /^\/v1\/vod\/[^/]+\/?$/i.test(req.path) &&
    !/^\/v1\/vod\/stats\/?$/i.test(req.path)
  );
}

export function createApp(config, deps = {}) {
  const app = express();
  const upstreamFetch = deps.fetch || globalThis.fetch;

  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);
  const generalLimiter = createLimiter(180);
  const webhookLimiter = createLimiter(600);
  app.use((req, res, next) => {
    const webhook = req.method === "POST" && /^\/(?:api|v1)\/events\/webhook\/?$/i.test(req.path);
    return (webhook ? webhookLimiter : generalLimiter)(req, res, next);
  });
  app.use(helmet({ contentSecurityPolicy: false }));

  const metrics = deps.metrics || (config.metrics?.enabled
    ? createMetricsStore({
        salt: config.metrics.salt,
        accountSalt: config.metrics.accountSalt,
        dataPath: config.metrics.dataPath,
        retentionMonths: config.metrics.retentionMonths,
        maxDevicesPerMonth: config.metrics.maxDevicesPerMonth,
        maxEverSeen: config.metrics.maxEverSeen,
      })
    : null);

  if (metrics) {
    app.use((req, res, next) => {
      // Browsers request this on every dashboard visit; counting it would
      // pollute the unmatched-path row with the owner's own traffic.
      if (req.method === "GET" && req.path === "/favicon.ico") return next();
      const endpoint = bucketEndpoint(req.method, req.originalUrl);
      res.on("finish", () => {
        try {
          metrics.countersEndpoint(endpoint, res.locals.metricsStatus ?? res.statusCode);
        } catch {
          // Counters are best-effort.
        }
      });
      return next();
    });
  }

  app.use((req, res, next) => {
    if (BLOCKED_PROBE_REGEX.test(req.originalUrl)) {
      return res.status(404).json({ code: "not_found", message: "Not found" });
    }
    return next();
  });
  const httpLogger = pinoHttp({ logger: config.logger });
  app.use((req, res, next) => {
    if (isCrashReportRequest(req) || isSubVodReportRequest(req) || isSubVodLookupRequest(req)) return next();
    return httpLogger(req, res, next);
  });
  app.use(
    express.json({
      limit: "32kb",
      verify: (req, _res, buf) => {
        req.rawBody = buf;
      },
    })
  );

  const requireHmac = config.appHmacSecret ? createHmacMiddleware(config, metrics) : null;
  const registerPost = (path, limiter, handler) =>
    app.post(path, ...(requireHmac ? [requireHmac] : []), limiter, handler);

  const fcmStore = deps.fcmStore || createFcmStore({
    dataFile: config.fcm?.dataFile,
    logger: config.logger,
  });
  const messaging = deps.messaging !== undefined
    ? deps.messaging
    : initFirebaseMessaging({
        serviceAccountPath: config.fcm?.serviceAccountPath,
        logger: config.logger,
      });
  const seenStreams = deps.seenStreams || new Map();
  const pusherRelay = deps.pusherRelay !== undefined
    ? deps.pusherRelay
    : (config.fcm?.pusherRelayEnabled && messaging
        ? createPusherRelay({ fcmStore, messaging, logger: config.logger, seenStreams })
        : null);
  const subvodConfig = config.subvod || loadSubVodConfig({});
  const subvodStore = deps.subvodStore || createSubVodStore({
    dataDir: subvodConfig.dataDir,
    maxEntries: subvodConfig.maxEntries,
    logger: config.logger,
  });
  const subvodMint = deps.subvodMint || createSubVodMintClient({
    fetchFn: deps.fetch || null,
    logger: config.logger,
  });
  const subvodFallback = deps.subvodFallback !== undefined
    ? deps.subvodFallback
    : createSubVodFallback({
        baseUrl: subvodConfig.fallbackUrl,
        fetchFn: upstreamFetch,
        budgetPerMin: subvodConfig.fallbackBudgetPerMin,
        logger: config.logger,
      });
  const willEnablePoller = deps.liveStreamPoller !== undefined
    ? Boolean(deps.liveStreamPoller)
    : Boolean(messaging && config.kickClientId && config.kickClientSecret);
  const subvodCapture = deps.subvodCapture || createSubVodCapture({
    config: subvodConfig,
    store: subvodStore,
    mintClient: subvodMint,
    fallback: subvodFallback,
    fcmStore,
    pollerEnabled: willEnablePoller,
    logger: config.logger,
  });
  const onLiveStream = (event) => {
    subvodCapture.enqueue(event);
  };

  const liveStreamPoller = deps.liveStreamPoller !== undefined
    ? deps.liveStreamPoller
    : (messaging && config.kickClientId && config.kickClientSecret
        ? createLiveStreamPoller({
            fcmStore,
            messaging,
            config,
            fetchFn: upstreamFetch,
            logger: config.logger,
            seenStreams,
            onLiveStream,
          })
        : null);
  const kickWebhookHandler = deps.kickWebhookHandler || createKickWebhookHandler({
    fcmStore,
    messaging,
    seenStreams,
    logger: config.logger,
    fetchFn: upstreamFetch,
    kickApiBaseUrl: config.kickApiBaseUrl || "https://api.kick.com",
    onLiveStream,
  });

  app.locals.metrics = metrics;
  app.locals.fcmStore = fcmStore;
  app.locals.pusherRelay = pusherRelay;
  app.locals.liveStreamPoller = liveStreamPoller;
  app.locals.seenStreams = seenStreams;
  app.locals.kickWebhookHandler = kickWebhookHandler;
  app.locals.subvod = subvodCapture;

  if (fcmStore) {
    backfillStoredSubscriptions(fcmStore, pusherRelay, {
      logger: config.logger,
      config,
      fetchFn: upstreamFetch,
    }).catch(() => {});
  }

  app.use("/v1/kick/oauth", createLimiter(120));
  registerPost("/v1/kick/oauth/exchange", createLimiter(20), exchangeHandler(config, upstreamFetch, metrics));
  registerPost("/v1/kick/oauth/refresh", createLimiter(30), refreshHandler(config, upstreamFetch, metrics));
  registerPost("/v1/kick/oauth/revoke", createLimiter(30), revokeHandler(config, upstreamFetch));
  registerPost("/v1/kick/oauth/introspect", createLimiter(60), introspectHandler(config, upstreamFetch));

  if (metrics) {
    app.use("/v1/metrics", createLimiter(120));
    registerPost("/v1/metrics/ping", createLimiter(10), pingHandler(metrics, createCountryLookup(config.metrics)));
    const crashReports = deps.crashReports || createCrashReportStore({
      dataPath: `${config.metrics.dataPath}.crashes.json`,
    });
    app.locals.crashReports = crashReports;
    // Crash uploads always require signing, including in unauthenticated OAuth development mode.
    app.post("/v1/metrics/crash", requireHmac || ((_req, res) => unauthorized(res)), createLimiter(5), (req, res) => {
      const parsed = crashReportSchema.safeParse(req.body);
      if (!parsed.success) return res.status(400).json({ code: "invalid_crash_report" });
      try {
        crashReports.record(parsed.data);
        return res.status(204).end();
      } catch (error) {
        return res.status(error.status === 429 ? 429 : 503).json({ code: "crash_report_unavailable" });
      }
    });
    app.get("/v1/metrics/stats", requireAdminToken(config.metrics), statsHandler(metrics, fcmStore, pusherRelay, liveStreamPoller, crashReports, kickWebhookHandler, subvodCapture));
    app.post("/v1/metrics/crash/dismiss", createLimiter(10), requireAdminToken(config.metrics), (req, res) => {
      const signatures = Array.isArray(req.body?.signatures)
        ? req.body.signatures
        : (typeof req.body?.signature === "string" ? [req.body.signature] : null);
      try {
        crashReports.dismissMany(signatures, Date.now(), { permanent: req.body?.permanent === true });
        return res.status(204).end();
      } catch (error) {
        if (error.status === 400) return res.status(400).json({ code: "invalid_crash_signature" });
        if (error.status === 409) return res.status(409).json({ code: "crash_mute_capacity" });
        return res.status(503).json({ code: "crash_report_unavailable" });
      }
    });
    app.post("/v1/metrics/crash/min-build", createLimiter(10), requireAdminToken(config.metrics), (req, res) => {
      try {
        crashReports.setMinBuild(req.body?.minBuild);
        return res.status(204).end();
      } catch (error) {
        if (error.status === 400) return res.status(400).json({ code: "invalid_min_build" });
        return res.status(503).json({ code: "crash_report_unavailable" });
      }
    });
    if (config.metrics.dashPath) {
      // The page is only a login shell; its data request remains token-protected.
      const dash = dashboardHandler(config.metrics);
      app.get("/v1/metrics/dashboard", dash);
      // Backward-compatible alias for bookmarks and links pointing to /v2.
      app.get("/v1/metrics/dashboard/v2", dash);
    }
  }

  app.use("/v1/fcm", createLimiter(120));
  registerPost("/v1/fcm/subscribe", createLimiter(30), fcmSubscribeHandler(fcmStore, pusherRelay, { upstreamFetch, config }));
  registerPost("/v1/fcm/unsubscribe", createLimiter(30), fcmUnsubscribeHandler(fcmStore, pusherRelay));
  if (config.metrics?.adminToken) {
    app.get("/v1/fcm/stats", requireAdminToken(config.metrics), fcmStatsHandler(fcmStore));
  }

  // Sub-only VOD routes (stats registered unconditionally before :id so unset adminToken returns 404, not :id)
  app.get(
    "/v1/vod/stats",
    config.metrics?.adminToken
      ? requireAdminToken(config.metrics)
      : (_req, res) => res.status(404).json({ code: "not_found", message: "Not found" }),
    (_req, res) => res.status(200).json(subvodCapture.stats())
  );
  app.get(
    "/v1/vod/:id",
    ...(requireHmac ? [requireHmac] : []),
    createLimiter(subvodConfig.lookupLimit),
    asyncHandler(async (req, res) => {
      const result = await subvodCapture.lookup(req.params.id);
      if (result.status === 200 && Number.isFinite(result.cacheMaxAge)) {
        res.set("Cache-Control", `private, max-age=${Math.max(0, result.cacheMaxAge)}`);
      }
      return res.status(result.status).json(result.body);
    })
  );
  registerPost("/v1/vod/report", createLimiter(subvodConfig.reportLimit), (req, res) => {
    if (!subvodCapture.isCaptureEnabled()) {
      return res.status(404).json({ code: "capture_disabled" });
    }
    const parsed = subvodReportSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ code: "invalid_report" });
    }
    subvodCapture.enqueue({
      slug: parsed.data.slug,
      ulid: parsed.data.livestream_id ?? null,
      source: "client",
    });
    return res.status(202).json({ accepted: true });
  });
  if (config.metrics?.adminToken) {
    app.post(
      "/v1/vod/fallback",
      createLimiter(10),
      requireAdminToken(config.metrics),
      (req, res) => {
        const parsed = subvodFallbackToggleSchema.safeParse(req.body);
        if (!parsed.success) {
          return res.status(400).json({ code: "invalid_request" });
        }
        const enabled = subvodCapture.setFallbackEnabled(parsed.data.enabled);
        return res.status(200).json({ enabled });
      }
    );
  }

  app.post("/api/events/webhook", kickWebhookHandler);
  app.post("/v1/events/webhook", kickWebhookHandler);

  app.get("/healthz", (_req, res) => {
    res.status(200).json({ ok: true });
  });

  app.use((_req, res) => {
    return res.status(404).json({ code: "not_found", message: "Not found" });
  });

  app.use((err, req, res, _next) => {
    if (err.type === "entity.parse.failed") {
      return res.status(400).json({ code: "invalid_json", message: "Invalid JSON" });
    }
    if (err.type === "entity.too.large") {
      return res.status(413).json({ code: "payload_too_large", message: "Request body too large" });
    }
    if (isCrashReportRequest(req)) {
      config.logger.error({ code: "crash_request_failed" }, "Crash request failed");
    } else if (isSubVodReportRequest(req)) {
      config.logger.error({ code: "subvod_report_failed" }, "SubVod report request failed");
    } else if (isSubVodLookupRequest(req)) {
      config.logger.error({ code: "subvod_lookup_failed" }, "SubVod lookup request failed");
    } else {
      (req.log || config.logger).error({ err: { message: err.message, code: err.code, status: err.status } }, "unhandled error");
    }
    return res.status(500).json({ code: "internal_error", message: "Unexpected server error" });
  });

  return app;
}

const exchangeSchema = z.object({
  code: z.string().min(1),
  codeVerifier: z.string().min(43).max(128).regex(/^[A-Za-z0-9._~-]+$/),
  redirectUri: z.string().url(),
});

const refreshSchema = z.object({
  refreshToken: z.string().min(1),
});

const revokeSchema = z.object({
  token: z.string().min(1),
  tokenTypeHint: z.enum(["access_token", "refresh_token"]).optional(),
});

const fcmSubscribeSchema = z.object({
  token: z.string().trim().min(20).max(500),
  kick_user_id: z.string().trim().max(64).optional(),
  channel_ids: z.array(z.string().trim().min(1).max(100)).max(500),
});

const fcmUnsubscribeSchema = z.object({
  token: z.string().trim().min(20).max(500),
});

const introspectSchema = z.object({
  token: z.string().min(1),
});

const subvodReportSchema = z.object({
  slug: z
    .string()
    .trim()
    .min(1)
    .max(64)
    .transform((s) => s.toLowerCase())
    .pipe(z.string().regex(SLUG_REGEX)),
  livestream_id: z
    .string()
    .trim()
    .transform((s) => s.toLowerCase())
    .pipe(z.string().regex(UUID_V7_REGEX))
    .optional(),
});

const subvodFallbackToggleSchema = z.object({
  enabled: z.boolean(),
});

const pingSchema = z.object({
  pid: z.string().regex(/^[0-9a-f]{64}$/),
  v: z.string().min(1).max(32).regex(/^[A-Za-z0-9._\-+ ]*$/),
  b: z.number().int().min(1).max(2_147_483_647).optional(),
  os: z.string().regex(/^\d{1,3}$/).optional(),
  cc: z.string().regex(/^[A-Za-z]{2}$/).optional(),
  s: z.number().int().min(0).max(100_000).optional(),
  ah: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  pe: z.enum(["ivs", "exo"]).optional(),
  c: z.number().int().min(0).max(10_000).optional(),
  cb: z.array(z.string().regex(CRASH_BUILD_PATTERN)).max(MAX_RECENT_CRASH_BUILDS).optional(),
  wt: z.enum(["0", "1", "2", "3"]).optional(),
  si: z.number().int().min(0).max(100_000).optional(),
  se: z.number().int().min(0).max(100_000).optional(),
  pb: z.object({
    id: z.string().regex(/^[0-9a-f]{32}$/),
    date: z.iso.date(),
    count: z.number().int().min(1).max(100_000),
    ivs: z.number().int().min(0).max(100_000).optional(),
    exo: z.number().int().min(0).max(100_000).optional(),
  }).refine((b) => (b.ivs ?? 0) + (b.exo ?? 0) <= b.count, {
    message: "Engine error counts cannot exceed total count",
  }).optional(),
  abi: z.string().regex(/^[A-Za-z0-9._-]{1,16}$/).optional(),
  lang: z.string().regex(/^[A-Za-z]{2,3}$/).optional(),
  li: z.boolean().optional(),
});

function createLimiter(max) {
  return rateLimit({
    windowMs: 60_000,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    message: { code: "rate_limited", message: "Too many requests" },
  });
}

export function hmacCanonicalString({ timestamp, nonce, method, pathname, bodySha256 }) {
  return `${timestamp}\n${nonce}\n${method}\n${pathname}\n${bodySha256}`;
}

export function computeHmacSignature(secret, parts) {
  return createHmac("sha256", secret).update(hmacCanonicalString(parts)).digest("hex");
}

function unauthorized(res) {
  return res.status(401).json({ code: "unauthorized", message: "Request signature is invalid" });
}

export const MAX_NONCE_LENGTH = 128;
export const MAX_SEEN_NONCES = 50_000;

export function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function createHmacMiddleware(config, metrics = null) {
  const toleranceMs = config.hmacToleranceSeconds * 1000;
  const maxSeenNonces = Number.isInteger(config.maxSeenNonces) && config.maxSeenNonces > 0
    ? config.maxSeenNonces
    : MAX_SEEN_NONCES;
  const seenNonces = new Map();
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [nonce, expiresAt] of seenNonces) {
      if (expiresAt <= now) seenNonces.delete(nonce);
    }
  }, Math.min(toleranceMs, 60_000));
  cleanup.unref();

  return function requireHmac(req, res, next) {
    const timestamp = req.get("x-auth-timestamp");
    const nonce = req.get("x-auth-nonce");
    const signature = req.get("x-auth-signature");

    const reject = () => {
      try {
        metrics?.countersHmacRejected(bucketEndpoint(req.method, req.originalUrl, { normalize: true }));
      } catch {
        // Counters are best-effort.
      }
      return unauthorized(res);
    };

    if (
      !timestamp ||
      !nonce ||
      !signature ||
      typeof nonce !== "string" ||
      nonce.length > MAX_NONCE_LENGTH ||
      typeof signature !== "string" ||
      !/^[0-9a-f]{64}$/i.test(signature)
    ) {
      return reject();
    }
    if (!/^\d+$/.test(timestamp)) {
      return reject();
    }
    const now = Date.now();
    if (Math.abs(now - Number(timestamp) * 1000) > toleranceMs) {
      return reject();
    }

    let pathname;
    try {
      pathname = new URL(req.originalUrl, "http://internal").pathname;
    } catch {
      return reject();
    }

    const bodySha256 = createHash("sha256")
      .update(req.rawBody ?? Buffer.alloc(0))
      .digest("hex");
    const expected = Buffer.from(
      computeHmacSignature(config.appHmacSecret, {
        timestamp,
        nonce,
        method: req.method,
        pathname,
        bodySha256,
      }),
      "hex"
    );
    const provided = Buffer.from(signature.toLowerCase(), "hex");
    if (expected.length !== provided.length || !timingSafeEqual(expected, provided)) {
      return reject();
    }

    const nonceExpiresAt = now + 2 * toleranceMs;
    const previousExpiry = seenNonces.get(nonce);
    if (previousExpiry && previousExpiry > now) {
      return reject();
    }
    if (previousExpiry !== undefined) {
      seenNonces.delete(nonce);
    }
    if (seenNonces.size >= maxSeenNonces) {
      for (const [key, exp] of seenNonces) {
        if (exp <= now || seenNonces.size >= maxSeenNonces) {
          seenNonces.delete(key);
        }
        if (seenNonces.size < maxSeenNonces) break;
      }
    }
    seenNonces.set(nonce, nonceExpiresAt);

    return next();
  };
}

function parseAllowedRedirectUris(value) {
  if (!value) return new Set();
  return new Set(
    value
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean)
      .map(normalizeRedirectUri)
  );
}

function parseTrustProxy(value) {
  if (!value) return "loopback";
  if (value === "false") return false;
  // `trust proxy: true` makes req.ip the leftmost, entirely client-controlled
  // X-Forwarded-For entry. Every rate limiter keys on req.ip, and those limiters are
  // the only control on /refresh, /revoke and /introspect — so one spoofed header per
  // request turns all of them into no-ops. Require a hop count or an explicit
  // address/subnet instead.
  if (value === "true") {
    throw new Error(
      'TRUST_PROXY=true is not accepted: it trusts the entire X-Forwarded-For chain and ' +
        'defeats every rate limiter. Use a hop count (e.g. TRUST_PROXY=1), a specific ' +
        'address or subnet, "loopback", or "false".'
    );
  }
  if (/^\d+$/.test(value)) return Number(value);
  return value;
}

function normalizeRedirectUri(value) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("ALLOWED_REDIRECT_URIS contains an invalid URI");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("ALLOWED_REDIRECT_URIS may only contain HTTPS URIs");
  }
  return parsed.toString();
}

function isAllowedRedirectUri(value, allowedRedirectUris) {
  try {
    return allowedRedirectUris.has(normalizeRedirectUri(value));
  } catch {
    return false;
  }
}

function toForm(data) {
  const form = new URLSearchParams();
  for (const [key, value] of Object.entries(data)) {
    if (value !== undefined && value !== null && value !== "") {
      form.append(key, String(value));
    }
  }
  return form;
}

function safeOAuthErrorMessage(code) {
  if (code === "invalid_grant") return "Kick OAuth grant is invalid";
  if (code === "invalid_scope") return "Kick OAuth scope is invalid";
  if (code === "upstream_unavailable") return "Kick OAuth service is unavailable";
  return "Kick OAuth request failed";
}

function mapKickOAuthError(body, status) {
  const raw = typeof body === "object" && body !== null ? body : {};
  const error = typeof raw.error === "string" ? raw.error : "oauth_error";

  let code = "upstream_error";
  let responseStatus = status;
  if (error === "invalid_grant") code = "invalid_grant";
  else if (error === "invalid_scope") code = "invalid_scope";
  else if (status >= 500) {
    code = "upstream_unavailable";
    responseStatus = 502;
  }

  return {
    status: responseStatus,
    code,
    message: safeOAuthErrorMessage(code),
  };
}

async function fetchWithTimeout(upstreamFetch, url, options, timeoutMs) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await upstreamFetch(url, { ...options, signal: controller.signal });
    return { ok: response.ok, status: response.status, body: await readJson(response) };
  } catch (error) {
    if (error?.name === "AbortError" || controller.signal.aborted) {
      const timeoutError = new Error(TIMEOUT_MESSAGE);
      timeoutError.status = 502;
      timeoutError.code = "upstream_unavailable";
      throw timeoutError;
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

async function readJson(response) {
  const text = await response.text();
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    return {};
  }
}

async function postKickForm(config, upstreamFetch, url, payload, extraHeaders = {}) {
  const response = await fetchWithTimeout(
    upstreamFetch,
    url,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
        ...extraHeaders,
      },
      body: toForm(payload),
    },
    config.upstreamTimeoutMs
  );

  const parsed = response.body;

  if (!response.ok) {
    const mapped = mapKickOAuthError(parsed, response.status);
    const error = new Error(mapped.message);
    error.status = mapped.status;
    error.code = mapped.code;
    throw error;
  }

  return parsed;
}

async function postKickAuthed(config, upstreamFetch, url, accessToken) {
  const response = await fetchWithTimeout(
    upstreamFetch,
    url,
    {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${accessToken}`,
      },
    },
    config.upstreamTimeoutMs
  );

  return {
    ok: response.ok,
    status: response.status,
    body: response.body,
  };
}

function validationError(res, parsed) {
  return res.status(400).json({ code: "invalid_request", message: parsed.error.issues[0]?.message || "Invalid payload" });
}

function sendOAuthError(req, res, error, fallbackMessage, logMessage) {
  const status = error.status || 502;
  const code = error.code || "upstream_error";
  const message = error.message || fallbackMessage;
  req.log.warn({ err: { code, status, message } }, logMessage);
  return res.status(status).json({ code, message });
}

function exchangeHandler(config, upstreamFetch, metrics) {
  return async (req, res) => {
    const parsed = exchangeSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed);
    if (!isAllowedRedirectUri(parsed.data.redirectUri, config.allowedRedirectUris)) {
      return res.status(400).json({ code: "invalid_redirect_uri", message: "Redirect URI is not allowed" });
    }

    const start = Date.now();
    try {
      const data = await postKickForm(config, upstreamFetch, KICK_TOKEN_URL, {
        grant_type: "authorization_code",
        code: parsed.data.code,
        redirect_uri: normalizeRedirectUri(parsed.data.redirectUri),
        code_verifier: parsed.data.codeVerifier,
        client_id: config.kickClientId,
        client_secret: config.kickClientSecret,
      });
      metrics?.recordUpstreamLatency(Date.now() - start);

      const responseBody = tokenResponse(data);
      if (metrics) {
        metrics.countersOauth("exchange_ok");
        if (responseBody.access_token) {
          recordAccountFromAccessToken({
            accessToken: responseBody.access_token,
            metrics,
            upstreamFetch,
            config,
          }).catch(() => {});
        }
      }
      return res.status(200).json(responseBody);
    } catch (error) {
      metrics?.recordUpstreamLatency(Date.now() - start);
      metrics?.countersOauth(error.code || "exchange_error");
      return sendOAuthError(req, res, error, "OAuth exchange failed", "exchange failed");
    }
  };
}

function refreshHandler(config, upstreamFetch, metrics) {
  return async (req, res) => {
    const parsed = refreshSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed);

    const start = Date.now();
    try {
      const data = await postKickForm(config, upstreamFetch, KICK_TOKEN_URL, {
        grant_type: "refresh_token",
        refresh_token: parsed.data.refreshToken,
        client_id: config.kickClientId,
        client_secret: config.kickClientSecret,
      });
      metrics?.recordUpstreamLatency(Date.now() - start);

      const responseBody = tokenResponse(data);
      if (metrics) {
        metrics.countersOauth("refresh_ok");
        if (responseBody.access_token) {
          recordAccountFromAccessToken({
            accessToken: responseBody.access_token,
            metrics,
            upstreamFetch,
            config,
          }).catch(() => {});
        }
      }
      return res.status(200).json(responseBody);
    } catch (error) {
      metrics?.recordUpstreamLatency(Date.now() - start);
      metrics?.countersOauth(error.code || "refresh_error");
      return sendOAuthError(req, res, error, "OAuth refresh failed", "refresh failed");
    }
  };
}

// RFC 6749 §2.3.1: application/x-www-form-urlencoded encoding before Basic Base64.
function encodeOAuthBasicCredential(value) {
  return encodeURIComponent(value)
    .replace(/%20/g, "+")
    .replace(/[!'()*]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`);
}

function revokeHandler(config, upstreamFetch) {
  // Kick's live /oauth/revoke enforces HTTP Basic Auth (401 invalid_client + www-authenticate: Basic
  // on form-body credentials) with form-urlencoded token/token_type_hint.
  const basicAuthHeader = `Basic ${Buffer.from(
    `${encodeOAuthBasicCredential(config.kickClientId)}:${encodeOAuthBasicCredential(config.kickClientSecret)}`,
    "utf8"
  ).toString("base64")}`;

  return async (req, res) => {
    const parsed = revokeSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed);

    try {
      await postKickForm(
        config,
        upstreamFetch,
        KICK_REVOKE_URL,
        {
          token: parsed.data.token,
          token_type_hint: parsed.data.tokenTypeHint,
        },
        {
          Authorization: basicAuthHeader,
        }
      );

      return res.status(200).json({ revoked: true });
    } catch (error) {
      return sendOAuthError(req, res, error, "OAuth revoke failed", "revoke failed");
    }
  };
}

function introspectHandler(config, upstreamFetch) {
  return async (req, res) => {
    const parsed = introspectSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed);

    try {
      const upstream = await postKickAuthed(config, upstreamFetch, KICK_INTROSPECT_URL, parsed.data.token);
      const data = typeof upstream.body?.data === "object" && upstream.body?.data !== null ? upstream.body.data : {};

      if (upstream.status === 401) {
        req.log.info({ upstreamStatus: upstream.status }, "introspect inactive");
        return res.status(200).json(inactiveTokenResponse());
      }

      if (!upstream.ok) {
        const error = new Error(upstream.status >= 500 ? "Kick OAuth service is unavailable" : "Kick OAuth request failed");
        error.status = upstream.status >= 500 ? 502 : upstream.status;
        error.code = upstream.status >= 500 ? "upstream_unavailable" : "upstream_error";
        throw error;
      }

      return res.status(200).json({
        active: Boolean(data.active),
        exp: data.exp,
        client_id: data.client_id,
        user_id: data.user_id,
        username: data.username,
        scope: data.scope,
      });
    } catch (error) {
      return sendOAuthError(req, res, error, "OAuth introspect failed", "introspect failed");
    }
  };
}

const SLUG_RESOLUTION_CONCURRENCY = 5;
const BULK_SLUG_RESOLUTION_THRESHOLD = 25;
export const MAX_ACTIVE_RESOLUTIONS = 4;

function fcmSubscribeHandler(fcmStore, pusherRelay, { upstreamFetch, config } = {}) {
  let activeResolutions = 0;
  let bulkResolutionInProgress = false;
  const pendingSlugRegistrations = new Map();
  return asyncHandler(async (req, res) => {
    const parsed = fcmSubscribeSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed);

    const rawChannelIds = Array.from(
      new Set(parsed.data.channel_ids.map((id) => id.trim().toLowerCase()).filter(Boolean))
    );
    const { token, kick_user_id: kickUserId } = parsed.data;
    const registration = { signature: JSON.stringify([kickUserId, [...rawChannelIds].sort()]) };
    if (pendingSlugRegistrations.get(token)?.signature === registration.signature) {
      res.locals.metricsStatus = 202;
      return res.status(503).json({ ok: false, code: "subscription_pending" });
    }
    const now = Date.now();
    const numericIds = [];
    const persistedChannelIds = [];
    const cachedAliases = [];
    const uncachedSlugs = [];
    const pushCachedAliases = (cached) => {
      if (cached.channelId) cachedAliases.push(cached.channelId);
      if (cached.userId) cachedAliases.push(cached.userId);
      if (cached.slug) cachedAliases.push(cached.slug);
    };

    for (const id of rawChannelIds) {
      if (/^\d+$/.test(id)) {
        numericIds.push(id);
        persistedChannelIds.push(id);
        const cached = channelResolutionCache.get(id);
        if (cached && cached.expiresAt > now) {
          pushCachedAliases(cached);
        }
      } else if (isNegativelyCachedChannel(id, now)) {
        continue;
      } else {
        const cached = channelResolutionCache.get(id);
        if (cached && cached.expiresAt > now) {
          persistedChannelIds.push(id);
          pushCachedAliases(cached);
        } else if (fcmStore.hasChannel(id)) {
          persistedChannelIds.push(id);
        } else {
          uncachedSlugs.push(id);
        }
      }
    }

    const unknownNumeric = numericIds.filter((id) => {
      const cached = channelResolutionCache.get(id);
      return !cached || cached.expiresAt <= now || cached.channelId !== id;
    });
    const hasUncachedSlugs = uncachedSlugs.length > 0;
    const needsResolution = hasUncachedSlugs || unknownNumeric.length > 0;
    const isBulkResolution = uncachedSlugs.length > BULK_SLUG_RESOLUTION_THRESHOLD;

    if (needsResolution && (activeResolutions >= MAX_ACTIVE_RESOLUTIONS ||
        (isBulkResolution && bulkResolutionInProgress))) {
      return res.status(503).json({ ok: false, code: "subscription_busy" });
    }

    const result = fcmStore.subscribe({
      token,
      kickUserId,
      channelIds: [...persistedChannelIds, ...cachedAliases],
    });
    if (result.error) return res.status(503).json({ ok: false, code: result.error });
    if (!hasUncachedSlugs) pusherRelay?.syncSubscriptions();

    // In the background, resolve any uncached slugs or numeric keys so resolved
    // channel_ids are subscribed on the Pusher WebSocket and registered to the device token.
    const fetchFn = upstreamFetch || globalThis.fetch;
    const logger = req.log || config?.logger;

    if (needsResolution || (config?.kickClientId && config?.kickClientSecret && persistedChannelIds.length > 0)) {
      if (needsResolution) activeResolutions++;
      if (isBulkResolution) bulkResolutionInProgress = true;
      if (hasUncachedSlugs) pendingSlugRegistrations.set(token, registration);
      (async () => {
        let syncedRelay = false;
        try {
          const verifiedSlugs = [];
          const resolvedIds = [];
          for (let i = 0; i < uncachedSlugs.length; i += SLUG_RESOLUTION_CONCURRENCY) {
            if (!fcmStore.isCurrentSubscription(token, result.revision)) return;
            const batch = uncachedSlugs.slice(i, i + SLUG_RESOLUTION_CONCURRENCY);
            const results = await Promise.all(batch.map((slug) => resolveKickChannel(slug, { fetchFn, logger })));
            for (const [index, resolved] of results.entries()) {
              if (!resolved) continue;
              verifiedSlugs.push(resolved.slug || batch[index]);
              if (resolved.channelId) resolvedIds.push(resolved.channelId);
              if (resolved.userId) resolvedIds.push(resolved.userId);
              if (resolved.slug !== batch[index]) resolvedIds.push(batch[index]);
            }
          }

          // 2. Resolve numeric broadcaster user IDs that are not yet known as channelIds
          if (unknownNumeric.length > 0) {
            if (!fcmStore.isCurrentSubscription(token, result.revision)) return;
            const results = await resolveKickBroadcasterUserIds(unknownNumeric, {
              fetchFn,
              logger,
              clientId: config?.kickClientId,
              clientSecret: config?.kickClientSecret,
            });
            for (const r of results) {
              if (r) {
                if (r.channelId) resolvedIds.push(r.channelId);
                if (r.userId) resolvedIds.push(r.userId);
                if (r.slug) resolvedIds.push(r.slug);
              }
            }
          }

          if (!fcmStore.isCurrentSubscription(token, result.revision)) return;
          if (hasUncachedSlugs) {
            // Retain known aliases during lookup, then prioritize verified requested slugs in the final set.
            fcmStore.subscribe({ token, kickUserId, channelIds: [
              ...persistedChannelIds, ...verifiedSlugs, ...cachedAliases, ...resolvedIds,
            ] });
          }
          const shouldSyncRelay = hasUncachedSlugs || fcmStore.addAliasesToToken(token, resolvedIds, result.revision) > 0;
          if (shouldSyncRelay) {
            syncedRelay = true;
            pusherRelay?.syncSubscriptions();
          }

          if (config?.kickClientId && config?.kickClientSecret) {
            scheduleKickSubscriptionSync({
              fcmStore,
              fetchFn,
              clientId: config.kickClientId,
              clientSecret: config.kickClientSecret,
              kickApiBaseUrl: config.kickApiBaseUrl || "https://api.kick.com",
              logger,
            }).catch(() => {});
          }
        } catch (err) {
          if (!syncedRelay && hasUncachedSlugs && fcmStore.isCurrentSubscription(token, result.revision)) {
            pusherRelay?.syncSubscriptions();
          }
          logger?.warn({ err: err.message }, "fcm_background_resolution_failed");
        } finally {
          if (needsResolution) activeResolutions--;
          if (isBulkResolution) bulkResolutionInProgress = false;
          if (pendingSlugRegistrations.get(token) === registration) pendingSlugRegistrations.delete(token);
        }
      })().catch(() => {});
    }

    if (hasUncachedSlugs) {
      res.locals.metricsStatus = 202;
      return res.status(503).json({ ok: false, code: "subscription_pending" });
    }
    if (!(await fcmStore.whenSaved()) || !fcmStore.isCurrentSubscription(token, result.revision)) {
      return res.status(503).json({ ok: false, code: "subscription_pending" });
    }
    return res.status(200).json({
      ok: true,
      complete: true,
      subscribed_channels: result.subscribedChannels,
    });
  });
}

function fcmUnsubscribeHandler(fcmStore, pusherRelay) {
  return asyncHandler(async (req, res) => {
    const parsed = fcmUnsubscribeSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed);

    const token = parsed.data.token;
    const removed = fcmStore.unsubscribe({ token });
    if (removed) pusherRelay?.syncSubscriptions();
    if (!(await fcmStore.whenSaved()) || fcmStore.hasToken(token)) {
      return res.status(503).json({ ok: false, code: "subscription_pending" });
    }
    return res.status(200).json({ ok: true, unsubscribed: removed });
  });
}

function fcmStatsHandler(fcmStore) {
  return asyncHandler(async (_req, res) => {
    return res.status(200).json({ ok: true, stats: fcmStore.stats() });
  });
}

export function createKickWebhookHandler({
  fcmStore,
  messaging,
  seenStreams,
  logger,
  fetchFn = globalThis.fetch,
  kickApiBaseUrl = "https://api.kick.com",
  seenWebhookMessages = new Map(),
  onLiveStream,
} = {}) {
  const status = { lastReceivedAt: null, lastErrorAt: null, lastErrorCode: null, verifiedEvents: 0, errors: 0 };
  function recordError(code) {
    status.lastErrorAt = new Date().toISOString();
    status.lastErrorCode = code;
    status.errors++;
  }
  const handler = asyncHandler(async (req, res) => {
    const messageId = req.headers["kick-event-message-id"];
    const timestamp = req.headers["kick-event-message-timestamp"];
    const signature = req.headers["kick-event-signature"];
    const eventType = req.headers["kick-event-type"];

    if (!messageId || !timestamp || !signature) {
      recordError("missing_signature_headers");
      return res.status(400).json({
        code: "invalid_request",
        message: "Missing Kick webhook signature headers",
      });
    }

    const now = Date.now();
    let publicKey = await getKickPublicKey({ fetchFn, kickApiBaseUrl, logger, now });
    if (!publicKey) {
      recordError("public_key_unavailable");
      logger?.error("kick_webhook_public_key_unavailable");
      return res.status(502).json({
        code: "upstream_unavailable",
        message: "Unable to retrieve Kick public key",
      });
    }

    let isValid = verifyKickWebhookSignature({
      publicKey,
      messageId,
      timestamp,
      signature,
      rawBody: req.rawBody,
      now,
    });

    if (!isValid) {
      const refreshedKey = await getKickPublicKey({
        fetchFn,
        kickApiBaseUrl,
        logger,
        forceRefresh: true,
        now,
      });
      if (refreshedKey && refreshedKey !== publicKey) {
        publicKey = refreshedKey;
        isValid = verifyKickWebhookSignature({
          publicKey,
          messageId,
          timestamp,
          signature,
          rawBody: req.rawBody,
          now,
        });
      }
    }

    if (!isValid) {
      recordError("invalid_signature");
      logger?.warn({ messageId }, "kick_webhook_signature_verification_failed");
      return res.status(401).json({
        code: "invalid_signature",
        message: "Webhook signature verification failed",
      });
    }

    const cachedExpiry = seenWebhookMessages.get(messageId);
    if (cachedExpiry && cachedExpiry > now) {
      return res.status(200).json({ ok: true, duplicate: true });
    }

    status.lastReceivedAt = new Date().toISOString();
    status.verifiedEvents++;

    try {
      const result = await handleWebhookLiveEvent({
        eventType,
        payload: req.body,
        fcmStore,
        messaging,
        seenStreams,
        logger,
        onLiveStream,
      });
      if (
        result?.delivery &&
        result.delivery.successCount === 0 &&
        result.delivery.failureCount > (result.delivery.invalidTokens?.length || 0)
      ) {
        recordError("processing_failed");
        logger?.error({ messageId }, "kick_webhook_delivery_failed");
        return res.status(500).json({
          code: "internal_error",
          message: "Webhook processing failed",
        });
      }
    } catch (err) {
      recordError("processing_failed");
      logger?.error({ err: err.message, messageId }, "kick_webhook_processing_error");
      return res.status(500).json({
        code: "internal_error",
        message: "Webhook processing failed",
      });
    }

    seenWebhookMessages.set(messageId, now + 10 * 60 * 1000);
    while (seenWebhookMessages.size > 10000) {
      seenWebhookMessages.delete(seenWebhookMessages.keys().next().value);
    }

    return res.status(200).json({ ok: true });
  });
  handler.getStatus = () => ({ ...status, configured: Boolean(messaging) });
  return handler;
}

export async function backfillStoredSubscriptions(fcmStore, pusherRelay, { logger, config, fetchFn = globalThis.fetch } = {}) {
  try {
    const allChannels = fcmStore.getActiveChannels();
    const nonNumeric = allChannels.filter((id) => !/^\d+$/.test(id));
    const numeric = allChannels.filter((id) => /^\d+$/.test(id));

    let aliasesAdded = 0;

    // 1. Resolve non-numeric slugs
    for (const slug of nonNumeric) {
      const res = await resolveKickChannel(slug, { fetchFn, logger });
      if (res && res.channelId) {
        const tokens = fcmStore.getTokensForChannel(slug);
        for (const tok of tokens) {
          aliasesAdded += fcmStore.addAliasesToToken(tok, [res.channelId, res.userId].filter(Boolean));
        }
      }
    }

    // 2. Resolve numeric IDs that may be broadcaster user IDs
    const unknownNumeric = numeric.filter((id) => {
      const cached = channelResolutionCache.get(id);
      return !cached || cached.channelId !== id;
    });

    if (unknownNumeric.length > 0) {
      const resolved = await resolveKickBroadcasterUserIds(unknownNumeric, {
        fetchFn,
        logger,
        clientId: config?.kickClientId,
        clientSecret: config?.kickClientSecret,
      });
      for (const res of resolved) {
        if (res && res.channelId) {
          const keys = [res.userId, res.slug].filter(Boolean);
          for (const k of keys) {
            const tokens = fcmStore.getTokensForChannel(k);
            for (const tok of tokens) {
              aliasesAdded += fcmStore.addAliasesToToken(tok, [res.channelId, res.userId, res.slug].filter(Boolean));
            }
          }
        }
      }
    }

    if (aliasesAdded > 0) {
      pusherRelay?.syncSubscriptions();
      logger?.info({ aliasesAdded }, "fcm_backfill_aliases_added_and_synced");
    }

    if (config?.kickClientId && config?.kickClientSecret) {
      scheduleKickSubscriptionSync({
        fcmStore,
        fetchFn,
        clientId: config.kickClientId,
        clientSecret: config.kickClientSecret,
        kickApiBaseUrl: config.kickApiBaseUrl || "https://api.kick.com",
        logger,
      }).catch(() => {});
    }
  } catch (err) {
    logger?.warn({ err: err.message }, "fcm_backfill_failed");
  }
}

function tokenResponse(data) {
  return {
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    expires_in: data.expires_in,
    token_type: data.token_type,
    scope: data.scope,
  };
}

function inactiveTokenResponse() {
  return {
    active: false,
    exp: null,
    client_id: null,
    user_id: null,
    username: null,
    scope: null,
  };
}

export function startServer(env = process.env, deps = {}) {
  const config = loadConfig(env);
  const app = createApp(config, deps);
  const server = app.listen(config.port, () => {
    config.logger.info({ port: config.port, trustProxy: config.trustProxy }, "Kick OAuth backend running");
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    config.logger.info({ signal }, "Kick OAuth backend shutting down");
    try {
      app.locals.liveStreamPoller?.close?.();
    } catch {}
    try {
      app.locals.pusherRelay?.close?.();
    } catch {}
    try {
      app.locals.crashReports?.close?.();
    } catch {}
    try {
      app.locals.metrics?.close?.();
    } catch {}
    try {
      app.locals.fcmStore?.close?.();
    } catch {}
    try {
      app.locals.subvod?.close?.();
    } catch {}
    process.off("SIGTERM", onSigTerm);
    process.off("SIGINT", onSigInt);
    server.close();
  };
  const onSigTerm = () => shutdown("SIGTERM");
  const onSigInt = () => shutdown("SIGINT");
  process.on("SIGTERM", onSigTerm);
  process.on("SIGINT", onSigInt);
  server.on("close", () => {
    process.off("SIGTERM", onSigTerm);
    process.off("SIGINT", onSigInt);
  });

  return server;
}

// Approximates the country of a ping from its (already proxy-resolved)
// client IP using the bundled offline GeoLite2 country database. Only the
// resulting two-letter code travels further; the IP itself is never stored.
// The store re-validates the code, so invalid lookups degrade to no country.
export function createCountryLookup(metricsConfig) {
  if (!metricsConfig?.geoipEnabled) {
    return () => null;
  }
  return (ip) => geoip.lookup(ip)?.country ?? null;
}

function pingHandler(metrics, lookupCountry) {
  const burstLimiter = createNewInstallBurstLimiter();
  const countPing = (code) => {
    try {
      metrics.countersPing(code);
    } catch {
      // Counters are best-effort.
    }
  };
  return async (req, res) => {
    const parsed = pingSchema.safeParse(req.body);
    if (!parsed.success) {
      countPing("invalid");
      return validationError(res, parsed);
    }
    if (isEmulatorUserAgent(req.get("user-agent"))) {
      countPing("filtered_emulator");
      return res.status(204).end();
    }
    try {
      const pidHash = metrics.hashPid(parsed.data.pid);
      const now = new Date();
      const knownPid = metrics.isKnownPid(pidHash);
      const retryAfterMs = knownPid ? 0 : burstLimiter.retryAfterMs(req.ip, now.getTime());
      if (retryAfterMs > 0) {
        countPing("filtered_burst");
        return res.set("Retry-After", String(Math.ceil(retryAfterMs / 1000)))
          .status(429).json({ code: "install_burst" });
      }
      const month = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
      const result = metrics.recordPing(
        {
          pidHash,
          version: parsed.data.v,
          build: parsed.data.b,
          clientEpoch: month,
          os: parsed.data.os,
          cc: parsed.data.cc,
          sessions: parsed.data.s,
          accountAid: parsed.data.ah,
          geoCountry: lookupCountry(req.ip),
          pe: parsed.data.pe,
          c: parsed.data.c,
          cb: parsed.data.cb,
          wt: parsed.data.wt,
          si: parsed.data.si,
          se: parsed.data.se,
          pb: parsed.data.pb,
          abi: parsed.data.abi,
          lang: parsed.data.lang,
          signedIn: parsed.data.li,
        },
        now
      );
      if (!knownPid && result.isNewInstall) {
        burstLimiter.record(req.ip, now.getTime());
      }
      if (result.playbackErrorBatchAccepted) {
        if (await metrics.waitForFlush()) {
          res.setHeader("X-Playback-Errors-Accepted", parsed.data.pb.id);
        } else {
          countPing("storage");
          req.log.warn("playback error batch persistence failed");
        }
      }
      res.setHeader("X-Playback-Starts-Accepted", "1");
      return res.status(204).end();
    } catch (error) {
      countPing(error.code === "metrics_capacity_reached" ? "capacity" : "epoch");
      req.log.warn({ err: { message: error.message, code: error.code } }, "ping rejected");
      return res.status(error.status || 400).json({ code: error.code || "invalid_request", message: error.message });
    }
  };
}

function statsHandler(metrics, fcmStore, pusherRelay, liveStreamPoller, crashReports, kickWebhookHandler, subvodCapture = null) {
  return asyncHandler(async (req, res) => {
    const daysParam = req.query.days;
    const days = typeof daysParam === "string" && /^\d{1,3}$/.test(daysParam) ? Number(daysParam) : 60;
    const mem = process.memoryUsage();
    const system = {
      uptimeSeconds: Math.round(process.uptime()),
      memory: {
        rssMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
        heapUsedMb: Math.round((mem.heapUsed / (1024 * 1024)) * 10) / 10,
        heapTotalMb: Math.round((mem.heapTotal / (1024 * 1024)) * 10) / 10,
      },
      nodeVersion: process.version,
    };
    const fcm = fcmStore ? {
      ...fcmStore.stats(),
      pusher: pusherRelay?.getStatus ? pusherRelay.getStatus() : null,
      poller: liveStreamPoller?.getStatus?.() || { active: false },
      webhook: kickWebhookHandler?.getStatus?.() || null,
    } : null;
    const payload = await metrics.computeStats(new Date(), days, { fcm, system });
    res.setHeader("Cache-Control", "no-store");
    try {
      const includeBelowMinBuild = req.query.allBuilds === "1" || req.query.allBuilds === "true";
      payload.crashReports = crashReports.list(Date.now(), { includeBelowMinBuild });
      payload.crashReportsHidden = Math.max(0, crashReports.count() - payload.crashReports.length);
      payload.crashReportsMinBuild = crashReports.minBuild();
    } catch {
      payload.crashReports = [];
      payload.crashReportsUnavailable = true;
    }
    if (subvodCapture) {
      payload.subvod = subvodCapture.stats();
    }
    return res.status(200).json(payload);
  });
}

function dashboardHandler(metricsConfig) {
  return async (_req, res) => {
    if (!metricsConfig.dashPath || !existsSync(metricsConfig.dashPath)) {
      return res.status(404).json({ code: "not_found", message: "Not found" });
    }
    try {
      const html = readFileSync(metricsConfig.dashPath, "utf8");
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Cache-Control", "no-store");
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
          "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
      );
      return res.status(200).send(html);
    } catch (error) {
      return res.status(500).json({ code: "internal_error", message: "Dashboard unavailable" });
    }
  };
}

async function recordAccountFromAccessToken({ accessToken, metrics, upstreamFetch, config }) {
  if (!accessToken || !metrics) return;
  try {
    const upstream = await postKickAuthed(config, upstreamFetch, KICK_INTROSPECT_URL, accessToken);
    if (!upstream.ok) {
      metrics.countersAccount(`introspect_http_${upstream.status}`);
      return;
    }
    const data = typeof upstream.body?.data === "object" && upstream.body?.data !== null
      ? upstream.body.data
      : upstream.body;

    if (data?.active === false) {
      metrics.countersAccount("inactive");
      return;
    }

    let subRaw = data?.user_id ?? data?.sub ?? null;
    if (subRaw === null || subRaw === undefined) {
      try {
        const userRes = await fetchWithTimeout(
          upstreamFetch,
          "https://api.kick.com/public/v1/users",
          {
            method: "GET",
            headers: {
              Accept: "application/json",
              Authorization: `Bearer ${accessToken}`,
            },
          },
          config.upstreamTimeoutMs
        );
        if (userRes.ok) {
          const userBody = userRes.body;
          const userData = Array.isArray(userBody?.data) ? userBody.data[0] : userBody?.data;
          subRaw = userData?.user_id ?? userData?.id ?? null;
        }
      } catch {
        // Fallback user fetch is best-effort.
      }
    }

    if (subRaw === null || subRaw === undefined) {
      metrics.countersAccount("no_sub");
      return;
    }
    metrics.recordAccount({ sub: String(subRaw) });
    metrics.countersAccount("recorded");
  } catch {
    metrics.countersAccount("error");
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];

if (isMain) {
  try {
    startServer();
  } catch (error) {
    const logger = pino({ level: process.env.LOG_LEVEL || "info" });
    logger.error({ err: { message: error.message } }, "Kick OAuth backend failed to start");
    process.exit(1);
  }
}
