import assert from "node:assert/strict";
import http from "node:http";
import http2 from "node:http2";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { test } from "node:test";
import pino from "pino";
import { bucketEndpoint, computeHmacSignature, createApp, loadConfig } from "./server.js";
import { createMetricsStore } from "./metrics.js";
import { createFcmStore, createLiveStreamPoller, handleWebhookLiveEvent } from "./fcm.js";
import {
  computeVodExpirySec,
  createHttp2Fetch,
  createSubVodMintClient,
  deriveMasterUrl,
  normalizeSlug,
  normalizeUuidV7,
  parseSetCookies,
  ulidTimestampMs,
  validateMasterUrl,
} from "./subvod-mint.js";
import { createSubVodStore } from "./subvod-store.js";
import { createSubVodFallback } from "./subvod-fallback.js";
import { createSubVodCapture } from "./subvod-capture.js";

const SAMPLE_ULID_1 = "01a28036-1e00-7d63-b709-3c65282234b0"; // 2026-12-16T18:56:00.000Z
const SAMPLE_ULID_2 = "01a25227-be10-77b1-a91e-d0c117fd516a"; // 2026-12-07T20:17:46.000Z
const SAMPLE_UUID_V4 = "550e8400-e29b-41d4-a716-446655440000";
const SAMPLE_DVR =
  "https://stream.kick.com/3c81249a5ce0/ivs/v1/196233775518/gF7htJHIPzP0/2026/12/7/20/17/KGJIfPLtnSnW/media/hls/byte-range-multivariant.m3u8";
const SAMPLE_MASTER =
  "https://stream.kick.com/3c81249a5ce0/ivs/v1/196233775518/gF7htJHIPzP0/2026/12/7/20/17/KGJIfPLtnSnW/media/hls/master.m3u8";

const baseEnv = {
  KICK_CLIENT_ID: "client-id",
  KICK_CLIENT_SECRET: "client-secret",
  ALLOWED_REDIRECT_URIS: "https://localhost/callback",
  UPSTREAM_TIMEOUT_MS: "50",
  TRUST_PROXY: "false",
  LOG_LEVEL: "silent",
  ALLOW_UNAUTHENTICATED_OAUTH: "true",
  FCM_PUSHER_RELAY_ENABLED: "false",
  FCM_SERVICE_ACCOUNT_KEY_PATH: "none",
};

test("capture waits for budget without losing or duplicating poller events", async (t) => {
  let now = Date.now();
  const calls = [];
  const capture = createSubVodCapture({
    config: { captureEnabled: true, captureBudgetPerMin: 60 },
    nowFn: () => now,
    store: { stats: () => ({}) },
    mintClient: {
      isOutboundPaused: () => false,
      getOutboundStatus: () => ({}),
      resolveLiveUlid: async (slug) => {
        calls.push(slug);
        return { ok: false, reason: "stream_not_live" };
      },
    },
  });
  t.after(() => capture.close());
  for (let i = 0; i < 61; i++) capture.enqueue({ source: "poller", slug: "channel" + i });
  await new Promise(setImmediate);
  assert.equal(calls.length, 60);
  assert.equal(capture.stats().queue.depth, 1);
  capture.enqueue({ source: "webhook", slug: "channel0" });
  now += 1000;
  await waitUntil(() => calls.length === 61);
  assert.equal(calls.length, 61);
  assert.equal(new Set(calls).size, 61);
  assert.equal(capture.stats().queue.depth, 0);
});

test("trusted retry respects a full queue and releases its lock", async (t) => {
  const capture = createSubVodCapture({
    config: { captureEnabled: true, captureBudgetPerMin: 1, queueMax: 1 },
    retryDelaysMs: [20],
    store: { stats: () => ({}) },
    mintClient: {
      isOutboundPaused: () => false,
      getOutboundStatus: () => ({}),
      resolveLiveUlid: async () => ({ ok: false, reason: "http_500", retryable: true }),
    },
  });
  t.after(() => capture.close());
  capture.enqueue({ source: "webhook", slug: "first" });
  await new Promise(setImmediate);
  capture.enqueue({ source: "poller", slug: "second" });
  await waitUntil(() => capture.stats().triggers.droppedQueueFull === 1);
  assert.equal(capture.stats().queue.depth, 1);
  assert.equal(capture.stats().queue.inFlight, 0);
});

function makeUuidV7ForMs(ms, suffix = "000000000001") {
  const hex = Math.floor(ms).toString(16).padStart(12, "0");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-7000-8000-${suffix}`;
}

async function waitUntil(pred, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.fail(`Condition not met within ${timeoutMs}ms`);
}

function signedHeaders(secret, method, pathname, body = "") {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const bodySha256 = createHash("sha256").update(body ? Buffer.from(body) : Buffer.alloc(0)).digest("hex");
  const signature = computeHmacSignature(secret, {
    timestamp,
    nonce,
    method: method.toUpperCase(),
    pathname,
    bodySha256,
  });
  return {
    "X-Auth-Timestamp": timestamp,
    "X-Auth-Nonce": nonce,
    "X-Auth-Signature": signature,
  };
}

async function withServer(app, block) {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    return await block(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await app.locals.subvod?.close?.();
    app.locals.metrics?.close?.();
    app.locals.fcmStore?.close?.();
  }
}

function makeTempDir(prefix = "subvod-test-") {
  return mkdtempSync(join(tmpdir(), prefix));
}

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

test("subvod-mint: UUIDv7 decoding, strict URL derivation, and cookie Max-Age=0 deletion", () => {
  assert.equal(new Date(ulidTimestampMs(SAMPLE_ULID_1)).toISOString(), "2026-12-16T18:56:00.000Z");
  assert.equal(new Date(ulidTimestampMs(SAMPLE_ULID_2)).toISOString(), "2026-12-07T20:17:46.000Z");
  assert.equal(computeVodExpirySec(SAMPLE_ULID_1), 1800039360);
  assert.equal(normalizeUuidV7(SAMPLE_UUID_V4), null);
  assert.equal(normalizeUuidV7(SAMPLE_ULID_1.toUpperCase()), SAMPLE_ULID_1);
  assert.equal(normalizeSlug("Asmon_Gold-1.tv"), "asmon_gold-1.tv");
  assert.equal(normalizeSlug("../evil"), null);

  assert.equal(deriveMasterUrl(SAMPLE_DVR), SAMPLE_MASTER);
  assert.equal(deriveMasterUrl(SAMPLE_MASTER), SAMPLE_MASTER);
  assert.equal(deriveMasterUrl(SAMPLE_DVR.replace("https://", "http://")), null);
  assert.equal(deriveMasterUrl(SAMPLE_DVR.replace("stream.kick.com", "evil.example.com")), null);
  assert.equal(deriveMasterUrl(`${SAMPLE_DVR}?token=abc`), null);
  assert.equal(deriveMasterUrl(`${SAMPLE_DVR}#frag`), null);
  assert.equal(deriveMasterUrl(SAMPLE_DVR.replace("stream.kick.com", "user:pass@stream.kick.com")), null);
  assert.equal(deriveMasterUrl(SAMPLE_DVR.replace("stream.kick.com", "stream.kick.com:8443")), null);
  assert.equal(deriveMasterUrl(SAMPLE_DVR.replace("byte-range-multivariant.m3u8", "other.m3u8")), null);
  assert.equal(validateMasterUrl(SAMPLE_DVR), null);
  assert.equal(validateMasterUrl(SAMPLE_MASTER), SAMPLE_MASTER);

  const headers = new Headers();
  headers.append("set-cookie", "__cf_bm=dead; Max-Age=0; Path=/");
  headers.append("set-cookie", "_cfuvid=old; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/");
  const parsed = parseSetCookies({ headers }, Date.now());
  assert.equal(parsed.__cf_bm.deleted, true);
  assert.equal(parsed._cfuvid.deleted, true);
});

test("subvod-mint: single-flight cookie warm-up, cooldown skips duplicate POST, and half-open breaker", async () => {
  let warmCalls = 0;
  let mintCalls = 0;
  let nowMs = 1_700_000_000_000;

  const fetchFn = async (url, init) => {
    if (url === "https://kick.com/") {
      warmCalls += 1;
      const headers = new Headers();
      headers.append("set-cookie", "__cf_bm=abc123; Max-Age=1800; Path=/");
      headers.append("set-cookie", "_cfuvid=def456; Path=/");
      return new Response("ok", { status: 200, headers });
    }
    if (url.includes("/playback")) {
      mintCalls += 1;
      if (!init.headers.Cookie) {
        return jsonResponse(400, { error: "need cookies" });
      }
      return jsonResponse(200, {
        playback_url: {
          vod: "https://web.kick.com/api/v1/stream/manifest.m3u8?init=jwt",
          dvr: SAMPLE_DVR,
        },
      });
    }
    return jsonResponse(404, {});
  };

  const client = createSubVodMintClient({ fetchFn, nowFn: () => nowMs });
  const [r1, r2] = await Promise.all([
    client.mintPlayback(SAMPLE_ULID_1),
    client.mintPlayback(SAMPLE_ULID_2),
  ]);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(warmCalls, 1);

  // Cooldown returns false so failing 400 does NOT duplicate the POST with identical cookies
  let cooldownMintCalls = 0;
  const cdClient = createSubVodMintClient({
    nowFn: () => nowMs,
    cookieWarmCooldownMs: 30_000,
    fetchFn: async (url) => {
      if (url === "https://kick.com/") {
        const headers = new Headers();
        headers.append("set-cookie", "__cf_bm=tok1; Max-Age=1800");
        return new Response("ok", { status: 200, headers });
      }
      cooldownMintCalls += 1;
      return jsonResponse(400, {});
    },
  });
  await cdClient.mintPlayback(SAMPLE_ULID_1); // 1 initial + 1 retry after warm = 2
  assert.equal(cooldownMintCalls, 2);
  await cdClient.mintPlayback(SAMPLE_ULID_2); // within cooldown -> 1 call only, no duplicate retry
  assert.equal(cooldownMintCalls, 3);

  // Breaker: half-open allows only 1 probe and concurrent burst doesn't double pause repeatedly
  let releaseProbe;
  let blockCalls = 0;
  const blockedClient = createSubVodMintClient({
    nowFn: () => nowMs,
    breakerThreshold: 3,
    breakerBaseMs: 60_000,
    fetchFn: async () => {
      blockCalls += 1;
      if (blockCalls === 4) {
        return new Promise((resolve) => {
          releaseProbe = () => resolve(new Response("ok", { status: 200 }));
        });
      }
      return new Response("blocked", { status: 429 });
    },
  });
  await Promise.all([
    blockedClient.resolveLiveUlid("c1"),
    blockedClient.resolveLiveUlid("c2"),
    blockedClient.resolveLiveUlid("c3"),
  ]);
  assert.equal(blockedClient.isOutboundPaused(), true);
  assert.equal(blockedClient.getOutboundStatus().breakerState, "open");
  nowMs += 61_000;
  assert.equal(blockedClient.getOutboundStatus().breakerState, "half_open");
  const probe1 = blockedClient.resolveLiveUlid("c4");
  const blockedDuringProbe = await blockedClient.resolveLiveUlid("c5");
  assert.equal(blockedDuringProbe.reason, "outbound_paused");
  releaseProbe();
  await probe1;
  assert.equal(blockedClient.getOutboundStatus().breakerState, "closed");
});

test("subvod-store: daily rollover, replay, corrupt tolerance, 31d pruning, maxEntries cap, expired rejection, and flush", async () => {
  const dir = makeTempDir();
  try {
    let nowMs = Date.parse("2026-12-27T12:00:00Z");
    const ulidA = makeUuidV7ForMs(nowMs - 3600_000, "000000000001");
    const ulidB = makeUuidV7ForMs(nowMs - 7200_000, "000000000002");
    const ulidC = makeUuidV7ForMs(nowMs - 10800_000, "000000000003");
    const oldFile = join(dir, "subvod-2026-11-20.ndjson");
    writeFileSync(oldFile, "not-valid-json\n", "utf8");
    const recentFile = join(dir, "subvod-2026-12-26.ndjson");
    writeFileSync(
      recentFile,
      `{"bad":true}\n${JSON.stringify({
        id: ulidA,
        url: SAMPLE_MASTER,
        expiresAt: Math.floor(nowMs / 1000) + 86400,
        source: "webhook",
      })}\n`,
      "utf8"
    );

    const store = createSubVodStore({
      dataDir: dir,
      maxEntries: 2,
      nowFn: () => nowMs,
      pruneIntervalMs: 0,
    });
    assert.equal(store.stats().malformedLines, 2);
    assert.equal(store.get(ulidA)?.url, SAMPLE_MASTER);

    // Expired records are rejected by put()
    assert.equal(
      store.put({ id: ulidC, url: SAMPLE_MASTER, expiresAt: Math.floor(nowMs / 1000) - 10, source: "client" }),
      false
    );

    // Putting 2 more triggers maxEntries=2 eviction (evicts oldest inserted ulidA)
    assert.equal(
      store.put({ id: ulidB, url: SAMPLE_MASTER, slug: "tester", expiresAt: Math.floor(nowMs / 1000) + 86400, capturedAt: nowMs, source: "client" }),
      true
    );
    assert.equal(
      store.put({ id: ulidC, url: SAMPLE_MASTER, slug: "a".repeat(200), expiresAt: Math.floor(nowMs / 1000) + 86400, capturedAt: nowMs, source: "client" }),
      true
    );
    assert.equal(store.stats().capEvictions, 1);
    assert.equal(store.stats().entries, 2);
    assert.equal(store.get(ulidA), null);
    await store.close();

    // Verify oversized slug was sanitized to null on disk (stays tiny under PIPE_BUF)
    const diskContent = readFileSync(join(dir, "subvod-2026-12-27.ndjson"), "utf8");
    const parsedLines = diskContent.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(parsedLines[1].slug, null);

    const reloaded = createSubVodStore({ dataDir: dir, nowFn: () => nowMs, pruneIntervalMs: 0 });
    assert.equal(reloaded.get(ulidB)?.url, SAMPLE_MASTER);
    reloaded.prune();
    assert.equal(existsSync(oldFile), false);
    assert.equal(existsSync(recentFile), true);
    await reloaded.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("subvod-fallback: redirect:error, strict validation, single-flight, 64KB cap, 200 garbage trips breaker, negative cache, toggle", async () => {
  let nowMs = Date.parse("2026-12-27T12:00:00Z");
  const freshUlid = makeUuidV7ForMs(nowMs - 3600_000, "000000000001");
  const missUlid = makeUuidV7ForMs(nowMs - 7200_000, "000000000002");
  const badUlid = makeUuidV7ForMs(nowMs - 10800_000, "000000000003");
  const htmlUlid = makeUuidV7ForMs(nowMs - 12000_000, "000000000004");
  const bigUlid = makeUuidV7ForMs(nowMs - 14400_000, "000000000005");
  let calls = 0;
  let sawRedirectError = false;

  const fetchFn = async (url, init) => {
    if (init?.redirect === "error") sawRedirectError = true;
    calls += 1;
    if (url.endsWith(freshUlid)) {
      await new Promise((r) => setTimeout(r, 10));
      return jsonResponse(200, {
        ulid: freshUlid,
        url: SAMPLE_MASTER,
        started_at: new Date(nowMs - 3600_000).toISOString(),
        expires_at: Math.floor((nowMs - 3600_000) / 1000) + 30 * 86400 + 904,
        channel_slug: "x".repeat(50_000), // oversized slug must be rejected by normalizeSlug
      });
    }
    if (url.endsWith(missUlid)) return jsonResponse(422, { detail: "unprocessable" });
    if (url.endsWith(badUlid)) {
      return jsonResponse(200, {
        ulid: badUlid,
        url: "https://evil.example.com/master.m3u8",
        started_at: new Date(nowMs - 3600_000).toISOString(),
        expires_at: Math.floor(nowMs / 1000) + 3600,
      });
    }
    if (url.endsWith(htmlUlid)) return new Response("<html>maintenance</html>", { status: 200 });
    if (url.endsWith(bigUlid)) return new Response("x".repeat(70_000), { status: 200 });
    return jsonResponse(500, { error: "boom" });
  };

  const fb = createSubVodFallback({
    baseUrl: "https://rid.feeltheheat.tech",
    fetchFn,
    nowFn: () => nowMs,
    breakerThreshold: 3,
  });

  const [a, b] = await Promise.all([fb.lookup(freshUlid), fb.lookup(freshUlid)]);
  assert.equal(sawRedirectError, true);
  assert.equal(a.status, "hit");
  assert.equal(b.status, "hit");
  assert.equal(a.slug, null); // oversized channel_slug sanitized
  assert.equal(calls, 1);

  assert.equal((await fb.lookup(missUlid)).status, "miss");
  const callsAfterMiss = calls;
  assert.equal((await fb.lookup(missUlid)).cached, true);
  assert.equal(calls, callsAfterMiss);

  // 3 invalid/garbage 200 responses (bad host + HTML + >64KB) MUST trip the breaker
  assert.equal((await fb.lookup(badUlid)).status, "invalid");
  assert.equal((await fb.lookup(htmlUlid)).status, "invalid");
  assert.equal((await fb.lookup(bigUlid)).status, "invalid");
  assert.equal(fb.stats().breakerState, "open");
  assert.equal((await fb.lookup(makeUuidV7ForMs(nowMs - 22_000_000, "000000000009"))).status, "breaker_open");

  assert.equal(fb.setEnabled(false), false);
  assert.equal((await fb.lookup(freshUlid)).status, "disabled");
});

test("subvod-capture: hostile client report cannot suppress webhook capture; retry ULID swap cleans pendingUlids; close cancels timers; concurrent fallback writes once", async () => {
  const dir = makeTempDir();
  try {
    let nowMs = Date.parse("2026-12-27T18:00:00Z");
    const bogusUlid = makeUuidV7ForMs(nowMs - 60_000, "0000000000aa");
    const realUlid1 = makeUuidV7ForMs(nowMs - 30_000, "0000000000bb");
    const realUlid2 = makeUuidV7ForMs(nowMs - 10_000, "0000000000cc");
    const fbUlid = makeUuidV7ForMs(nowMs - 120_000, "0000000000dd");
    const staleClientUlid = makeUuidV7ForMs(nowMs - 3 * 86400_000, "0000000000ee");

    let webhookResolveCount = 0;
    const store = createSubVodStore({ dataDir: dir, nowFn: () => nowMs, pruneIntervalMs: 0 });
    const mintClient = createSubVodMintClient({
      nowFn: () => nowMs,
      fetchFn: async (url) => {
        if (url.includes("/channels/target/livestream")) {
          webhookResolveCount += 1;
          const id = webhookResolveCount === 1 ? realUlid1 : realUlid2;
          return jsonResponse(200, { data: { livestream: { id, start_time: new Date(nowMs).toISOString(), channel_id: 77 } } });
        }
        if (url.includes(bogusUlid)) return jsonResponse(400, {});
        if (url.includes(realUlid1)) return jsonResponse(200, { playback_url: { dvr: "" } }); // triggers retry
        if (url.includes(realUlid2)) return jsonResponse(200, { playback_url: { dvr: SAMPLE_DVR } });
        return jsonResponse(404, {});
      },
    });
    const fallback = createSubVodFallback({
      baseUrl: "https://rid.feeltheheat.tech",
      nowFn: () => nowMs,
      fetchFn: async () => {
        await new Promise((r) => setTimeout(r, 15));
        return jsonResponse(200, {
          ulid: fbUlid,
          url: SAMPLE_MASTER,
          started_at: new Date(nowMs - 120_000).toISOString(),
          expires_at: Math.floor((nowMs - 120_000) / 1000) + 30 * 86400,
          channel_slug: "fbchan",
        });
      },
    });

    const capture = createSubVodCapture({
      config: { captureEnabled: true, slugCooldownSec: 60, queueMax: 10 },
      store,
      mintClient,
      fallback,
      nowFn: () => nowMs,
      retryDelaysMs: [15],
    });

    // Stale client ULID (>24h old) rejected immediately
    capture.enqueue({ slug: "target", ulid: staleClientUlid, source: "client" });
    assert.equal(capture.stats().triggers.staleClientUlid, 1);

    // Hostile client report with bogus ULID fails without blocking trusted webhook for same slug
    capture.enqueue({ slug: "target", ulid: bogusUlid, source: "client" });
    capture.enqueue({ slug: "target", source: "webhook" });

    await waitUntil(() => store.has(realUlid2));
    // Old ULID from attempt 0 must have been evicted from pendingUlids when attempt 1 resolved realUlid2
    const oldLookup = await capture.lookup(realUlid1);
    assert.equal(oldLookup.body.retry_after, undefined);
    // Client-report failures did not poison consecutiveFailures; webhook succeeded
    assert.equal(capture.stats().captures.bySource.webhook, 1);

    // Concurrent fallback hits write only ONE NDJSON line
    const [fb1, fb2, fb3] = await Promise.all([
      capture.lookup(fbUlid),
      capture.lookup(fbUlid),
      capture.lookup(fbUlid),
    ]);
    assert.equal(fb1.status, 200);
    assert.equal(fb2.status, 200);
    assert.equal(fb3.status, 200);
    await store.flush();
    const lines = readFileSync(join(dir, "subvod-2026-12-27.ndjson"), "utf8")
      .trim()
      .split("\n")
      .filter((l) => l.includes(fbUlid));
    assert.equal(lines.length, 1);

    // Day 30..31 expired entry stays 410 without hitting fallback again
    const fbBefore = fallback.stats().counters.miss + fallback.stats().counters.hit;
    nowMs += 30 * 86400_000 + 60_000; // 30d + 1m (under 31d fast-reject)
    assert.equal((await capture.lookup(fbUlid)).status, 410);
    assert.equal((await capture.lookup(fbUlid)).status, 410);
    assert.equal(fallback.stats().counters.miss + fallback.stats().counters.hit, fbBefore);

    await capture.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("HTTP routes: HMAC GET signing, true pino privacy exclusion, /v1/vod/stats 404 without adminToken, and bucketing", async () => {
  const dir = makeTempDir();
  const secret = "test-hmac-secret";
  const adminToken = "admin-secret-token";
  const nowMs = Date.now();
  const liveUlid = makeUuidV7ForMs(nowMs - 60_000);
  const expiredUlid = makeUuidV7ForMs(nowMs - 35 * 86400_000);

  const logs = [];
  const logger = pino(
    { level: "debug" },
    {
      write(chunk) {
        logs.push(JSON.parse(chunk));
      },
    }
  );

  let fallbackCalls = 0;
  let resolveCalls = 0;
  let mintCalls = 0;
  const fetchFn = async (url) => {
    if (url.includes("/livestream")) {
      resolveCalls += 1;
      return jsonResponse(200, {
        data: { livestream: { id: liveUlid, start_time: new Date(nowMs - 60_000).toISOString(), channel_id: 123 } },
      });
    }
    if (url.includes("/playback")) {
      mintCalls += 1;
      return jsonResponse(200, { playback_url: { dvr: SAMPLE_DVR } });
    }
    if (url.includes("rid.feeltheheat.tech")) {
      fallbackCalls += 1;
      return jsonResponse(404, { detail: "not captured" });
    }
    return jsonResponse(404, {});
  };

  const metrics = createMetricsStore({ salt: "salt-123", dataPath: join(dir, "metrics.json") });
  const cfg = {
    ...loadConfig({
      ...baseEnv,
      APP_HMAC_SECRET: secret,
      ALLOW_UNAUTHENTICATED_OAUTH: "false",
      METRICS_SALT: "salt-123",
      METRICS_ADMIN_TOKEN: adminToken,
      SUBVOD_CAPTURE_ENABLED: "true",
      SUBVOD_DATA_DIR: join(dir, "subvod"),
      SUBVOD_FALLBACK_URL: "https://rid.feeltheheat.tech",
    }),
    logger, // injected BEFORE createApp so pinoHttp binds to our capturing logger!
  };
  const app = createApp(cfg, { fetch: fetchFn, metrics });

  try {
    await withServer(app, async (baseUrl) => {
      // Bucketing consistency across trailing slashes & case
      assert.equal(bucketEndpoint("GET", `/v1/vod/${liveUlid}/`), "GET /v1/vod/:id");
      assert.equal(bucketEndpoint("GET", `/v1/vod/STATS`), "GET /v1/vod/stats");
      assert.equal(bucketEndpoint("GET", `/v1/vod/stats/`), "GET /v1/vod/stats");

      const unauth = await fetch(`${baseUrl}/v1/vod/${liveUlid}`);
      assert.equal(unauth.status, 401);
      assert.equal(metrics.computeStats().counters.today.endpoints["GET /v1/vod/:id"]?.hmac, 1);

      const v4Path = `/v1/vod/${SAMPLE_UUID_V4}`;
      const v4Res = await fetch(`${baseUrl}${v4Path}`, { headers: signedHeaders(secret, "GET", v4Path) });
      assert.equal(v4Res.status, 400);
      assert.equal(fallbackCalls, 0);

      const oldPath = `/v1/vod/${expiredUlid}`;
      const oldRes = await fetch(`${baseUrl}${oldPath}`, { headers: signedHeaders(secret, "GET", oldPath) });
      assert.equal(oldRes.status, 410);
      assert.equal(fallbackCalls, 0);

      const reportBody = JSON.stringify({ slug: "streamer1", livestream_id: liveUlid });
      const reportRes = await fetch(`${baseUrl}/v1/vod/report`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...signedHeaders(secret, "POST", "/v1/vod/report", reportBody),
        },
        body: reportBody,
      });
      assert.equal(reportRes.status, 202);
      await waitUntil(() => mintCalls === 1);
      assert.equal(resolveCalls, 0);

      const hitPath = `/v1/vod/${liveUlid}`;
      const hitRes = await fetch(`${baseUrl}${hitPath}`, { headers: signedHeaders(secret, "GET", hitPath) });
      assert.equal(hitRes.status, 200);
      const hitJson = await hitRes.json();
      assert.equal(hitJson.url, SAMPLE_MASTER);
      assert.equal(hitJson.source, "client");
      assert.ok(hitJson.expires_in > 0);
      assert.match(hitRes.headers.get("cache-control") || "", /^private, max-age=\d+$/);

      // Assert pino-http NEVER logged any request with remoteAddress/headers for /v1/vod/report or /v1/vod/:id
      const vodHttpAccessLogs = logs.filter(
        (l) => l.req && (l.req.url?.startsWith("/v1/vod/report") || l.req.url?.startsWith(`/v1/vod/${liveUlid}`))
      );
      assert.equal(vodHttpAccessLogs.length, 0);

      const statsRes = await fetch(`${baseUrl}/v1/vod/stats`, { headers: { "X-Admin-Token": adminToken } });
      assert.equal(statsRes.status, 200);
      assert.equal((await statsRes.json()).captures.ok, 1);

      const toggleRes = await fetch(`${baseUrl}/v1/vod/fallback`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
        body: JSON.stringify({ enabled: false }),
      });
      assert.equal(toggleRes.status, 200);
      assert.equal((await toggleRes.json()).enabled, false);
    });

    // Without METRICS_ADMIN_TOKEN, GET /v1/vod/stats returns 404 (does NOT fall through to :id -> 400/401)
    const noAdminApp = createApp(loadConfig({ ...baseEnv, SUBVOD_DATA_DIR: join(dir, "subvod2") }), { fetch: fetchFn });
    await withServer(noAdminApp, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/v1/vod/stats`);
      assert.equal(res.status, 404);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("webhook & poller onLiveStream hooks: sync non-blocking, duplicate branch fires, first poll captures", async () => {
  const events = [];
  const fcmStore = createFcmStore({ dataFile: join(makeTempDir(), "fcm.json") });
  const seenStreams = new Map();

  let threw = false;
  const res1 = await handleWebhookLiveEvent({
    eventType: "livestream.status.updated",
    payload: {
      is_live: true,
      started_at: "2026-12-27T10:00:00Z",
      broadcaster: { user_id: 42, channel_slug: "subchan" },
    },
    fcmStore,
    messaging: null,
    seenStreams,
    onLiveStream: (ev) => {
      events.push(ev);
      if (!threw) {
        threw = true;
        throw new Error("sync hook error must be swallowed");
      }
    },
  });
  assert.equal(res1.ok, true);
  assert.equal(res1.subscriberCount, 0);
  assert.equal(events.length, 1);

  const res2 = await handleWebhookLiveEvent({
    eventType: "livestream.status.updated",
    payload: {
      is_live: true,
      started_at: "2026-12-27T10:00:00Z",
      broadcaster: { user_id: 42, channel_slug: "subchan" },
    },
    fcmStore,
    messaging: null,
    seenStreams,
    onLiveStream: (ev) => events.push(ev),
  });
  assert.equal(res2.duplicate, true);
  assert.equal(events.length, 2);

  fcmStore.subscribe({ token: "a".repeat(30), channelIds: ["999"] });
  const pollerEvents = [];
  const pollerSeen = new Map();
  const poller = createLiveStreamPoller({
    fcmStore,
    messaging: { sendEachForMulticast: async () => ({ successCount: 0, failureCount: 0, responses: [] }) },
    config: { kickClientId: "cid", kickClientSecret: "csec" },
    seenStreams: pollerSeen,
    pollIntervalMs: 60_000,
    fetchFn: async (url) => {
      if (url.includes("oauth/token")) {
        return jsonResponse(200, { access_token: "tok", expires_in: 3600 });
      }
      return jsonResponse(200, {
        data: [
          {
            broadcaster_user_id: 999,
            slug: "polledchan",
            stream: { is_live: true, start_time: "2026-12-27T11:00:00Z" },
          },
        ],
      });
    },
    onLiveStream: (ev) => pollerEvents.push(ev),
  });
  await poller.checkLiveStreams();
  assert.equal(pollerEvents.length, 1);
  assert.equal(pollerEvents[0].source, "poller");
  await poller.checkLiveStreams();
  assert.equal(pollerEvents.length, 1);
  poller.close();
  fcmStore.close();
});

test("loadConfig validates SUBVOD_* env vars, blocks private/IPv6-mapped SSRF hosts, allows public fc*/fd* domains", () => {
  const defaults = loadConfig(baseEnv);
  assert.equal(defaults.subvod.captureEnabled, false);
  assert.equal(defaults.subvod.fallbackUrl, "");
  assert.equal(defaults.subvod.captureConcurrency, 4);

  // Public domains starting with fc/fd must NOT be falsely rejected
  const fdDomain = loadConfig({ ...baseEnv, SUBVOD_FALLBACK_URL: "https://fd.example.com" });
  assert.equal(fdDomain.subvod.fallbackUrl, "https://fd.example.com");
  const fcDomain = loadConfig({ ...baseEnv, SUBVOD_FALLBACK_URL: "https://fc-cdn.org/" });
  assert.equal(fcDomain.subvod.fallbackUrl, "https://fc-cdn.org");

  for (const bad of [
    "http://insecure.example.com",
    "https://user:pass@rid.feeltheheat.tech",
    "https://127.0.0.1:8443",
    "https://localhost/api",
    "https://169.254.169.254/latest",
    "https://100.64.0.1/",
    "https://0.1.2.3/",
    "https://[::1]/",
    "https://[::]/",
    "https://[::ffff:127.0.0.1]/",
    "https://[::ffff:169.254.169.254]/",
    "https://[::127.0.0.1]/",
    "https://[::7f00:1]/",
    "https://[64:ff9b::127.0.0.1]/",
    "https://[100::1]/",
    "https://[ff02::1]/",
    "https://[fc00::1]/",
    "https://[fe80::1]/",
    "https://224.0.0.1/",
    "https://240.0.0.1/",
    "https://198.18.0.1/",
  ]) {
    assert.throws(() => loadConfig({ ...baseEnv, SUBVOD_FALLBACK_URL: bad }), `Should reject ${bad}`);
  }
  // Public IPv6 literal should be accepted
  const pubV6 = loadConfig({ ...baseEnv, SUBVOD_FALLBACK_URL: "https://[2606:4700::1111]/" });
  assert.equal(pubV6.subvod.fallbackUrl, "https://[2606:4700::1111]");
  assert.throws(() => loadConfig({ ...baseEnv, SUBVOD_CAPTURE_CONCURRENCY: "99" }));
  assert.throws(() => loadConfig({ ...baseEnv, SUBVOD_QUEUE_MAX: "5" }));
});

test("capture queue displacement of a retrying client job releases clientInFlightSlugs without leaking or clearing trusted pendingUlids", async () => {
  const dir = mkdtempSync(join(tmpdir(), "subvod-displace-retry-"));
  const store = createSubVodStore({ dataDir: dir });
  const nowMs = Date.now();
  const ulidC = makeUuidV7ForMs(nowMs - 1000, "000000000070");
  const ulidW = makeUuidV7ForMs(nowMs - 500, "000000000071");
  let holdBlocker;
  const blockerPromise = new Promise((r) => { holdBlocker = r; });
  let blockerStarted = false;
  let clientFailed = false;

  const mintClient = {
    isOutboundPaused: () => false,
    getOutboundStatus: () => ({ pausedUntilMs: 0, pauseReason: null }),
    resolveLiveUlid: async (slug) => {
      if (slug === "client_retry") {
        clientFailed = true;
        return { ok: false, reason: "http_500", retryable: true };
      }
      return { ok: true, ulid: ulidW, channelId: "71", startedAt: new Date(nowMs - 500).toISOString() };
    },
    mintPlayback: async (ulid) => {
      if (ulid === ulidC) {
        blockerStarted = true;
        await blockerPromise;
        return { ok: false, reason: "http_404", retryable: false };
      }
      return {
        ok: true,
        masterUrl: `https://stream.kick.com/abc123/ivs/v1/1/ch/2026/12/27/12/00/${ulid.slice(-12)}/media/hls/master.m3u8`,
      };
    },
  };

  const capture = createSubVodCapture({
    config: {
      captureEnabled: true,
      captureConcurrency: 1,
      queueMax: 1,
      slugCooldownSec: 0,
    },
    store,
    mintClient,
    retryDelaysMs: [120],
    nowFn: () => nowMs,
  });

  // 1. Client job runs first, fails retryably, and enters retry timer (attempt = 1, still in clientInFlightSlugs).
  capture.enqueue({ slug: "client_retry", source: "client" });
  await waitUntil(() => clientFailed && capture.stats().queue.inFlight === 1);

  // 2. Occupy the single worker with a long-running trusted job (holding pendingUlids[ulidC]) before retry fires.
  capture.enqueue({ slug: "blocker", ulid: ulidC, source: "webhook" });
  await waitUntil(() => blockerStarted);
  // Wait deterministically until retry timer re-queues client_retry behind blocker
  await waitUntil(() => capture.stats().queue.depth === 1 && capture.stats().queue.inFlight === 2);

  // 3. Trusted webhook arrives while queue is full (queueMax = 1) -> displaces retrying client_retry!
  capture.enqueue({ slug: "trusted_winner", ulid: ulidW, source: "webhook" });
  // Client job with blocker's ULID failing cannot clear trusted pendingUlids[ulidC]
  const pendingCheck = await capture.lookup(ulidC);
  assert.equal(pendingCheck.status, 404);
  assert.equal(pendingCheck.body.retry_after, 30);

  holdBlocker();
  await waitUntil(() => capture.stats().queue.inFlight === 0 && capture.stats().queue.depth === 0 && store.has(ulidW));

  assert.equal(capture.stats().queue.inFlight, 0, "retrying client job lock must be released on displacement");
  assert.equal(capture.stats().queue.depth, 0);
  assert.equal(store.has(ulidW), true);
  assert.equal(store.has(ulidC), false);

  await capture.close();
  rmSync(dir, { recursive: true, force: true });
});

test("capture.close cancels active retry timers, reportDistinctSlugsPerHour caps distinct client slugs, client failure preserves trusted pendingUlids, and store.put rejection does not increment captures.ok", async () => {
  const dir = mkdtempSync(join(tmpdir(), "subvod-edge-"));
  const realStore = createSubVodStore({ dataDir: dir });
  const nowMs = Date.now();
  const ulid = makeUuidV7ForMs(nowMs - 2000, "000000000080");

  // Part A: close() cancels active retry timers cleanly & client failure cannot delete trusted pendingUlids
  let resolveCalls = 0;
  let holdTrusted;
  const trustedHold = new Promise((r) => { holdTrusted = r; });
  let trustedRunning = false;
  let clientMintFailed = false;
  const captureA = createSubVodCapture({
    config: {
      captureEnabled: true,
      captureConcurrency: 3,
      slugCooldownSec: 0,
      reportDistinctSlugsPerHour: 2,
    },
    store: realStore,
    mintClient: {
      isOutboundPaused: () => false,
      getOutboundStatus: () => ({ pausedUntilMs: 0, pauseReason: null }),
      resolveLiveUlid: async () => {
        resolveCalls += 1;
        return { ok: false, reason: "http_502", retryable: true };
      },
      mintPlayback: async (mintUlid) => {
        if (mintUlid === ulid && !trustedRunning) {
          trustedRunning = true;
          await trustedHold;
          return { ok: false, reason: "http_404", retryable: false };
        }
        clientMintFailed = true;
        return { ok: false, reason: "http_404", retryable: false };
      },
    },
    retryDelaysMs: [50],
    nowFn: () => nowMs,
  });

  // Trusted job registers ulid in pendingUlids while in flight
  captureA.enqueue({ slug: "trusted_holder", ulid, source: "webhook" });
  await waitUntil(() => trustedRunning);

  // Hostile client report with same ulid fails immediately, yet must NOT clear trusted pendingUlids[ulid]
  captureA.enqueue({ slug: "slug_one", ulid, source: "client" });
  await waitUntil(() => clientMintFailed);
  const stillPending = await captureA.lookup(ulid);
  assert.equal(stillPending.status, 404);
  assert.equal(stillPending.body.retry_after, 30);

  // reportDistinctSlugsPerHour cap: 2 distinct client slugs accepted (slug_one + slug_two), 3rd dropped
  captureA.enqueue({ slug: "slug_two", source: "client" });
  captureA.enqueue({ slug: "slug_three", source: "client" });
  await waitUntil(() => resolveCalls >= 1 && captureA.stats().triggers.reportHourCap === 1);
  assert.equal(captureA.stats().triggers.reportHourCap, 1);

  const callsBeforeClose = resolveCalls;
  holdTrusted();
  await captureA.close();
  assert.equal(captureA.stats().queue.inFlight, 0);
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(resolveCalls, callsBeforeClose, "retry timers must not fire after close()");

  // Part B: store.put() returning false does not increment captures.ok
  const rejectingStore = {
    has: () => false,
    get: () => null,
    put: () => false,
    stats: () => ({ entries: 0, liveEntries: 0, expiredEntries: 0 }),
    close: () => Promise.resolve(),
  };
  const captureB = createSubVodCapture({
    config: {
      captureEnabled: true,
      slugCooldownSec: 0,
    },
    store: rejectingStore,
    mintClient: {
      isOutboundPaused: () => false,
      getOutboundStatus: () => ({ pausedUntilMs: 0, pauseReason: null }),
      resolveLiveUlid: async () => ({ ok: true, ulid, channelId: "80", startedAt: new Date(nowMs - 2000).toISOString() }),
      mintPlayback: async () => ({
        ok: true,
        masterUrl: "https://stream.kick.com/abc123/ivs/v1/1/ch/2026/12/27/12/00/abcdefghijkl/media/hls/master.m3u8",
      }),
    },
    nowFn: () => nowMs,
  });
  captureB.enqueue({ slug: "reject_test", ulid, source: "webhook" });
  await waitUntil(() => captureB.stats().captures.failedByReason.store_rejected === 1);
  assert.equal(captureB.stats().captures.ok, 0);
  assert.equal(captureB.stats().captures.failedByReason.store_rejected, 1);

  await captureB.close();
  await realStore.close();
  rmSync(dir, { recursive: true, force: true });
});

test("subvod-mint: resolveLiveUlid sends warmed cookies and retries once on 403", async () => {
  const ulid = makeUuidV7ForMs(Date.now());
  let resolveCalls = 0;
  let sawCookieOnRetry = false;
  const fetchFn = async (url, init) => {
    if (url === "https://kick.com/") {
      return {
        ok: true,
        status: 200,
        headers: { getSetCookie: () => ["__cf_bm=fresh_cookie; Path=/; HttpOnly"] },
        body: { cancel: async () => {} },
      };
    }
    if (url.includes("/livestream")) {
      resolveCalls += 1;
      if (resolveCalls === 1) {
        return jsonResponse(403, { error: "cf_challenge" });
      }
      sawCookieOnRetry = (init?.headers?.Cookie || "").includes("__cf_bm=fresh_cookie");
      return jsonResponse(200, {
        data: { livestream: { id: ulid, channel_id: 99, created_at: new Date().toISOString() } },
      });
    }
    throw new Error(`unexpected url: ${url}`);
  };

  const client = createSubVodMintClient({ fetchFn });
  const res = await client.resolveLiveUlid("test_channel");
  assert.equal(res.ok, true);
  assert.equal(res.ulid, ulid);
  assert.equal(resolveCalls, 2);
  assert.equal(sawCookieOnRetry, true);
});

test("subvod-fallback: 30-31d expired VOD does not trip breaker, mismatched ulid rejected, far-future clamped to UUIDv7+30d, concurrent errors do not escalate to max", async () => {
  const nowMs = Date.parse("2026-12-27T12:00:00Z");
  const nowSec = Math.floor(nowMs / 1000);
  const agedUlid = makeUuidV7ForMs(nowMs - 30.5 * 86400 * 1000, "0000000000a1");
  const freshUlid = makeUuidV7ForMs(nowMs - 3600 * 1000, "0000000000a2");
  const wrongUlid = makeUuidV7ForMs(nowMs - 1800 * 1000, "0000000000a3");

  const fallback = createSubVodFallback({
    baseUrl: "https://fallback.example.test",
    nowFn: () => nowMs,
    fetchFn: async (url) => {
      if (url.includes(agedUlid)) {
        return jsonResponse(200, {
          ulid: agedUlid,
          url: SAMPLE_MASTER,
          started_at: new Date(nowMs - 30.5 * 86400 * 1000).toISOString(),
          expires_at: nowSec + 3600,
        });
      }
      if (url.includes(freshUlid)) {
        return jsonResponse(200, {
          ulid: freshUlid,
          url: SAMPLE_MASTER,
          started_at: "2099-01-01T00:00:00Z",
          expires_at: Math.floor(Date.parse("2099-02-01T00:00:00Z") / 1000),
        });
      }
      if (url.includes(wrongUlid)) {
        return jsonResponse(200, {
          ulid: freshUlid,
          url: SAMPLE_MASTER,
          started_at: new Date(nowMs - 1800 * 1000).toISOString(),
          expires_at: nowSec + 86400,
        });
      }
      return jsonResponse(503, { error: "down" });
    },
  });

  // 30.5d VOD returns expired cleanly and does NOT increment error / trip breaker
  const expiredRes = await fallback.lookup(agedUlid);
  assert.equal(expiredRes.status, "expired");
  assert.equal(fallback.stats().counters.error, 0);
  assert.equal(fallback.stats().breakerState, "closed");

  // Far-future started_at / expires_at is clamped to UUIDv7 timestamp + 30d
  const freshRes = await fallback.lookup(freshUlid);
  assert.equal(freshRes.status, "hit");
  assert.equal(freshRes.expiresAt, computeVodExpirySec(freshUlid));

  // Mismatched data.ulid is rejected
  const mismatchRes = await fallback.lookup(wrongUlid);
  assert.equal(mismatchRes.status, "invalid");

  // Concurrent failures on distinct ULIDs trip breaker to base 60s, not straight to 15m
  const errFallback = createSubVodFallback({
    baseUrl: "https://fallback.example.test",
    nowFn: () => nowMs,
    breakerThreshold: 3,
    breakerBaseMs: 60_000,
    breakerMaxMs: 900_000,
    fetchFn: async () => {
      await new Promise((r) => setTimeout(r, 10));
      return jsonResponse(503, { error: "down" });
    },
  });
  const ids = Array.from({ length: 6 }, (_, i) => makeUuidV7ForMs(nowMs - i * 1000, `0000000000b${i}`));
  await Promise.all(ids.map((id) => errFallback.lookup(id)));
  assert.equal(errFallback.stats().breakerState, "open");
  assert.equal(Date.parse(errFallback.stats().breakerUntil) - nowMs, 60_000);
});

test("subvod-mint: concurrent cold-start 403s retry using newly warmed cookies without tripping breaker, and rejects trailing ?/# URLs", async () => {
  assert.equal(validateMasterUrl(`${SAMPLE_MASTER}?`), null);
  assert.equal(validateMasterUrl(`${SAMPLE_MASTER}#`), null);

  let warmCalls = 0;
  let releaseFirst403;
  const first403Barrier = new Promise((r) => { releaseFirst403 = r; });
  let initial403Count = 0;
  const ulids = [0, 1, 2, 3].map((i) => makeUuidV7ForMs(Date.now() - i * 1000, `0000000000c${i}`));

  const fetchFn = async (url, init) => {
    if (url === "https://kick.com/") {
      warmCalls += 1;
      return {
        ok: true,
        status: 200,
        headers: { getSetCookie: () => ["__cf_bm=shared_fresh; Path=/; HttpOnly"] },
        body: { cancel: async () => {} },
      };
    }
    const idx = Number(url.match(/ch_(\d+)/)?.[1] ?? 0);
    const hasCookie = (init?.headers?.Cookie || "").includes("__cf_bm=shared_fresh");
    if (!hasCookie) {
      initial403Count += 1;
      if (idx === 0) {
        await first403Barrier;
      } else if (initial403Count === 4) {
        releaseFirst403();
      } else {
        await new Promise((r) => setTimeout(r, 15));
      }
      return jsonResponse(403, { error: "cf" });
    }
    return jsonResponse(200, {
      data: { livestream: { id: ulids[idx], channel_id: idx + 1, start_time: new Date().toISOString() } },
    });
  };

  const client = createSubVodMintClient({ fetchFn, breakerThreshold: 3 });
  const results = await Promise.all([0, 1, 2, 3].map((i) => client.resolveLiveUlid(`ch_${i}`)));
  assert.ok(results.every((r) => r.ok), "all 4 concurrent callers must succeed after cookie warm-up");
  assert.equal(warmCalls, 1);
  assert.equal(client.getOutboundStatus().breakerState, "closed");
});

test("subvod-store: truncated trailing line without newline does not corrupt post-restart append", async () => {
  const dir = makeTempDir();
  try {
    const nowMs = Date.parse("2026-12-27T12:00:00Z");
    const ulidA = makeUuidV7ForMs(nowMs - 1000, "0000000000d1");
    const file = join(dir, "subvod-2026-12-27.ndjson");
    writeFileSync(file, `{"id":"truncated_without_newline`, "utf8");

    const store = createSubVodStore({ dataDir: dir, nowFn: () => nowMs, pruneIntervalMs: 0 });
    assert.equal(
      store.put({
        id: ulidA,
        url: SAMPLE_MASTER,
        expiresAt: Math.floor(nowMs / 1000) + 86400,
        capturedAt: nowMs,
        source: "",
      }),
      true
    );
    await store.close();

    const reloaded = createSubVodStore({ dataDir: dir, nowFn: () => nowMs, pruneIntervalMs: 0 });
    assert.equal(reloaded.get(ulidA)?.url, SAMPLE_MASTER);
    assert.equal(reloaded.get(ulidA)?.source, "capture");
    await reloaded.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("subvod-capture: duplicate stored ULID client report does not burn capture budget, and loadConfig rejects localhost./[::100]/query fallback URLs", async () => {
  const nowMs = Date.parse("2026-12-27T12:00:00Z");
  const existingUlid = makeUuidV7ForMs(nowMs - 2000, "0000000000e1");
  let mintCalls = 0;
  const store = {
    has: (id) => id === existingUlid,
    get: () => null,
    put: () => true,
    stats: () => ({ entries: 1 }),
    close: () => Promise.resolve(),
  };
  const capture = createSubVodCapture({
    config: { captureEnabled: true, captureBudgetPerMin: 1, slugCooldownSec: 0 },
    store,
    mintClient: {
      isOutboundPaused: () => false,
      getOutboundStatus: () => ({ breakerState: "closed" }),
      resolveLiveUlid: async () => ({ ok: false, reason: "stream_not_live" }),
      mintPlayback: async () => {
        mintCalls += 1;
        return { ok: true, masterUrl: SAMPLE_MASTER };
      },
    },
    nowFn: () => nowMs,
  });

  capture.enqueue({ slug: "already_done", ulid: existingUlid, source: "client" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(capture.stats().budget.available, 1);
  assert.equal(capture.stats().triggers.deduped, 1);
  assert.equal(mintCalls, 0);
  await capture.close();

  const baseEnv = {
    KICK_CLIENT_ID: "id",
    KICK_CLIENT_SECRET: "secret",
    ALLOWED_REDIRECT_URIS: "https://localhost/callback",
    APP_HMAC_SECRET: "hmac",
  };
  for (const badUrl of [
    "https://localhost./",
    "https://[::100]/",
    "https://rid.feeltheheat.tech/?a=1",
    "https://rid.feeltheheat.tech/#frag",
  ]) {
    assert.throws(() => loadConfig({ ...baseEnv, SUBVOD_FALLBACK_URL: badUrl }), /SUBVOD_FALLBACK_URL/);
  }
  assert.equal(bucketEndpoint("HEAD", `/v1/vod/${existingUlid}`), "GET /v1/vod/:id");
});

test("subvod-fallback: stale pre-open success cannot close open breaker or strand halfOpenProbing", async () => {
  let nowMs = Date.parse("2026-12-27T12:00:00Z");
  let releaseStale;
  const staleGate = new Promise((r) => { releaseStale = r; });
  const staleId = makeUuidV7ForMs(nowMs - 1000, "0000000000f0");
  const errIds = [1, 2, 3].map((i) => makeUuidV7ForMs(nowMs - i * 1000, `0000000000f${i}`));

  const fallback = createSubVodFallback({
    baseUrl: "https://fallback.example.test",
    nowFn: () => nowMs,
    breakerThreshold: 3,
    breakerBaseMs: 60_000,
    fetchFn: async (url) => {
      if (url.includes(staleId)) {
        await staleGate;
        return jsonResponse(404, { code: "not_found" });
      }
      return jsonResponse(503, { error: "down" });
    },
  });

  const stalePromise = fallback.lookup(staleId);
  for (const id of errIds) {
    await fallback.lookup(id);
  }
  assert.equal(fallback.stats().breakerState, "open");
  releaseStale();
  await stalePromise;
  assert.equal(fallback.stats().breakerState, "open");
});

test("subvod-mint: stale pre-open 403 completing during half_open does not re-open breaker or escalate pause", async () => {
  let nowMs = Date.parse("2026-12-27T12:00:00Z");
  let releaseStale;
  const staleGate = new Promise((r) => { releaseStale = r; });

  const client = createSubVodMintClient({
    nowFn: () => nowMs,
    breakerThreshold: 2,
    breakerBaseMs: 60_000,
    cookieWarmCooldownMs: 600_000,
    fetchFn: async (url) => {
      if (url === "https://kick.com/") {
        return { ok: true, status: 200, headers: { getSetCookie: () => [] }, body: { cancel: async () => {} } };
      }
      if (url.includes("stale_ch")) {
        await staleGate;
        return jsonResponse(403, { error: "cf" });
      }
      return jsonResponse(403, { error: "cf" });
    },
  });

  const stalePromise = client.resolveLiveUlid("stale_ch");
  await client.resolveLiveUlid("trip_1");
  await client.resolveLiveUlid("trip_2");
  assert.equal(client.getOutboundStatus().breakerState, "open");

  nowMs += 60_001;
  assert.equal(client.getOutboundStatus().breakerState, "half_open");

  releaseStale();
  await stalePromise;
  assert.equal(client.getOutboundStatus().breakerState, "half_open");
  assert.equal(client.getOutboundStatus().consecutiveFailures, 0);
});

test("subvod-mint: createHttp2Fetch handles GET/POST JSON, Set-Cookie, cancel, size cap, and AbortSignal timeout", async () => {
  const server = http2.createServer();
  server.on("stream", (stream, headers) => {
    const method = headers[":method"];
    const path = headers[":path"];

    if (method === "GET" && path === "/cookies") {
      stream.respond({
        ":status": 200,
        "content-type": "application/json",
        "set-cookie": [
          "__cf_bm=tok1; Path=/; Max-Age=1800",
          "_cfuvid=tok2; Path=/; Max-Age=1800",
        ],
      });
      stream.end(JSON.stringify({ ok: true, ua: headers["user-agent"] }));
      return;
    }

    if (method === "POST" && path === "/echo") {
      const bodyChunks = [];
      stream.on("data", (c) => bodyChunks.push(c));
      stream.on("end", () => {
        stream.respond({ ":status": 200, "content-type": "application/json" });
        stream.end(
          JSON.stringify({
            received: JSON.parse(Buffer.concat(bodyChunks).toString("utf8")),
            origin: headers.origin,
          })
        );
      });
      return;
    }

    if (method === "GET" && path === "/oversized") {
      stream.respond({ ":status": 200, "content-type": "text/plain" });
      stream.end("x".repeat(4096));
      return;
    }

    if (method === "GET" && path === "/slow") {
      const timer = setTimeout(() => {
        if (!stream.closed && !stream.destroyed) {
          stream.respond({ ":status": 200 });
          stream.end("late");
        }
      }, 5_000);
      timer.unref();
      stream.on("close", () => clearTimeout(timer));
      return;
    }

    stream.respond({ ":status": 404 });
    stream.end("not found");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  const fetchH2 = createHttp2Fetch({ maxResponseBytes: 1024 });

  try {
    const getRes = await fetchH2(`${base}/cookies`, {
      method: "GET",
      headers: { "User-Agent": "TestUA/1.0", Accept: "application/json" },
    });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.ok, true);
    assert.equal(getRes.headers.getSetCookie().length, 2);
    const parsedCookies = parseSetCookies(getRes, Date.now());
    assert.equal(parsedCookies.__cf_bm?.value, "tok1");
    assert.equal(parsedCookies._cfuvid?.value, "tok2");
    assert.deepEqual(await getRes.json(), { ok: true, ua: "TestUA/1.0" });

    const postRes = await fetchH2(`${base}/echo`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "https://kick.com" },
      body: JSON.stringify({ hello: "world" }),
    });
    assert.equal(postRes.status, 200);
    assert.deepEqual(await postRes.json(), {
      received: { hello: "world" },
      origin: "https://kick.com",
    });

    const cancelRes = await fetchH2(`${base}/oversized`, { method: "GET" });
    assert.equal(cancelRes.status, 200);
    await cancelRes.body.cancel();

    const oversizedRes = await fetchH2(`${base}/oversized`, { method: "GET" });
    await assert.rejects(() => oversizedRes.text(), (err) => err?.code === "response_too_large");

    await assert.rejects(
      () => fetchH2(`${base}/slow`, { method: "GET", signal: AbortSignal.timeout(40) }),
      (err) => err?.name === "TimeoutError"
    );
  } finally {
    fetchH2.close();
    await new Promise((resolve) => server.close(resolve));
  }
});
