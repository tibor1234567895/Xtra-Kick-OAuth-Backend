#!/usr/bin/env node
import "dotenv/config";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { computeVodExpirySec, createSubVodMintClient, normalizeSlug, ulidTimestampMs } from "../subvod-mint.js";
import { createSubVodStore } from "../subvod-store.js";

const slugArg = process.argv[2];
const slug = normalizeSlug(slugArg);
if (!slug) {
  console.error("Usage: node scripts/capture-now.mjs <channel_slug>");
  process.exit(1);
}

const scriptDir = dirname(fileURLToPath(import.meta.url));
const backendRoot = resolve(scriptDir, "..");
const dataDir = process.env.SUBVOD_DATA_DIR
  ? resolve(backendRoot, process.env.SUBVOD_DATA_DIR)
  : resolve(backendRoot, "data", "subvod");
const store = createSubVodStore({ dataDir });
const mint = createSubVodMintClient();

async function run() {
  const resolved = await mint.resolveLiveUlid(slug);
  if (!resolved.ok) {
    console.error(`Resolve failed for ${slug}:`, resolved);
    process.exitCode = 2;
    return;
  }
  console.log(`Live ULID: ${resolved.ulid} (start=${resolved.startTime})`);
  const minted = await mint.mintPlayback(resolved.ulid);
  if (!minted.ok) {
    console.error(`Mint failed for ${resolved.ulid}:`, minted);
    process.exitCode = 3;
    return;
  }
  const startMs = ulidTimestampMs(resolved.ulid);
  const expiresAt = computeVodExpirySec(resolved.ulid);
  const saved = store.put({
    id: resolved.ulid,
    url: minted.masterUrl,
    channelId: resolved.channelId,
    slug,
    startedAt: new Date(startMs).toISOString(),
    expiresAt,
    capturedAt: Date.now(),
    source: "manual",
  });
  if (!saved) {
    console.error(`Failed to persist capture for ${resolved.ulid}`);
    process.exitCode = 4;
    return;
  }
  await store.flush();
  console.log(`Captured: ${minted.masterUrl}`);
  console.log(`Expires:  ${new Date(expiresAt * 1000).toISOString()}`);
}

try {
  await run();
} finally {
  await store.close();
}
