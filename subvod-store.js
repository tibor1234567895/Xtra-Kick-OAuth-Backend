import { existsSync, readdirSync, readFileSync, unlinkSync } from "node:fs";
import { appendFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { normalizeSlug, normalizeUuidV7, validateMasterUrl } from "./subvod-mint.js";

const DAILY_FILE_REGEX = /^subvod-(\d{4}-\d{2}-\d{2})\.ndjson$/;
const SAFE_ID_REGEX = /^[A-Za-z0-9_-]{1,32}$/;
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const CLOSE_WAIT_MS = 2_000;

function utcDateKey(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

function parseUtcDateMs(dateStr) {
  const parsed = Date.parse(`${dateStr}T00:00:00.000Z`);
  return Number.isFinite(parsed) ? parsed : null;
}

function sanitizeChannelId(value) {
  if (value === null || value === undefined) return null;
  const s = String(value).trim();
  return SAFE_ID_REGEX.test(s) ? s : null;
}

export function createSubVodStore({
  dataDir = "./data/subvod",
  maxEntries = 250_000,
  retentionDays = 31,
  logger,
  nowFn = Date.now,
  pruneIntervalMs = HOUR_MS,
} = {}) {
  const entries = new Map(); // id -> { url, expiresAt, source }
  const knownFiles = new Set(); // tracked daily filenames so stats() never does sync disk I/O
  const needsLeadingNewline = new Set(); // files with a partial trailing line lacking '\n'
  let writeChain = Promise.resolve();
  let pendingWriteCount = 0;
  let dirEnsured = false;
  let closed = false;
  let malformedLines = 0;
  let appendFailures = 0;
  let capEvictions = 0;

  function loadExistingFiles() {
    if (!existsSync(dataDir)) return;
    let names;
    try {
      names = readdirSync(dataDir);
    } catch (err) {
      logger?.warn({ err: err.message, dataDir }, "subvod_store_readdir_failed");
      return;
    }
    const files = names.filter((n) => DAILY_FILE_REGEX.test(n)).sort();
    const nowSec = Math.floor(nowFn() / 1000);
    for (const file of files) {
      knownFiles.add(file);
      let content;
      try {
        content = readFileSync(join(dataDir, file), "utf8");
      } catch (err) {
        logger?.warn({ err: err.message, file }, "subvod_store_read_failed");
        continue;
      }
      if (content.length > 0 && !content.endsWith("\n")) {
        needsLeadingNewline.add(file);
      }
      const lines = content.split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let rec;
        try {
          rec = JSON.parse(trimmed);
        } catch {
          malformedLines += 1;
          continue;
        }
        const id = normalizeUuidV7(rec?.id);
        const url = validateMasterUrl(rec?.url);
        const expiresAt = Number(rec?.expiresAt);
        if (!id || !url || !Number.isFinite(expiresAt)) {
          malformedLines += 1;
          continue;
        }
        if (expiresAt <= nowSec) continue;
        const source = typeof rec.source === "string" && rec.source ? rec.source : "capture";
        entries.set(id, { url, expiresAt: Math.floor(expiresAt), source });
      }
    }
    enforceCap();
  }

  function enforceCap() {
    if (entries.size <= maxEntries) return;
    const nowSec = Math.floor(nowFn() / 1000);
    for (const [id, entry] of entries) {
      if (entry.expiresAt <= nowSec) entries.delete(id);
    }
    if (entries.size <= maxEntries) return;
    let evicted = 0;
    while (entries.size > maxEntries) {
      const oldestKey = entries.keys().next().value;
      if (oldestKey === undefined) break;
      entries.delete(oldestKey);
      capEvictions += 1;
      evicted += 1;
    }
    if (evicted > 0) {
      logger?.warn({ evicted, maxEntries }, "subvod_store_cap_evicted");
    }
  }

  function get(id) {
    const entry = entries.get(id);
    if (!entry) return null;
    const nowSec = Math.floor(nowFn() / 1000);
    if (entry.expiresAt <= nowSec) {
      entries.delete(id);
      return { expired: true };
    }
    return entry;
  }

  function has(id) {
    const entry = entries.get(id);
    if (!entry) return false;
    const nowSec = Math.floor(nowFn() / 1000);
    if (entry.expiresAt <= nowSec) {
      entries.delete(id);
      return false;
    }
    return true;
  }

  function put(record) {
    if (closed) return false;
    const id = normalizeUuidV7(record?.id);
    const url = validateMasterUrl(record?.url);
    const expiresAt = Math.floor(Number(record?.expiresAt));
    const nowMs = nowFn();
    const nowSec = Math.floor(nowMs / 1000);
    if (!id || !url || !Number.isFinite(expiresAt) || expiresAt <= nowSec) return false;

    const source =
      typeof record.source === "string" && record.source.length > 0 && record.source.length <= 24
        ? record.source
        : "capture";
    const rawCapturedAt = Number.isFinite(record.capturedAt) ? Math.floor(record.capturedAt) : nowMs;
    const capturedAt = Number.isNaN(new Date(rawCapturedAt).getTime()) ? nowMs : rawCapturedAt;
    const dateKey = utcDateKey(capturedAt);
    const slug = normalizeSlug(record.slug);
    const channelId = sanitizeChannelId(record.channelId);
    const startedAt =
      typeof record.startedAt === "string" && record.startedAt.length <= 32 ? record.startedAt : null;

    entries.set(id, { url, expiresAt, source });
    enforceCap();

    const diskRecord = {
      id,
      url,
      channelId,
      slug,
      startedAt,
      expiresAt,
      capturedAt,
      source,
    };
    const fileName = `subvod-${dateKey}.ndjson`;
    const filePath = join(dataDir, fileName);
    const line = `${JSON.stringify(diskRecord)}\n`;

    pendingWriteCount += 1;
    writeChain = writeChain.then(async () => {
      try {
        if (!dirEnsured) {
          await mkdir(dataDir, { recursive: true });
          dirEnsured = true;
        }
        const prefix = needsLeadingNewline.has(fileName) ? "\n" : "";
        await appendFile(filePath, `${prefix}${line}`, "utf8");
        needsLeadingNewline.delete(fileName);
        knownFiles.add(fileName);
      } catch (err) {
        appendFailures += 1;
        logger?.error({ err: err.message, filePath }, "subvod_store_append_failed");
      } finally {
        pendingWriteCount -= 1;
      }
    });
    return true;
  }

  function prune() {
    const nowMs = nowFn();
    const nowSec = Math.floor(nowMs / 1000);
    for (const [id, entry] of entries) {
      if (entry.expiresAt <= nowSec) {
        entries.delete(id);
      }
    }
    if (!existsSync(dataDir)) return;
    let names;
    try {
      names = readdirSync(dataDir);
    } catch {
      return;
    }
    const cutoffMs = nowMs - retentionDays * DAY_MS;
    knownFiles.clear();
    for (const file of names) {
      const match = DAILY_FILE_REGEX.exec(file);
      if (!match) continue;
      const fileDateMs = parseUtcDateMs(match[1]);
      if (fileDateMs !== null && fileDateMs + DAY_MS < cutoffMs) {
        try {
          unlinkSync(join(dataDir, file));
        } catch (err) {
          knownFiles.add(file);
          logger?.warn({ err: err.message, file }, "subvod_store_unlink_failed");
        }
      } else {
        knownFiles.add(file);
      }
    }
  }

  function stats() {
    const sorted = Array.from(knownFiles).sort();
    const oldestMatch = sorted.length > 0 ? DAILY_FILE_REGEX.exec(sorted[0]) : null;
    return {
      entries: entries.size,
      files: sorted.length,
      oldestFileDate: oldestMatch ? oldestMatch[1] : null,
      malformedLines,
      appendFailures,
      capEvictions,
    };
  }

  loadExistingFiles();
  if (!dirEnsured && existsSync(dataDir)) {
    dirEnsured = true;
  }

  const pruneTimer =
    pruneIntervalMs > 0
      ? setInterval(() => {
          try {
            prune();
          } catch {}
        }, pruneIntervalMs)
      : null;
  pruneTimer?.unref?.();

  function close() {
    if (closed) return Promise.resolve();
    closed = true;
    if (pruneTimer) clearInterval(pruneTimer);
    if (pendingWriteCount === 0) return Promise.resolve();
    let timeoutId;
    return Promise.race([
      writeChain,
      new Promise((resolve) => {
        timeoutId = setTimeout(resolve, CLOSE_WAIT_MS);
        timeoutId.unref?.();
      }),
    ])
      .catch(() => {})
      .finally(() => {
        if (timeoutId) clearTimeout(timeoutId);
      });
  }

  function flush() {
    return writeChain;
  }

  return {
    get,
    has,
    put,
    prune,
    stats,
    close,
    flush,
  };
}
