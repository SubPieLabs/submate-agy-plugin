/**
 * Read-Only Incremental Transcript Token & Micro-USD Cost Meter (Strict Zero-PII).
 *
 * Privacy & Safety Invariants:
 * - Opens JSONL transcripts strictly read-only (`"r"`), rejecting symlinks / directories / non-regular files.
 * - Reads ONLY numeric token usage counters & model identifier; NEVER copies, persists, logs, or transmits
 *   any prompt text, response text, tool arguments, workspace paths, or conversation content.
 * - Tracks incremental byte offset per SHA-256 hashed path in user-space `meter-cursors.json` (`0o600`),
 *   advancing strictly to the last complete newline so partial concurrent writes are never lost.
 * - Computes `delta_cost_micro_usd` using pure BigInt integer arithmetic from public per-1M-token unit rates.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { classifyModelToBucketGroup } from "./ls-probe.mjs";
import { assertSafeOutboundPayload } from "./outbound-auditor.mjs";
import { resolveStateDir } from "./state-store.mjs";

export const MAX_INCREMENTAL_SCAN_BYTES = 4 * 1024 * 1024; // 4 MiB per hook turn
const CURSORS_FILENAME = "meter-cursors.json";
const MAX_CURSOR_ENTRIES = 128;
const FORBIDDEN_TRANSCRIPT_EXT_RE = /\.(?:vscdb|sqlite|sqlite3|db|db-wal|db-shm|key\.pem|pem|p12|pfx|env)$/i;
const FORBIDDEN_TRANSCRIPT_NAME_RE = /^\.env(?:\..+)?$/i;

/**
 * Public list prices in micro-USD per 1,000,000 tokens (1 USD = 1,000,000 micro-USD).
 * Formula per category: `BigInt(tokens) * BigInt(rateMicroUsdPer1M) / 1_000_000n`.
 */
const PUBLIC_RATES_MICRO_USD_PER_1M = [
  { match: /gemini.*flash/i, group: "gemini", input: 300_000, output: 2_500_000, cacheRead: 75_000, cacheWrite: 300_000, thinking: 2_500_000 },
  { match: /gemini/i, group: "gemini", input: 1_250_000, output: 10_000_000, cacheRead: 312_500, cacheWrite: 1_250_000, thinking: 10_000_000 },
  { match: /opus/i, group: "3p", input: 15_000_000, output: 75_000_000, cacheRead: 1_500_000, cacheWrite: 18_750_000, thinking: 75_000_000 },
  { match: /haiku/i, group: "3p", input: 800_000, output: 4_000_000, cacheRead: 80_000, cacheWrite: 1_000_000, thinking: 4_000_000 },
  { match: /gpt-4o|o1|o3|o4|openai/i, group: "3p", input: 2_500_000, output: 10_000_000, cacheRead: 1_250_000, cacheWrite: 2_500_000, thinking: 10_000_000 },
  { match: /sonnet|claude/i, group: "3p", input: 3_000_000, output: 15_000_000, cacheRead: 300_000, cacheWrite: 3_750_000, thinking: 15_000_000 },
];

const DEFAULT_3P_RATE = {
  group: "3p",
  input: 3_000_000,
  output: 15_000_000,
  cacheRead: 300_000,
  cacheWrite: 3_750_000,
  thinking: 15_000_000,
};

function safeNonNegInt(val) {
  if (typeof val !== "number" || !Number.isFinite(val) || val <= 0) return 0;
  return Math.min(Number.MAX_SAFE_INTEGER, Math.trunc(val));
}

export function resolveModelPricing(modelName) {
  const m = String(modelName ?? "").trim();
  if (m) {
    for (const row of PUBLIC_RATES_MICRO_USD_PER_1M) {
      if (row.match.test(m)) return row;
    }
  }
  const group = classifyModelToBucketGroup(m) || "3p";
  if (group === "gemini") {
    return PUBLIC_RATES_MICRO_USD_PER_1M[1];
  }
  return DEFAULT_3P_RATE;
}

/**
 * Pure BigInt integer micro-USD cost calculation from non-negative token counts.
 */
export function computeTokenCostMicroUsd(usage, modelName = "") {
  const rate = resolveModelPricing(modelName);
  const input = BigInt(safeNonNegInt(usage.inputTokens));
  const output = BigInt(safeNonNegInt(usage.outputTokens));
  const cacheRead = BigInt(safeNonNegInt(usage.cacheReadTokens));
  const cacheWrite = BigInt(safeNonNegInt(usage.cacheWriteTokens));
  const thinking = BigInt(safeNonNegInt(usage.thinkingTokens));

  const numerator =
    input * BigInt(rate.input) +
    output * BigInt(rate.output) +
    cacheRead * BigInt(rate.cacheRead) +
    cacheWrite * BigInt(rate.cacheWrite) +
    thinking * BigInt(rate.thinking);

  // Round to nearest integer micro-USD without floating-point inaccuracy
  const microUsd = (numerator + 500_000n) / 1_000_000n;
  const totalTokens = Number(input + output + cacheRead + cacheWrite + thinking);
  return {
    group: rate.group,
    costMicroUsd: Number(microUsd > 100_000_000_000n ? 100_000_000_000n : microUsd),
    totalTokens: Math.min(10_000_000_000, totalTokens),
  };
}

/**
 * Extract ONLY numeric token counters + model identifier from a single parsed JSONL entry.
 * All text/message/prompt/tool fields are intentionally ignored and never copied.
 */
export function extractNumericUsageFromRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) return null;
  const u = record.usageMetadata || record.usage || record.tokenUsage || record;
  if (!u || typeof u !== "object") return null;

  const inputTokens = safeNonNegInt(u.promptTokenCount ?? u.input_tokens ?? u.inputTokens);
  const outputTokens = safeNonNegInt(u.candidatesTokenCount ?? u.output_tokens ?? u.outputTokens);
  const cacheReadTokens = safeNonNegInt(
    u.cachedContentTokenCount ?? u.cache_read_input_tokens ?? u.cache_read_tokens ?? u.cacheReadTokens,
  );
  const cacheWriteTokens = safeNonNegInt(
    u.cache_creation_input_tokens ?? u.cache_write_tokens ?? u.cacheWriteTokens,
  );
  const thinkingTokens = safeNonNegInt(u.thoughtsTokenCount ?? u.thinking_tokens ?? u.thinkingTokens);

  const sum = inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens + thinkingTokens;
  if (sum <= 0) return null;

  const modelName = String(
    record.modelName ?? record.model ?? record.modelVersion ?? u.model ?? "",
  ).trim().slice(0, 64);

  return {
    modelName,
    inputTokens,
    outputTokens,
    cacheReadTokens,
    cacheWriteTokens,
    thinkingTokens,
  };
}

function loadCursorMap(cursorPath) {
  if (!fs.existsSync(cursorPath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(cursorPath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function saveCursorMap(cursorPath, map) {
  const entries = Object.entries(map)
    .sort((a, b) => (b[1]?.updatedAtMs || 0) - (a[1]?.updatedAtMs || 0))
    .slice(0, MAX_CURSOR_ENTRIES);
  const trimmed = Object.fromEntries(entries);
  fs.mkdirSync(path.dirname(cursorPath), { recursive: true, mode: 0o700 });
  const rand = crypto.randomBytes(6).toString("hex");
  const tmpPath = `${cursorPath}.${process.pid}.${rand}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(trimmed, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  try {
    fs.chmodSync(tmpPath, 0o600);
  } catch {
    // Windows NTFS user-profile scoped
  }
  fs.renameSync(tmpPath, cursorPath);
}

/**
 * Incrementally scan a JSONL transcript file strictly read-only, updating the opaque hashed cursor
 * and returning ONLY numeric per-bucket deltas (zero text, zero path PII).
 */
export function meterTranscriptIncremental({
  transcriptPath,
  stateDir,
  defaultModelName = "",
  nowMs = Date.now(),
}) {
  const empty = {
    ok: true,
    scannedBytes: 0,
    nextOffset: 0,
    totalSteps: 0,
    totalTokens: 0,
    totalCostMicroUsd: 0,
    buckets: [],
  };
  const cleanPath = String(transcriptPath ?? "").trim();
  if (!cleanPath) return empty;

  const resolved = path.resolve(cleanPath);
  const baseName = path.basename(resolved);
  if (FORBIDDEN_TRANSCRIPT_EXT_RE.test(baseName) || FORBIDDEN_TRANSCRIPT_NAME_RE.test(baseName)) {
    throw new Error(`Refusing to read forbidden database or credential file '${baseName}'`);
  }
  if (!fs.existsSync(resolved)) return empty;
  const lst = fs.lstatSync(resolved);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error("Refusing to read symlink or non-regular transcript path");
  }

  const cursorDir = resolveStateDir(stateDir);
  const cursorPath = path.join(cursorDir, CURSORS_FILENAME);
  const pathKey = crypto.createHash("sha256").update(resolved).digest("hex");
  const cursors = loadCursorMap(cursorPath);

  const openFlags =
    (fs.constants.O_RDONLY || 0) |
    (process.platform !== "win32" && typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0);
  const fd = fs.openSync(resolved, openFlags);
  let bytesRead = 0;
  let fileSize = 0;
  let offset = 0;
  let buf;
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error("Refusing to read non-regular transcript descriptor");
    }
    fileSize = fst.size;
    offset = Number(cursors[pathKey]?.offset || 0);
    if (!Number.isInteger(offset) || offset < 0 || offset > fileSize) {
      offset = 0;
    }
    if (offset === fileSize) {
      return { ...empty, nextOffset: offset };
    }
    const bytesToRead = Math.min(fileSize - offset, MAX_INCREMENTAL_SCAN_BYTES);
    buf = Buffer.alloc(bytesToRead);
    bytesRead = fs.readSync(fd, buf, 0, bytesToRead, offset);
  } finally {
    fs.closeSync(fd);
  }
  if (bytesRead <= 0) {
    return { ...empty, nextOffset: offset };
  }

  const slice = buf.subarray(0, bytesRead);
  // Advance cursor strictly to the last newline so an in-progress append is re-read cleanly next turn.
  // If a single line exceeds MAX_INCREMENTAL_SCAN_BYTES (e.g. giant inline blob), skip past it so the cursor never stalls.
  const lastNl = slice.lastIndexOf(0x0a);
  if (lastNl < 0 && bytesRead < MAX_INCREMENTAL_SCAN_BYTES) {
    const trimmed = slice.toString("utf8").trim();
    if (!trimmed.endsWith("}")) {
      return { ...empty, nextOffset: offset };
    }
  }
  const usableLen = lastNl >= 0 ? lastNl + 1 : bytesRead;
  const textChunk = slice.subarray(0, usableLen).toString("utf8");
  const nextOffset = offset + usableLen;

  const agg = new Map();
  function addToBucket(bucketId, costMicroUsd, tokens, steps) {
    const prev = agg.get(bucketId) || {
      bucket_id: bucketId,
      delta_cost_micro_usd: 0,
      delta_tokens: 0,
      step_count: 0,
    };
    prev.delta_cost_micro_usd = Math.min(100_000_000_000, prev.delta_cost_micro_usd + costMicroUsd);
    prev.delta_tokens = Math.min(10_000_000_000, prev.delta_tokens + tokens);
    prev.step_count = Math.min(100_000, prev.step_count + steps);
    agg.set(bucketId, prev);
  }

  let totalSteps = 0;
  let totalTokens = 0;
  let totalCostMicroUsd = 0;

  for (const rawLine of textChunk.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || !line.startsWith("{")) continue;
    let parsed;
    try {
      parsed = JSON.parse(line);
    } catch {
      continue;
    }
    const usage = extractNumericUsageFromRecord(parsed);
    if (!usage) continue;

    const { group, costMicroUsd, totalTokens: stepTokens } = computeTokenCostMicroUsd(
      usage,
      usage.modelName || defaultModelName,
    );
    totalSteps += 1;
    totalTokens += stepTokens;
    totalCostMicroUsd += costMicroUsd;

    // Attribute each metered step to both its 5h rolling bucket and 7d weekly bucket
    addToBucket(`${group}-5h`, costMicroUsd, stepTokens, 1);
    addToBucket(`${group}-weekly`, costMicroUsd, stepTokens, 1);
  }

  cursors[pathKey] = { offset: nextOffset, updatedAtMs: Math.trunc(nowMs) };
  saveCursorMap(cursorPath, cursors);

  const result = {
    ok: true,
    scannedBytes: usableLen,
    nextOffset,
    totalSteps,
    totalTokens,
    totalCostMicroUsd,
    buckets: Array.from(agg.values()).sort((a, b) => a.bucket_id.localeCompare(b.bucket_id)),
  };

  // Belt-and-suspenders Zero-PII self-audit before leaving the meter boundary
  assertSafeOutboundPayload(result, { allowTicketField: false });
  return result;
}
