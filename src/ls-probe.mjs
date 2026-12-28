/**
 * Read-only Loopback-Only Antigravity `language_server` Quota & Blind Identity Probe.
 *
 * Strict Zero-PII & Security Red Lines:
 * - Contacts ONLY loopback `127.0.0.1` / `localhost` / `[::1]` origin-only URLs (256KB cap, short timeout).
 * - Default transport uses `node:http` / `node:https` directly with `agent: false` (completely bypassing
 *   `HTTP_PROXY` / `HTTPS_PROXY` / `NODE_USE_ENV_PROXY=1`), and sets `rejectUnauthorized: false` ONLY on
 *   that verified loopback HTTPS request (NEVER modifying global `NODE_TLS_REJECT_UNAUTHORIZED`).
 * - NEVER reads `.vscdb`, OAuth tokens, cookies, passwords, chat prompts, or source code.
 * - Hashes `userStatus.email` immediately in memory with `carBlindSalt` (`HMAC-SHA256`) and discards raw email.
 * - Every return payload is self-audited by `assertSafeOutboundPayload()` before leaving this module.
 */
import http from "node:http";
import https from "node:https";
import { computeAccountBlindId } from "./crypto.mjs";
import { OutboundPrivacyError, assertSafeOutboundPayload } from "./outbound-auditor.mjs";
import { extractLsOverageAndCredits } from "./overage-guard.mjs";

export const MAX_LS_RESPONSE_BYTES = 256 * 1024;
export const POOL_TOTAL_PPM = 1_000_000;
export const VALID_PLAN_TIERS = new Set(["unknown", "free", "pro", "ultra"]);
const CANONICAL_BUCKETS = new Set(["3p-5h", "3p-weekly", "gemini-5h", "gemini-weekly"]);

/**
 * Map raw loopback LS plan hints strictly in memory to a 4-value Zero-PII enum (`unknown|free|pro|ultra`).
 * Raw provider plan names/labels are discarded immediately and NEVER emitted outbound.
 */
export function extractSanitizedPlanTier({ userStatus = null, quotaSummary = null } = {}) {
  const candidates = [
    userStatus?.planStatus?.planInfo?.planName,
    userStatus?.planStatus?.planInfo?.teamsTier,
    userStatus?.planStatus?.planInfo?.tier,
    userStatus?.planStatus?.planTier,
    userStatus?.planStatus?.tier,
    userStatus?.planInfo?.planName,
    userStatus?.planInfo?.tier,
    userStatus?.subscriptionTier,
    userStatus?.planTier,
    userStatus?.plan_tier,
    quotaSummary?.planTier,
    quotaSummary?.plan_tier,
    quotaSummary?.tier,
  ];
  let sawFree = false;
  let sawPro = false;
  for (const raw of candidates) {
    if (typeof raw !== "string") continue;
    const normalized = raw
      .trim()
      .toLowerCase()
      .replace(/^(?:teams|plan|subscription)[_\-\s]+tier[_\-\s]+/, "")
      .replace(/[_\-/]+/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    if (!normalized || normalized === "unspecified" || normalized === "unknown") continue;
    if (/\b(free|starter|basic|none|expired|unsubscribed)\b/.test(normalized)) {
      sawFree = true;
      continue;
    }
    if (/\b(ultra|20x|max|enterprise|teams)\b/.test(normalized)) {
      return "ultra";
    }
    if (/\b(pro|plus|paid|premium)\b/.test(normalized)) {
      sawPro = true;
    }
  }
  if (sawPro) return "pro";
  if (sawFree) return "free";
  return "unknown";
}

const GET_USER_STATUS_PATH = "/exa.language_server_pb.LanguageServerService/GetUserStatus";
const RETRIEVE_QUOTA_SUMMARY_PATH = "/exa.language_server_pb.LanguageServerService/RetrieveUserQuotaSummary";

/**
 * Strictly enforce that a local `language_server` base URL points ONLY to a loopback origin.
 */
export function validateLoopbackLsUrl(rawUrl) {
  const cleaned = String(rawUrl ?? "").trim().replace(/\/+$/, "");
  if (!cleaned || cleaned.length > 256 || cleaned.includes("\\")) {
    throw new OutboundPrivacyError("invalid_ls_url", "Language server URL is empty or malformed");
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new OutboundPrivacyError("invalid_ls_url", "Language server URL could not be parsed");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== "/")) {
    throw new OutboundPrivacyError(
      "invalid_ls_url",
      "Language server URL must be origin-only (no credentials, path, query, or fragment)",
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new OutboundPrivacyError("invalid_ls_url", "Language server URL must use http or https");
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1") {
    throw new OutboundPrivacyError(
      "ls_loopback_only",
      `Refusing non-loopback language_server host '${host}' (loopback only)`,
    );
  }
  return cleaned;
}

export function classifyModelToBucketGroup(modelName) {
  const m = String(modelName ?? "").trim().toLowerCase();
  if (!m || m === "auto") return null;
  if (m.includes("gemini") || /\b(?:527|528|532|533|534|535|537|667)\b/.test(m)) {
    return "gemini";
  }
  return "3p";
}

function normalizeRemainingPpm(rawPpm, rawFraction) {
  if (typeof rawPpm === "number" && Number.isFinite(rawPpm)) {
    return Math.max(0, Math.min(POOL_TOTAL_PPM, Math.round(rawPpm)));
  }
  if (typeof rawFraction === "number" && Number.isFinite(rawFraction)) {
    return Math.max(0, Math.min(POOL_TOTAL_PPM, Math.round(rawFraction * POOL_TOTAL_PPM)));
  }
  return null;
}

function normalizeResetMs(rawMs, rawIso) {
  if (typeof rawMs === "number" && Number.isFinite(rawMs) && rawMs >= 0) {
    return Math.trunc(rawMs);
  }
  if (typeof rawIso === "string" && rawIso.trim()) {
    const parsed = Date.parse(rawIso.trim());
    if (Number.isFinite(parsed) && parsed >= 0) {
      return Math.trunc(parsed);
    }
  }
  return 0;
}

function resolveCanonicalBucketId(rawId, labelOrModel = "", windowHint = "") {
  const direct = String(rawId ?? "").trim().toLowerCase();
  if (CANONICAL_BUCKETS.has(direct)) {
    return direct;
  }
  const group = classifyModelToBucketGroup(direct || labelOrModel);
  if (!group) return null;
  const win = String(windowHint || direct).toLowerCase();
  const isWeekly = win.includes("week") || win.includes("7d");
  return `${group}-${isWeekly ? "weekly" : "5h"}`;
}

export function extractSanitizedQuotaBuckets({ userStatus = null, quotaSummary = null } = {}) {
  const byBucket = new Map();

  function record(bucketId, remPpm, resetMs) {
    if (!bucketId || !CANONICAL_BUCKETS.has(bucketId) || remPpm === null) return;
    const prev = byBucket.get(bucketId);
    if (!prev) {
      byBucket.set(bucketId, {
        bucket_id: bucketId,
        official_remaining_ppm: remPpm,
        window_reset_at_ms: resetMs,
      });
      return;
    }
    byBucket.set(bucketId, {
      bucket_id: bucketId,
      official_remaining_ppm: Math.min(prev.official_remaining_ppm, remPpm),
      window_reset_at_ms: Math.max(prev.window_reset_at_ms, resetMs),
    });
  }

  const configs = userStatus?.cascadeModelConfigData?.clientModelConfigs;
  if (Array.isArray(configs)) {
    for (const cfg of configs) {
      if (!cfg || typeof cfg !== "object") continue;
      const qi = cfg.quotaInfo;
      if (!qi || typeof qi !== "object") continue;
      const remPpm = normalizeRemainingPpm(
        qi.remainingPpm ?? qi.remaining_ppm,
        qi.remainingFraction ?? qi.remaining_fraction,
      );
      const resetMs = normalizeResetMs(
        qi.resetAtMs ?? qi.reset_at_ms,
        qi.resetTime ?? qi.reset_time,
      );
      const modelHint = cfg.modelOrAlias?.model || cfg.modelOrAlias?.alias || cfg.label || cfg.model || "";
      const bucketId = resolveCanonicalBucketId(cfg.bucketId ?? cfg.bucket_id, modelHint, qi.window ?? cfg.window);
      record(bucketId, remPpm, resetMs);
    }
  }

  const summaryList =
    quotaSummary?.buckets ??
    quotaSummary?.quotaBuckets ??
    quotaSummary?.quota_buckets ??
    quotaSummary?.items;
  if (Array.isArray(summaryList)) {
    for (const entry of summaryList) {
      if (!entry || typeof entry !== "object") continue;
      const remPpm = normalizeRemainingPpm(
        entry.remainingPpm ?? entry.remaining_ppm,
        entry.remainingFraction ?? entry.remaining_fraction,
      );
      const resetMs = normalizeResetMs(
        entry.resetAtMs ?? entry.reset_at_ms,
        entry.resetTime ?? entry.reset_time,
      );
      const bucketId = resolveCanonicalBucketId(
        entry.bucketId ?? entry.bucket_id ?? entry.id,
        entry.displayName ?? entry.groupName ?? "",
        entry.window ?? "",
      );
      record(bucketId, remPpm, resetMs);
    }
  }

  return Array.from(byBucket.values()).sort((a, b) => a.bucket_id.localeCompare(b.bucket_id));
}

/**
 * Direct loopback `node:http`/`node:https` POST bypassing all env proxies (`agent: false`)
 * and accepting self-signed loopback TLS certs locally without mutating global TLS settings.
 */
function postLoopbackNodeHttp(safeBase, servicePath, csrfToken, { timeoutMs }) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(safeBase);
    const isHttps = parsed.protocol === "https:";
    const transport = isHttps ? https : http;
    const bodyBuf = Buffer.from("{}", "utf8");
    const headers = {
      "Content-Type": "application/json",
      "Content-Length": String(bodyBuf.byteLength),
      Accept: "application/json",
      "Connect-Protocol-Version": "1",
      Connection: "close",
    };
    if (csrfToken) {
      headers["x-codeium-csrf-token"] = csrfToken;
    }

    const reqOptions = {
      protocol: parsed.protocol,
      hostname: parsed.hostname.replace(/^\[|\]$/g, ""),
      port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
      path: servicePath,
      method: "POST",
      headers,
      agent: false, // Bypasses HTTP_PROXY / HTTPS_PROXY / NODE_USE_ENV_PROXY completely
      ...(isHttps ? { rejectUnauthorized: false } : {}),
    };

    let settled = false;
    const finishResolve = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };
    const finishReject = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };

    const req = transport.request(reqOptions, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        finishResolve(null);
        return;
      }
      const cl = Number(res.headers["content-length"] || 0);
      if (Number.isFinite(cl) && cl > MAX_LS_RESPONSE_BYTES) {
        res.destroy();
        finishReject(new Error(`LS response exceeds ${MAX_LS_RESPONSE_BYTES} bytes`));
        return;
      }
      const chunks = [];
      let total = 0;
      res.on("data", (chunk) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.byteLength;
        if (total > MAX_LS_RESPONSE_BYTES) {
          res.destroy();
          finishReject(new Error(`LS response exceeds ${MAX_LS_RESPONSE_BYTES} bytes`));
          return;
        }
        chunks.push(buf);
      });
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        if (!text) {
          finishResolve(null);
          return;
        }
        try {
          finishResolve(JSON.parse(text));
        } catch {
          finishResolve(null);
        }
      });
      res.on("error", (err) => finishReject(err));
    });

    const timer = setTimeout(() => {
      req.destroy(new Error("LS RPC timed out"));
    }, timeoutMs);
    timer.unref?.();

    req.on("error", (err) => finishReject(err));
    req.end(bodyBuf);
  });
}

async function postLoopbackFetch(safeBase, servicePath, csrfToken, { fetchImpl, timeoutMs }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("LS RPC timed out")), timeoutMs);
  timer.unref?.();
  try {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "Connect-Protocol-Version": "1",
      Connection: "close",
    };
    if (csrfToken) {
      headers["x-codeium-csrf-token"] = csrfToken;
    }
    const resp = await fetchImpl(`${safeBase}${servicePath}`, {
      method: "POST",
      headers,
      body: "{}",
      redirect: "error",
      signal: controller.signal,
    });
    if (!resp.ok) {
      return null;
    }
    const cl = Number(resp.headers?.get?.("content-length") || 0);
    if (Number.isFinite(cl) && cl > MAX_LS_RESPONSE_BYTES) {
      throw new Error(`LS response exceeds ${MAX_LS_RESPONSE_BYTES} bytes`);
    }
    let text;
    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_LS_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw new Error(`LS response exceeds ${MAX_LS_RESPONSE_BYTES} bytes`);
        }
        chunks.push(Buffer.from(value));
      }
      text = Buffer.concat(chunks).toString("utf8");
    } else {
      text = await resp.text();
      if (Buffer.byteLength(text, "utf8") > MAX_LS_RESPONSE_BYTES) {
        throw new Error(`LS response exceeds ${MAX_LS_RESPONSE_BYTES} bytes`);
      }
    }
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch {
      return null;
    }
  } finally {
    clearTimeout(timer);
  }
}

async function postLoopbackRpc(safeBase, servicePath, csrfToken, { fetchImpl, timeoutMs }) {
  if (fetchImpl === globalThis.fetch) {
    return await postLoopbackNodeHttp(safeBase, servicePath, csrfToken, { timeoutMs });
  }
  return await postLoopbackFetch(safeBase, servicePath, csrfToken, { fetchImpl, timeoutMs });
}

export function resolveEnvLsConnection(env = process.env) {
  const rawUrl = String(env.SUBMATE_AGY_LS_URL || "").trim();
  if (!rawUrl) return null;
  const csrfToken = String(env.SUBMATE_AGY_LS_CSRF_TOKEN || "").trim();
  return { baseUrl: rawUrl, csrfToken };
}

/**
 * Query local Antigravity `language_server` over loopback ONLY and return strictly Zero-PII results.
 */
export async function probeLocalLanguageServer({
  baseUrl,
  csrfToken = "",
  carBlindSalt = "",
  fetchImpl = globalThis.fetch,
  timeoutMs = 300,
  includeQuotaSummary = true,
}) {
  const safeBase = validateLoopbackLsUrl(baseUrl);
  const statusPromise = postLoopbackRpc(safeBase, GET_USER_STATUS_PATH, csrfToken, { fetchImpl, timeoutMs });
  const summaryPromise = includeQuotaSummary
    ? postLoopbackRpc(safeBase, RETRIEVE_QUOTA_SUMMARY_PATH, csrfToken, { fetchImpl, timeoutMs }).catch((err) => {
        if (String(err?.message || "").includes("exceeds")) throw err;
        return null;
      })
    : Promise.resolve(null);

  const [statusResp, summaryResp] = await Promise.all([statusPromise, summaryPromise]);

  if (!statusResp && !summaryResp) {
    return {
      ok: false,
      signedIn: false,
      accountBlindId: "",
      planTier: "unknown",
      buckets: [],
      overageEnabled: null,
      sharedCreditsRemaining: null,
    };
  }

  const userStatus = statusResp?.userStatus ?? null;
  let accountBlindId = "";
  let signedIn = false;
  if (typeof userStatus?.email === "string" && userStatus.email.includes("@")) {
    signedIn = true;
    if (String(carBlindSalt || "").trim().length >= 16) {
      accountBlindId = computeAccountBlindId(carBlindSalt, userStatus.email);
    }
  }

  const buckets = extractSanitizedQuotaBuckets({ userStatus, quotaSummary: summaryResp });
  const planTier = extractSanitizedPlanTier({ userStatus, quotaSummary: summaryResp });
  const { overageEnabled, sharedCreditsRemaining } = extractLsOverageAndCredits({
    userStatus,
    quotaSummary: summaryResp,
  });
  const result = {
    ok: true,
    signedIn,
    accountBlindId,
    planTier,
    buckets,
    overageEnabled,
    sharedCreditsRemaining,
  };

  assertSafeOutboundPayload(result, { allowTicketField: false });
  return result;
}
