/**
 * Native Antigravity Lifecycle Hook Handler (`SessionStart`, `PreInvocation`, `PreToolUse`, `Stop`).
 *
 * Strict Antigravity ProtoJSON Contracts (verified against official `agy-family-control@v0.8.6`):
 * - `PreToolUse` & `Stop`: ALWAYS return explicit `{"decision": "allow"}` on pass-through / bypass / fallback
 *   (`PreToolUse` blocks with `{"decision": "deny", "reason": "..."}`, exit code 0).
 * - `PreInvocation`: NEVER emits `systemMessage.metadata` (which panics Antigravity protobuf map-walker).
 *   Zero-token `/fc` (status / doctor / help) and hard-locks emit:
 *   `{"injectSteps": [{"errorMessage": {"userMessage": "..."}}], "terminationBehavior": "terminate"}`.
 * - Latency budget:
 *   - `PreToolUse` hot path is 100% pure local (0 network I/O, reads local config + cached blind identity).
 *   - `SessionStart` / `PreInvocation` / `Stop` cap loopback LS probe at `<= 300ms`, Hub/doctor calls at
 *     `<= 1200ms`, and wrap execution in a hard overall deadline (`<= 2800ms`, well inside `hooks.json` 5s).
 */
import { HubV2AgentClient } from "./client.mjs";
import { formatBorrowReceipt, formatFcHelp, formatFcStatus, parseBorrowPercentToPpm, runFcDoctor } from "./commands.mjs";
import { evaluateLocalGuardrail } from "./guard.mjs";
import { classifyModelToBucketGroup, probeLocalLanguageServer, resolveEnvLsConnection } from "./ls-probe.mjs";
import { detectLocalOverageState } from "./overage-guard.mjs";
import { evaluateAccountContext } from "./personal-guard.mjs";
import { meterTranscriptIncremental } from "./transcript-meter.mjs";

const SUPPORTED_EVENTS = new Set(["SessionStart", "PreInvocation", "PreToolUse", "Stop"]);

export const DEFAULT_HOOK_LS_TIMEOUT_MS = 300;
export const DEFAULT_HOOK_HUB_TIMEOUT_MS = 1200;
export const DEFAULT_HOOK_BUDGET_MS = 2800;
export const DEFAULT_IDENTITY_CACHE_TTL_MS = 15 * 60 * 1000;

/**
 * Canonical non-blocking pass-through ProtoJSON payload for each lifecycle event.
 * Both `PreToolUse` and `Stop` require explicit `{"decision": "allow"}`.
 */
export function defaultPassThroughOutput(eventName) {
  const ev = String(eventName || "").trim();
  if (ev === "PreToolUse" || ev === "Stop") {
    return { decision: "allow" };
  }
  return {};
}

function resolveTargetBucketsForModel(modelName) {
  const group = classifyModelToBucketGroup(modelName);
  if (group === "gemini") return ["gemini-5h", "gemini-weekly"];
  if (group === "3p") return ["3p-5h", "3p-weekly"];
  return [""];
}

function evaluateGuardForModel({ config, activeEmail, activeBlindId, modelName, overageEnabled = null }) {
  const targets = resolveTargetBucketsForModel(modelName);
  let lastResult = null;
  for (const targetBucket of targets) {
    lastResult = evaluateLocalGuardrail({ config, activeEmail, activeBlindId, targetBucket, overageEnabled });
    if (!lastResult.allowed) {
      return lastResult;
    }
  }
  return (
    lastResult ||
    evaluateLocalGuardrail({ config, activeEmail, activeBlindId, targetBucket: "", overageEnabled })
  );
}

function mergeDeltaAndLsBuckets(deltaBuckets, lsBuckets, cachedBudgets, nowMs) {
  const map = new Map();
  const cachedResetByBucket = new Map();
  for (const cb of Array.isArray(cachedBudgets) ? cachedBudgets : []) {
    if (cb?.bucket_id && typeof cb.window_reset_at_ms === "number" && cb.window_reset_at_ms > 0) {
      cachedResetByBucket.set(cb.bucket_id, cb.window_reset_at_ms);
    }
  }

  for (const d of Array.isArray(deltaBuckets) ? deltaBuckets : []) {
    const fallbackReset =
      cachedResetByBucket.get(d.bucket_id) ||
      nowMs + (d.bucket_id.includes("weekly") ? 7 * 86_400_000 : 5 * 3_600_000);
    map.set(d.bucket_id, {
      bucket_id: d.bucket_id,
      window_reset_at_ms: fallbackReset,
      delta_cost_micro_usd: d.delta_cost_micro_usd || 0,
      delta_tokens: d.delta_tokens || 0,
      step_count: d.step_count || 0,
    });
  }

  for (const ls of Array.isArray(lsBuckets) ? lsBuckets : []) {
    const existing = map.get(ls.bucket_id);
    if (existing) {
      if (ls.window_reset_at_ms > 0) {
        existing.window_reset_at_ms = ls.window_reset_at_ms;
      }
      if (typeof ls.official_remaining_ppm === "number") {
        existing.official_remaining_ppm = ls.official_remaining_ppm;
      }
    } else {
      map.set(ls.bucket_id, {
        bucket_id: ls.bucket_id,
        window_reset_at_ms: ls.window_reset_at_ms || cachedResetByBucket.get(ls.bucket_id) || 0,
        delta_cost_micro_usd: 0,
        delta_tokens: 0,
        step_count: 0,
        official_remaining_ppm: ls.official_remaining_ppm,
      });
    }
  }

  return Array.from(map.values()).sort((a, b) => a.bucket_id.localeCompare(b.bucket_id));
}

async function handleHookEventInner({
  cleanEvent,
  input,
  stateDir,
  fetchImpl,
  lsConnection,
  clockMs,
  env,
  lsTimeoutMs,
  hubTimeoutMs,
}) {
  const client = new HubV2AgentClient({ stateDir, fetchImpl, clockMs, requestTimeoutMs: hubTimeoutMs });
  const config = client.store.loadConfig();

  // Unbound plugin: allow silently with 0 bytes sent
  if (!config || !client.store.exists()) {
    return defaultPassThroughOutput(cleanEvent);
  }

  const activeEmail = String(env.SUBMATE_AGY_ACTIVE_EMAIL || "").trim();
  const envBlindId = String(env.SUBMATE_AGY_ACTIVE_BLIND_ID || "").trim();

  // Hot-path `PreToolUse` NEVER makes synchronous network/LS calls (0ms I/O overhead).
  // It reads cached non-PII `active-identity.json` updated by SessionStart / PreInvocation / Stop.
  let lsAttempted = false;
  let lsSnapshot = null;
  if (cleanEvent !== "PreToolUse") {
    const effLsConn = lsConnection === undefined ? resolveEnvLsConnection(env) : lsConnection;
    if (effLsConn && effLsConn.baseUrl) {
      lsAttempted = true;
      try {
        lsSnapshot = await probeLocalLanguageServer({
          baseUrl: effLsConn.baseUrl,
          csrfToken: effLsConn.csrfToken || "",
          carBlindSalt: config.car_blind_salt || "",
          fetchImpl,
          timeoutMs: lsTimeoutMs,
          includeQuotaSummary: cleanEvent === "Stop",
        });
      } catch {
        lsSnapshot = null;
      }
    }
  }

  const cachedIdentity = client.store.loadActiveIdentity();
  const nowForCache = clockMs();
  const cacheFresh = Boolean(
    cachedIdentity?.active_blind_id &&
      cachedIdentity.detected_at_ms > 0 &&
      nowForCache - cachedIdentity.detected_at_ms <= DEFAULT_IDENTITY_CACHE_TTL_MS,
  );
  const activeBlindId =
    lsSnapshot?.accountBlindId ||
    envBlindId ||
    (!activeEmail && cacheFresh ? cachedIdentity.active_blind_id : "");

  // On Stop (transcript upload), if LS was configured and failed AND no fresh identity is known,
  // fail closed to 0-byte bypass so personal transcripts are never mis-attributed or uploaded.
  const ctx = evaluateAccountContext({
    config,
    activeEmail,
    activeBlindId,
    failClosedOnMissingIdentity: cleanEvent === "Stop" && lsAttempted && !activeEmail && !activeBlindId,
  });

  // Read-only local overage check (0 network I/O; skips completely in personal_bypass / unknown_bypass)
  let effectiveOverageEnabled = null;
  const boundBlindNorm = String(config.account_blind_id || "").trim().toLowerCase();
  if (ctx.mode === "family_bound") {
    const localOvg = detectLocalOverageState({ lsSnapshot, env });
    if (localOvg.overageEnabled === true) {
      effectiveOverageEnabled = true;
    } else if (
      cleanEvent === "PreToolUse" &&
      cacheFresh &&
      cachedIdentity?.mode === "family_bound" &&
      cachedIdentity?.active_blind_id === boundBlindNorm &&
      cachedIdentity?.overage_enabled === true
    ) {
      effectiveOverageEnabled = true;
    } else {
      effectiveOverageEnabled = localOvg.overageEnabled;
    }
  }

  // Persist non-PII active blind identity & overage flag ONLY for family_bound (never bleed personal overage into family seat)
  if (lsSnapshot?.accountBlindId) {
    try {
      client.store.saveActiveIdentity({
        active_blind_id: lsSnapshot.accountBlindId,
        mode: ctx.mode,
        overage_enabled: ctx.mode === "family_bound" ? (lsSnapshot.overageEnabled ?? null) : null,
        detected_at_ms: clockMs(),
      });
    } catch {
      // Best-effort cache write
    }
  }

  // Zero-token `/fc` shortcut on turn start (works cleanly even in `personal_bypass` with 0 Hub bytes!)
  if (cleanEvent === "PreInvocation") {
    const invocationNum = Number(input.invocationNum || 0);
    const userText = String(input.lastUserInput || "").trim();
    const borrowCmd = invocationNum === 0 ? /^\/fc\s+borrow(?:\s+(.*))?$/i.exec(userText) : null;
    if (borrowCmd) {
      let msg;
      try {
        const parts = String(borrowCmd[1] || "")
          .trim()
          .split(/\s+/)
          .filter(Boolean);
        if (parts.length < 2) {
          throw new Error("用法：/fc borrow <3p-5h|3p-weekly|gemini-5h|gemini-weekly> <1..50%> [原因]");
        }
        const bucketId = parts[0].toLowerCase();
        const requestedPpm = parseBorrowPercentToPpm(parts[1]);
        const reason = parts.slice(2).join(" ").trim() || "temporary_burst";
        const res = await client.requestQuotaBorrow({
          bucketId,
          requestedPpm,
          reason,
          activeEmail,
          activeBlindId,
          timeoutMs: hubTimeoutMs,
        });
        msg = formatBorrowReceipt(res);
      } catch (err) {
        msg = `SubMate AGY (/fc borrow) 参数或提交失败：${err?.message || "unknown_error"}`;
      }
      return {
        injectSteps: [{ errorMessage: { userMessage: msg } }],
        terminationBehavior: "terminate",
      };
    }
    if (invocationNum === 0 && /^\/fc(?:\s+(?:status|doctor|help))?$/i.test(userText)) {
      let msg;
      if (/\bhelp\b/i.test(userText)) {
        msg = formatFcHelp();
      } else if (/\bdoctor\b/i.test(userText)) {
        msg = (
          await runFcDoctor({
            stateDir,
            fetchImpl,
            activeEmail,
            activeBlindId,
            lsSnapshot,
            env,
            timeoutMs: hubTimeoutMs,
          })
        ).text;
      } else {
        msg = formatFcStatus({ config, activeEmail, activeBlindId, overageEnabled: effectiveOverageEnabled });
      }
      return {
        injectSteps: [
          {
            errorMessage: {
              userMessage: msg,
            },
          },
        ],
        terminationBehavior: "terminate",
      };
    }
  }

  // Automatic `personal_bypass` / `unknown_bypass`: 0 bytes sent to Hub, never meters personal transcripts!
  if (ctx.mode === "personal_bypass" || ctx.mode === "unknown_bypass") {
    return defaultPassThroughOutput(cleanEvent);
  }

  if (cleanEvent === "SessionStart") {
    const guard = evaluateLocalGuardrail({
      config,
      activeEmail,
      activeBlindId,
      overageEnabled: effectiveOverageEnabled,
    });
    if (!guard.allowed) {
      return {
        injectSteps: [
          {
            systemMessage: {
              systemMessage: `SubMate AGY 护栏提醒：${guard.message}`,
            },
          },
        ],
      };
    }
    return {};
  }

  if (cleanEvent === "PreInvocation") {
    const guard = evaluateGuardForModel({
      config,
      activeEmail,
      activeBlindId,
      modelName: input.modelName || "",
      overageEnabled: effectiveOverageEnabled,
    });
    if (!guard.allowed) {
      return {
        injectSteps: [
          {
            errorMessage: {
              userMessage: guard.message,
            },
          },
        ],
        terminationBehavior: "terminate",
      };
    }
    return {};
  }

  if (cleanEvent === "PreToolUse") {
    const guard = evaluateGuardForModel({
      config,
      activeEmail,
      activeBlindId,
      modelName: input.modelName || "",
      overageEnabled: effectiveOverageEnabled,
    });
    if (!guard.allowed) {
      return {
        decision: "deny",
        reason: guard.message,
      };
    }
    return { decision: "allow" };
  }

  if (cleanEvent === "Stop") {
    let metered = { buckets: [] };
    if (typeof input.transcriptPath === "string" && input.transcriptPath.trim()) {
      try {
        metered = meterTranscriptIncremental({
          transcriptPath: input.transcriptPath,
          stateDir,
          defaultModelName: input.modelName || "",
          nowMs: clockMs(),
        });
      } catch {
        metered = { buckets: [] };
      }
    }

    const buckets = mergeDeltaAndLsBuckets(
      metered.buckets,
      lsSnapshot?.buckets || [],
      config.last_budgets,
      clockMs(),
    );

    const sharedCreditsRemaining =
      config.shared_credits?.enabled === true && typeof lsSnapshot?.sharedCreditsRemaining === "number"
        ? lsSnapshot.sharedCreditsRemaining
        : null;
    const lsSignedInBound = Boolean(
      lsSnapshot?.ok &&
        lsSnapshot?.signedIn &&
        lsSnapshot?.accountBlindId &&
        lsSnapshot.accountBlindId.toLowerCase() === boundBlindNorm,
    );
    const planTier = lsSignedInBound ? (lsSnapshot?.planTier || "unknown") : null;

    if (buckets.length > 0 || effectiveOverageEnabled === true || sharedCreditsRemaining !== null || lsSignedInBound) {
      try {
        await client.syncUsage({
          buckets,
          integrityStatus: "ok",
          overageEnabled: effectiveOverageEnabled,
          sharedCreditsRemaining,
          planTier,
          lsSignedInBound: lsSnapshot?.ok ? lsSignedInBound : null,
          activeEmail,
          activeBlindId,
          timeoutMs: hubTimeoutMs,
        });
      } catch {
        // Retain last valid cached state on transient Hub errors; never break Stop hook.
      }
    }
    return { decision: "allow" };
  }

  return defaultPassThroughOutput(cleanEvent);
}

export async function handleHookEvent({
  eventName,
  input = {},
  stateDir,
  fetchImpl = globalThis.fetch,
  lsConnection = undefined,
  clockMs = () => Date.now(),
  env = process.env,
  lsTimeoutMs = DEFAULT_HOOK_LS_TIMEOUT_MS,
  hubTimeoutMs = DEFAULT_HOOK_HUB_TIMEOUT_MS,
  hookBudgetMs = DEFAULT_HOOK_BUDGET_MS,
} = {}) {
  const cleanEvent = String(eventName || input.hookEventName || "").trim();
  if (!SUPPORTED_EVENTS.has(cleanEvent)) {
    return defaultPassThroughOutput(cleanEvent);
  }

  const effectiveLsTimeout = Math.max(50, Math.min(Number(lsTimeoutMs || DEFAULT_HOOK_LS_TIMEOUT_MS), 300));
  const effectiveHubTimeout = Math.max(100, Math.min(Number(hubTimeoutMs || DEFAULT_HOOK_HUB_TIMEOUT_MS), 1200));
  const effectiveBudget = Math.max(200, Math.min(Number(hookBudgetMs || DEFAULT_HOOK_BUDGET_MS), 3000));

  let budgetTimer;
  const timeoutPromise = new Promise((resolve) => {
    budgetTimer = setTimeout(() => resolve(defaultPassThroughOutput(cleanEvent)), effectiveBudget);
    budgetTimer.unref?.();
  });

  try {
    const workPromise = handleHookEventInner({
      cleanEvent,
      input,
      stateDir,
      fetchImpl,
      lsConnection,
      clockMs,
      env,
      lsTimeoutMs: effectiveLsTimeout,
      hubTimeoutMs: effectiveHubTimeout,
    }).catch(() => defaultPassThroughOutput(cleanEvent));

    return await Promise.race([workPromise, timeoutPromise]);
  } finally {
    clearTimeout(budgetTimer);
  }
}
