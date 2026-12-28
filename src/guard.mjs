/**
 * Local Quota Guardrail Enforcer for Antigravity hooks & `/fc guard`.
 *
 * Purely local evaluation against cached authoritative Hub v2 budgets + `personal_bypass`:
 * - `personal_bypass` -> ALWAYS allowed (exit 0, zero network traffic).
 * - `restricted` (L1 soft-suspend) or `evicted_or_revoked` (L2/L3) -> hard-blocked (exit 2).
 * - Any bucket with `hard_locked === true` -> hard-blocked (exit 2) with exact locked bucket list.
 */
import { evaluateAccountContext } from "./personal-guard.mjs";

export function evaluateLocalGuardrail({
  config,
  activeEmail = "",
  activeBlindId = "",
  targetBucket = "",
  overageEnabled = null,
}) {
  const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
  if (ctx.mode === "unbound") {
    return {
      allowed: true,
      exitCode: 0,
      mode: "unbound",
      reason: "plugin_not_claimed",
      lockedBuckets: [],
      message: "SubMate AGY 插件尚未绑定车队席位。",
    };
  }
  if (ctx.mode === "personal_bypass") {
    return {
      allowed: true,
      exitCode: 0,
      mode: "personal_bypass",
      reason: "personal_account_bypass",
      lockedBuckets: [],
      message: "当前为个人账号，已自动开启 personal_bypass（0 字节外发，本地不限流）。",
    };
  }

  if (config.lifecycle_state === "evicted_or_revoked") {
    return {
      allowed: false,
      exitCode: 2,
      mode: "family_bound",
      reason: "device_revoked_or_evicted",
      lockedBuckets: [],
      message: "该设备已被吊销或席位已退车清退，请重新获取绑定票据或切回个人账号。",
    };
  }

  if (config.access_policy === "restricted" || config.lifecycle_state === "restricted") {
    return {
      allowed: false,
      exitCode: 2,
      mode: "family_bound",
      reason: "seat_restricted",
      lockedBuckets: (config.last_budgets || []).map((b) => b.bucket_id),
      message: "当前席位处于 L1 软停权（0% 额度，未踢 Google 组），请联系团长恢复后继续使用。",
    };
  }

  const enforceNoOverages = config.guard_policy?.enforce_no_overages !== false;
  if (enforceNoOverages && overageEnabled === true) {
    return {
      allowed: false,
      exitCode: 2,
      mode: "family_bound",
      reason: "overage_credits_enabled",
      lockedBuckets: [],
      message:
        "检测到本机开启了超额扣积分（Enable AI credit overages / useG1Credits=true），已触发本地硬拦截以防误扣全家共享积分。请在 Antigravity 设置 > Usage 或 CLI /settings 中关闭后重试。",
    };
  }

  const budgets = Array.isArray(config.last_budgets) ? config.last_budgets : [];
  const cleanTarget = String(targetBucket || "").trim().toLowerCase();
  const checked = cleanTarget
    ? budgets.filter((b) => String(b.bucket_id || "").toLowerCase() === cleanTarget)
    : budgets;

  const locked = checked.filter((b) => Boolean(b.hard_locked)).map((b) => b.bucket_id);
  if (locked.length > 0) {
    return {
      allowed: false,
      exitCode: 2,
      mode: "family_bound",
      reason: "bucket_hard_locked",
      lockedBuckets: locked,
      message: `本地配额护栏已触发硬锁（受限池：${locked.join(", ")}），请等待窗口重置或切回个人账号。`,
    };
  }

  return {
    allowed: true,
    exitCode: 0,
    mode: "family_bound",
    reason: "within_budget",
    lockedBuckets: [],
    message: "4 池配额正常，允许继续使用。",
  };
}
