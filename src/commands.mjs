/**
 * Zero-Token `/fc` Quick Commands & `/fc doctor` Diagnostics.
 *
 * Output strictly redacts all credentials and NEVER prints Ed25519 private keys,
 * claim tickets, or raw emails.
 */
import { HubV2AgentClient, PLUGIN_VERSION } from "./client.mjs";
import { evaluateLocalGuardrail } from "./guard.mjs";
import { OutboundPrivacyError, assertSafeOutboundPayload } from "./outbound-auditor.mjs";
import { evaluateAccountContext } from "./personal-guard.mjs";

const BUCKET_SHORT_LABELS = {
  "3p-5h": "3P 5h",
  "3p-weekly": "3P 7d",
  "gemini-5h": "Gem 5h",
  "gemini-weekly": "Gem 7d",
};

function formatPct(ppm) {
  if (typeof ppm !== "number" || !Number.isFinite(ppm)) return "--";
  return `${Math.round(ppm / 10_000)}%`;
}

function renderProgressBar(usedPpm, ceilingPpm, width = 10) {
  const denom = ceilingPpm > 0 ? ceilingPpm : 1_000_000;
  const ratio = Math.max(0, Math.min(1, usedPpm / denom));
  const filled = Math.round(ratio * width);
  return `[${"#".repeat(filled)}${".".repeat(Math.max(0, width - filled))}]`;
}

export function checkNodeVersion(versionStr = process.versions.node) {
  const [maj, min] = String(versionStr || "0.0.0")
    .split(".")
    .map((n) => Number(n));
  const ok = maj > 22 || (maj === 22 && min >= 5);
  return { ok, current: versionStr, required: ">=22.5.0" };
}

export function formatFcStatus({ config, activeEmail = "", activeBlindId = "" }) {
  const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
  if (ctx.mode === "unbound") {
    return "SubMate AGY (/fc): 尚未绑定车队席位。请运行 `submate-agy claim <smat_v2_...>` 完成一键入组。";
  }
  if (ctx.mode === "personal_bypass") {
    return [
      "SubMate AGY (/fc): [personal_bypass] 当前使用个人账号",
      "• 外发流量：0 字节（完全旁路，本地配额不限流）",
      `• 已绑车队：${config.car_id} (${config.seat_label || `${config.seat_number}号席`})`,
    ].join("\n");
  }

  const lines = [
    `SubMate AGY (/fc) · 车队 ${config.car_id} · ${config.seat_label || `${config.seat_number}号席`} (Epoch #${config.seat_epoch || 1})`,
    `• 状态：${config.access_policy || "unknown"} / ${config.lifecycle_state || "unknown"} · 隐私档：${config.privacy_mode || "zero_pii"}`,
  ];

  const budgets = Array.isArray(config.last_budgets) ? config.last_budgets : [];
  for (const b of budgets) {
    const lbl = BUCKET_SHORT_LABELS[b.bucket_id] || b.bucket_id;
    const bar = renderProgressBar(b.used_estimated_ppm || 0, b.effective_ceiling_ppm || 0);
    const lockTag = b.hard_locked ? " [LOCKED]" : b.tail_release_active ? " [TAIL]" : b.elastic_frozen ? " [FROZEN]" : "";
    const poolRem = b.official_remaining_ppm !== null && b.official_remaining_ppm !== undefined
      ? ` · 池余 ${formatPct(b.official_remaining_ppm)}`
      : "";
    lines.push(
      `  ${lbl.padEnd(7)} ${bar} 已用 ${formatPct(b.used_estimated_ppm)} / 上限 ${formatPct(b.effective_ceiling_ppm)}${poolRem}${lockTag}`,
    );
  }

  if (config.last_egress?.enabled) {
    const egOk = config.last_egress.egress_matched === false ? "MISMATCH" : "OK";
    lines.push(`• 统一出口：${config.last_egress.egress_label || "checked"} (${egOk})`);
  }

  if (config.cooldown?.in_cooldown) {
    lines.push(`• Google 12月换组冷却：剩余约 ${config.cooldown.cooldown_remaining_days} 天（短期异常仅 L1 软停权，不踢组）`);
  }
  return lines.join("\n");
}

export function formatFcHelp() {
  return [
    `SubMate AGY (/fc · v${PLUGIN_VERSION} · Zero-Token Commands)`,
    "  /fc or /fc status   查看当前车队席位、4 池配额与 personal_bypass 状态",
    "  /fc doctor          运行本机健康体检（Node / 隐私审计器 / Ed25519 密钥 / Hub 握手）",
    "  /fc help            显示本帮助说明（0 模型 Token 消耗）",
  ].join("\n");
}

export async function runFcDoctor({
  stateDir,
  fetchImpl = globalThis.fetch,
  activeEmail = "",
  activeBlindId = "",
  timeoutMs = 10_000,
} = {}) {
  const client = new HubV2AgentClient({ stateDir, fetchImpl, requestTimeoutMs: timeoutMs });
  const nodeCheck = checkNodeVersion();
  const keyPerms = client.store.inspectKeyPermissions();
  const config = client.store.loadConfig();

  // Outbound Privacy Auditor self-test (verifies raw email & IPv4 are blocked!)
  let auditorOk = false;
  try {
    assertSafeOutboundPayload({ email: "leak@example.com" });
  } catch (err) {
    if (err instanceof OutboundPrivacyError) {
      try {
        assertSafeOutboundPayload({ egress_label: "1.2.3.4" });
      } catch (err2) {
        if (err2 instanceof OutboundPrivacyError) {
          auditorOk = true;
        }
      }
    }
  }

  const checks = [
    { name: "node_runtime", ok: nodeCheck.ok, detail: `node v${nodeCheck.current} (required ${nodeCheck.required})` },
    { name: "outbound_auditor", ok: auditorOk, detail: auditorOk ? "zero-pii fail-closed active" : "auditor check failed" },
    {
      name: "ed25519_key",
      ok: keyPerms.exists && keyPerms.restricted,
      detail: keyPerms.exists ? `present (mode=${keyPerms.modeOctal})` : "not enrolled yet",
    },
  ];

  let hubHealth = null;
  let signedHandshake = null;
  let guardResult = null;

  if (config) {
    const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
    checks.push({ name: "account_context", ok: true, detail: `${ctx.mode} (${ctx.reason})` });
    guardResult = evaluateLocalGuardrail({ config, activeEmail, activeBlindId });
    checks.push({ name: "local_guardrail", ok: guardResult.allowed, detail: `${guardResult.reason}` });

    if (ctx.mode === "personal_bypass") {
      checks.push({ name: "hub_network", ok: true, detail: "skipped (personal_bypass: 0 bytes sent)" });
    } else {
      const [healthRes, budgetRes] = await Promise.allSettled([
        client.checkHealth({ timeoutMs }),
        client.fetchBudget({ activeEmail, activeBlindId, timeoutMs }),
      ]);
      if (healthRes.status === "fulfilled") {
        hubHealth = healthRes.value;
        checks.push({ name: "hub_healthz", ok: Boolean(hubHealth?.ok), detail: `deploy_mode=${hubHealth?.deploy_mode || "unknown"}` });
      } else {
        checks.push({ name: "hub_healthz", ok: false, detail: healthRes.reason?.message || "healthz failed" });
      }
      if (budgetRes.status === "fulfilled") {
        signedHandshake = budgetRes.value;
        checks.push({
          name: "ed25519_handshake",
          ok: Boolean(signedHandshake?.ok),
          detail: `car=${signedHandshake?.car_id} seat=#${signedHandshake?.seat_number} epoch=${signedHandshake?.seat_epoch} policy=${signedHandshake?.access_policy}`,
        });
      } else {
        const err = budgetRes.reason;
        checks.push({ name: "ed25519_handshake", ok: false, detail: `${err?.code || "error"}: ${err?.message || "handshake failed"}` });
      }
    }
  } else {
    checks.push({ name: "enrollment", ok: false, detail: "not claimed (run submate-agy claim)" });
  }

  const allOk = checks.every((c) => c.ok);
  const reportText = [
    `SubMate AGY Doctor (v${PLUGIN_VERSION}) · ${allOk ? "HEALTHY" : "ACTION_REQUIRED"}`,
    ...checks.map((c) => `  [${c.ok ? "OK" : "FAIL"}] ${c.name}: ${c.detail}`),
  ].join("\n");

  return { ok: allOk, version: PLUGIN_VERSION, checks, text: reportText };
}
