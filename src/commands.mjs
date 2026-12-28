/**
 * Zero-Token `/fc` Quick Commands & `/fc doctor` Diagnostics.
 *
 * Output strictly redacts all credentials and NEVER prints Ed25519 private keys,
 * claim tickets, or raw emails.
 */
import { HubV2AgentClient, PLUGIN_VERSION } from "./client.mjs";
import { evaluateLocalGuardrail } from "./guard.mjs";
import { probeLocalLanguageServer, resolveEnvLsConnection } from "./ls-probe.mjs";
import { OutboundPrivacyError, assertSafeOutboundPayload } from "./outbound-auditor.mjs";
import { detectLocalOverageState } from "./overage-guard.mjs";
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

export function formatMicroUsd(microUsd) {
  const n = Math.max(0, Math.trunc(Number(microUsd) || 0));
  const cents = Math.trunc(n / 10_000);
  return `$${Math.trunc(cents / 100)}.${String(cents % 100).padStart(2, "0")}`;
}

export function parseBorrowPercentToPpm(rawPct) {
  const cleaned = String(rawPct || "").trim().replace(/%$/, "");
  if (!/^\d{1,2}$/.test(cleaned)) {
    throw new Error("Borrow percent must be an integer between 1 and 50 (e.g. 10 or 10%)");
  }
  const pct = Number(cleaned);
  if (pct < 1 || pct > 50) {
    throw new Error("Borrow percent must be between 1% and 50% (10000..500000 ppm)");
  }
  return pct * 10_000;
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

export function formatFcStatus({ config, activeEmail = "", activeBlindId = "", overageEnabled = null }) {
  const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
  if (ctx.mode === "unbound") {
    return 'SubMate AGY (/fc): 尚未绑定车队席位。请运行 `submate-agy claim "<submate-agy://claim?...>"` 完成一键入组。';
  }
  if (ctx.mode === "personal_bypass") {
    return [
      "SubMate AGY (/fc): [personal_bypass] 当前使用个人账号",
      "• 外发流量：0 字节（完全旁路，本地配额不限流）",
      `• 已绑车队：${config.car_id} (${config.seat_label || `${config.seat_number}号席`})`,
    ].join("\n");
  }

  const entState = String(config.entitlement_state || "unknown");
  const entText =
    entState === "probe_ready"
      ? " · 权益预检：插件已装待发家庭组邀请"
      : entState === "missing"
        ? " · ⚠ 权益缺失/疑似掉家庭组或封号，请核查"
        : config.last_plan_tier && config.last_plan_tier !== "unknown"
          ? ` · 权益档：${config.last_plan_tier}`
          : "";
  const lines = [
    `SubMate AGY (/fc) · 车队 ${config.car_id} · ${config.seat_label || `${config.seat_number}号席`} (Epoch #${config.seat_epoch || 1})`,
    `• 状态：${config.access_policy || "unknown"} / ${config.lifecycle_state || "unknown"} · 隐私档：${config.privacy_mode || "zero_pii"}${entText}`,
  ];

  const gp = config.guard_policy || null;
  if (gp) {
    const floorPct = formatPct(gp.credit_hard_lock_floor_ppm ?? 10_000);
    const tailH = Math.round(((gp.tail_window_minutes_weekly ?? 720) / 60) * 10) / 10;
    const ovgText = gp.enforce_no_overages === false
      ? "不限制超额扣分"
      : overageEnabled === true
        ? "⚠ 检测到已开启超额扣积分（已拦截）"
        : "禁超额扣积分";
    lines.push(`• 护栏策略：防烧安全垫 ${floorPct} · ${ovgText} · 周尾窗 ${tailH}h`);
  } else if (overageEnabled === true) {
    lines.push("• ⚠ 检测到本机已开启超额扣积分（useG1Credits=true），请先关闭以防误烧共享积分");
  }

  const budgets = Array.isArray(config.last_budgets) ? config.last_budgets : [];
  for (const b of budgets) {
    const lbl = BUCKET_SHORT_LABELS[b.bucket_id] || b.bucket_id;
    const bar = renderProgressBar(b.used_estimated_ppm || 0, b.effective_ceiling_ppm || 0);
    const extraTag = (b.approved_extra_ppm || 0) > 0 ? ` (+${formatPct(b.approved_extra_ppm)} 临额)` : "";
    const lockTag = b.hard_locked ? " [LOCKED]" : b.tail_release_active ? " [TAIL]" : b.elastic_frozen ? " [FROZEN]" : "";
    const poolRem = b.official_remaining_ppm !== null && b.official_remaining_ppm !== undefined
      ? ` · 池余 ${formatPct(b.official_remaining_ppm)}`
      : "";
    lines.push(
      `  ${lbl.padEnd(7)} ${bar} 已用 ${formatPct(b.used_estimated_ppm)} / 上限 ${formatPct(b.effective_ceiling_ppm)}${extraTag}${poolRem}${lockTag}`,
    );
  }

  const sc = config.shared_credits;
  if (sc && sc.enabled) {
    const remStr = typeof sc.remaining === "number" ? String(sc.remaining) : "--";
    const capStr = sc.monthly_cap > 0 ? `/${sc.monthly_cap}` : "";
    const srcLbl = sc.source === "plugin_probe" ? "插件同步" : sc.source === "organizer_snapshot" ? "团长快照" : "待更新";
    const warnTags = [];
    if (sc.spike_alert_active) warnTags.push("⚠突降异常");
    if (sc.low_balance_alert_active) warnTags.push("⚠低余额");
    const warnStr = warnTags.length ? ` · ${warnTags.join(" ")}` : "";
    lines.push(`• ${sc.label || "共享积分池"}（总池参考）：余 ${remStr}${capStr}（${srcLbl}${warnStr} · 网页消耗按账单对账）`);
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
    "  /fc or /fc status                   查看当前车队席位、4 池配额、临额与 personal_bypass 状态",
    "  /fc borrow <bucket> <pct> [reason]  向团长申请当窗临时借额（1~50%，换窗自动清零，零 PII）",
    "  /fc doctor                          运行本机健康体检（Node / 隐私审计器 / Ed25519 密钥 / Hub 握手）",
    "  /fc help                            显示本帮助说明（0 模型 Token 消耗）",
  ].join("\n");
}

export function formatBorrowReceipt(res) {
  if (res?.mode === "personal_bypass") {
    return "SubMate AGY (/fc borrow): [personal_bypass] 当前使用个人账号，无需向车队借额（外发 0 字节）。";
  }
  const req = res?.request || {};
  const lbl = BUCKET_SHORT_LABELS[req.bucket_id] || req.bucket_id || "--";
  return [
    `SubMate AGY (/fc borrow) · 借额申请已提交 [${req.status || "pending"}]`,
    `• 单号：${req.request_id || "--"} · 池子：${lbl} · 申请：+${formatPct(req.requested_ppm)}`,
    `• 参考成本锚点：${formatMicroUsd(req.estimated_cost_micro_usd)}（按车队满池校准基准纯整数折算）`,
    "• 后续查看：请前往 SubMate「我的服务」页查看团长免费审批或 CNY 报价结账进度。",
    "• 生效说明：团长批准后生效，且在当前窗口结束后自动清零（不跨窗累积）。",
  ].join("\n");
}

export async function runFcDoctor({
  stateDir,
  fetchImpl = globalThis.fetch,
  activeEmail = "",
  activeBlindId = "",
  lsSnapshot = null,
  settingsPath = "",
  desktopSettingsPath = "",
  reportReady = true,
  env = process.env,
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
    let resolvedLs = lsSnapshot;
    if (!resolvedLs) {
      const lsConn = resolveEnvLsConnection(env);
      if (lsConn) {
        try {
          resolvedLs = await probeLocalLanguageServer({
            baseUrl: lsConn.baseUrl,
            csrfToken: lsConn.csrfToken,
            carBlindSalt: config.car_blind_salt || "",
            fetchImpl,
            timeoutMs: Math.min(timeoutMs, 300),
          });
        } catch {
          resolvedLs = null;
        }
      }
    }
    const effectiveBlind = activeBlindId || (resolvedLs?.accountBlindId || "");
    const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId: effectiveBlind });
    checks.push({ name: "account_context", ok: true, detail: `${ctx.mode} (${ctx.reason})` });
    const ovg =
      ctx.mode === "family_bound"
        ? detectLocalOverageState({ lsSnapshot: resolvedLs, settingsPath, desktopSettingsPath, env })
        : { overageEnabled: null, source: "bypassed" };
    const enforceNoOverages = config.guard_policy?.enforce_no_overages !== false;
    if (ctx.mode === "family_bound") {
      checks.push({
        name: "overage_switch",
        ok: !(enforceNoOverages && ovg.overageEnabled === true),
        detail:
          ovg.overageEnabled === true
            ? `ENABLED (${ovg.source}) — turn off Enable AI credit overages / useG1Credits`
            : ovg.overageEnabled === false
              ? `disabled (${ovg.source})`
              : `not enabled locally (${ovg.source})`,
      });
    }
    guardResult = evaluateLocalGuardrail({
      config,
      activeEmail,
      activeBlindId: effectiveBlind,
      overageEnabled: ovg.overageEnabled,
    });
    checks.push({ name: "local_guardrail", ok: guardResult.allowed, detail: `${guardResult.reason}` });

    if (ctx.mode === "personal_bypass") {
      checks.push({ name: "hub_network", ok: true, detail: "skipped (personal_bypass: 0 bytes sent)" });
    } else {
      const [healthRes, budgetRes] = await Promise.allSettled([
        client.checkHealth({ timeoutMs }),
        client.fetchBudget({ activeEmail, activeBlindId: effectiveBlind, timeoutMs }),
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

        const boundNorm = String(config.account_blind_id || "").trim().toLowerCase();
        const lsSignedInBound = Boolean(
          resolvedLs?.ok &&
            resolvedLs?.signedIn &&
            resolvedLs?.accountBlindId &&
            resolvedLs.accountBlindId.toLowerCase() === boundNorm,
        );
        const planTier = lsSignedInBound ? (resolvedLs?.planTier || "unknown") : "unknown";
        let entState = String(signedHandshake?.entitlement_state || "unknown");
        const isHostAuth = Boolean(signedHandshake?.remote_host_fingerprint || config.remote_host_fingerprint);
        const shouldReportHandshake =
          reportReady &&
          !isHostAuth &&
          signedHandshake?.ok &&
          (entState !== "active" || lsSignedInBound || ovg.overageEnabled === true);
        if (shouldReportHandshake) {
          try {
            const syncRes = await client.syncUsage({
              buckets: lsSignedInBound ? (resolvedLs?.buckets || []) : [],
              integrityStatus: "ok",
              overageEnabled: ovg.overageEnabled,
              planTier,
              lsSignedInBound: resolvedLs?.ok ? lsSignedInBound : false,
              activeEmail,
              activeBlindId: effectiveBlind,
              timeoutMs,
            });
            if (syncRes?.entitlement_state) {
              entState = String(syncRes.entitlement_state);
            }
          } catch {
            // Keep doctor resilient when pre-invite sync is unsupported by older hubs
          }
        }
        checks.push({
          name: "entitlement_probe",
          ok: entState !== "missing",
          detail:
            entState === "probe_ready"
              ? `probe_ready (插件已装待发家庭组邀请 · tier=${planTier})`
              : entState === "missing"
                ? `missing (连续探测权益缺失/疑似掉家庭组或封号 · tier=${planTier})`
                : `${entState} (tier=${planTier})`,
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
