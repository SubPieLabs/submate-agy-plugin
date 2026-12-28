import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  MAX_DESKTOP_SETTINGS_BYTES,
  PluginStateStore,
  computeAccountBlindId,
  detectLocalOverageState,
  evaluateLocalGuardrail,
  extractLsOverageAndCredits,
  extractSanitizedPlanTier,
  formatFcStatus,
  generateEd25519Keypair,
  handleHookEvent,
  inspectCliOverageSetting,
  inspectDesktopOverageSetting,
  probeLocalLanguageServer,
  resolveDesktopSettingsPath,
  runFcDoctor,
  stripJsoncCommentsAndTrailingCommas,
} from "../src/index.mjs";

function setupBoundState(stateDir, overrides = {}) {
  const store = new PluginStateStore(stateDir);
  const { privateKeyPem } = generateEd25519Keypair();
  const salt = "0123456789abcdef0123456789abcdef";
  const familyBlind = computeAccountBlindId(salt, "family@example.com");
  store.savePrivateKeyPem(privateKeyPem);
  store.saveConfig({
    hub_url: "http://127.0.0.1:19102",
    allow_local_http: true,
    tenant_id: "standalone",
    car_id: "ng-ultra-2p",
    seat_number: 1,
    seat_label: "1号席",
    seat_epoch: 1,
    device_id: "dev-overage-test",
    account_blind_id: familyBlind,
    car_blind_salt: salt,
    privacy_mode: "zero_pii",
    key_epoch: 1,
    access_policy: "authorized",
    lifecycle_state: "active",
    guard_policy: {
      credit_hard_lock_floor_ppm: 30_000,
      enforce_no_overages: true,
      tail_window_minutes_weekly: 1440,
    },
    shared_credits: { enabled: false },
    last_budgets: [
      { bucket_id: "3p-5h", effective_ceiling_ppm: 500_000, used_estimated_ppm: 50_000, hard_locked: false },
    ],
    ...overrides,
  });
  return { store, salt, familyBlind };
}

test("inspectCliOverageSetting reads ONLY useG1Credits boolean and rejects oversized files", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-ovg-"));
  try {
    const missing = inspectCliOverageSetting({ settingsPath: path.join(dir, "nope.json") });
    assert.equal(missing.found, false);
    assert.equal(missing.overageEnabled, null);

    const onPath = path.join(dir, "on.json");
    fs.writeFileSync(onPath, JSON.stringify({ useG1Credits: true, apiKey: "sk-never-read-me" }), "utf8");
    const resOn = inspectCliOverageSetting({ settingsPath: onPath });
    assert.deepEqual(resOn, { found: true, overageEnabled: true, source: "cli_settings" });

    const offPath = path.join(dir, "off.json");
    fs.writeFileSync(offPath, JSON.stringify({ useG1Credits: false }), "utf8");
    const resOff = inspectCliOverageSetting({ settingsPath: offPath });
    assert.deepEqual(resOff, { found: true, overageEnabled: false, source: "cli_settings" });

    const hugePath = path.join(dir, "huge.json");
    fs.writeFileSync(hugePath, " ".repeat(70 * 1024), "utf8");
    const resHuge = inspectCliOverageSetting({ settingsPath: hugePath });
    assert.equal(resHuge.overageEnabled, null);
    assert.equal(resHuge.source, "cli_settings_skipped");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("extractLsOverageAndCredits extracts boolean overage flag & optional credits integer without PII", () => {
  const out = extractLsOverageAndCredits({
    userStatus: {
      email: "secret@gmail.com",
      planStatus: { enableAiCreditOverages: true, availableFlowCredits: 18_250 },
    },
  });
  assert.deepEqual(out, { overageEnabled: true, sharedCreditsRemaining: 18_250 });

  const off = extractLsOverageAndCredits({
    userStatus: { settings: { useG1Credits: false } },
  });
  assert.deepEqual(off, { overageEnabled: false, sharedCreditsRemaining: null });
});

test("overage switch hard-blocks family seat in hooks & /fc doctor while personal_bypass stays unrestricted", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-hook-ovg-"));
  try {
    const stateDir = path.join(dir, "state");
    const settingsPath = path.join(dir, "settings.json");
    fs.writeFileSync(settingsPath, JSON.stringify({ useG1Credits: true }), "utf8");
    const { store } = setupBoundState(stateDir);
    const config = store.loadConfig();

    const env = { SUBMATE_AGY_CLI_SETTINGS_PATH: settingsPath };
    const det = detectLocalOverageState({ env });
    assert.equal(det.overageEnabled, true);

    // 1. Direct guard check blocks family seat
    const familyGuard = evaluateLocalGuardrail({
      config,
      activeEmail: "family@example.com",
      overageEnabled: true,
    });
    assert.equal(familyGuard.allowed, false);
    assert.equal(familyGuard.exitCode, 2);
    assert.equal(familyGuard.reason, "overage_credits_enabled");

    // 2. Personal account bypasses completely even when useG1Credits=true!
    const personalGuard = evaluateLocalGuardrail({
      config,
      activeEmail: "my-personal@gmail.com",
      overageEnabled: true,
    });
    assert.equal(personalGuard.allowed, true);
    assert.equal(personalGuard.mode, "personal_bypass");

    // 3. PreInvocation & PreToolUse hooks hard-block family seat
    const preInv = await handleHookEvent({
      eventName: "PreInvocation",
      input: { invocationNum: 0, lastUserInput: "build feature", modelName: "claude-sonnet" },
      stateDir,
      lsConnection: null,
      env: { ...env, SUBMATE_AGY_ACTIVE_EMAIL: "family@example.com" },
    });
    assert.equal(preInv.terminationBehavior, "terminate");
    assert.match(preInv.injectSteps[0].errorMessage.userMessage, /超额扣积分/);

    const preTool = await handleHookEvent({
      eventName: "PreToolUse",
      input: { modelName: "claude-sonnet" },
      stateDir,
      lsConnection: null,
      env: { ...env, SUBMATE_AGY_ACTIVE_EMAIL: "family@example.com" },
    });
    assert.equal(preTool.decision, "deny");
    assert.match(preTool.reason, /Enable AI credit overages/);

    // 4. Personal account passes PreToolUse cleanly
    const personalPreTool = await handleHookEvent({
      eventName: "PreToolUse",
      input: { modelName: "claude-sonnet" },
      stateDir,
      lsConnection: null,
      env: { ...env, SUBMATE_AGY_ACTIVE_EMAIL: "my-personal@gmail.com" },
    });
    assert.deepEqual(personalPreTool, { decision: "allow" });

    // 4b. L2-P1-5: Cached personal-account overage_enabled=true must NEVER bleed into family seat on PreToolUse!
    const absentSettings = path.join(dir, "absent-settings.json");
    store.saveActiveIdentity({
      active_blind_id: computeAccountBlindId(config.car_blind_salt, "my-personal@gmail.com"),
      mode: "personal_bypass",
      overage_enabled: true,
      detected_at_ms: Date.now(),
    });
    const familyAfterPersonal = await handleHookEvent({
      eventName: "PreToolUse",
      input: { modelName: "claude-sonnet" },
      stateDir,
      lsConnection: null,
      env: { SUBMATE_AGY_CLI_SETTINGS_PATH: absentSettings, SUBMATE_AGY_ACTIVE_EMAIL: "family@example.com" },
    });
    assert.deepEqual(familyAfterPersonal, { decision: "allow" });

    // 5. /fc doctor flags overage_switch FAIL when enabled
    const doc = await runFcDoctor({
      stateDir,
      activeEmail: "family@example.com",
      settingsPath,
      fetchImpl: async () => new Response(JSON.stringify({ ok: true, deploy_mode: "standalone" }), { status: 200 }),
    });
    const ovgCheck = doc.checks.find((c) => c.name === "overage_switch");
    assert.equal(ovgCheck?.ok, false);
    assert.match(ovgCheck?.detail || "", /ENABLED/);

    // 6. formatFcStatus renders optional shared_credits ONLY when enabled
    const hiddenStatus = formatFcStatus({ config, activeEmail: "family@example.com", overageEnabled: true });
    assert.match(hiddenStatus, /防烧安全垫 3%/);
    assert.doesNotMatch(hiddenStatus, /总池参考/);

    const shownStatus = formatFcStatus({
      config: {
        ...config,
        shared_credits: { enabled: true, label: "Flow 月度积分", monthly_cap: 25_000, remaining: 18_000, source: "organizer_snapshot" },
      },
      activeEmail: "family@example.com",
      overageEnabled: false,
    });
    assert.match(shownStatus, /Flow 月度积分（总池参考）：余 18000\/25000/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Stop hook transmits shared_credits_remaining ONLY when car enabled shared_credits", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-stop-sc-"));
  const receivedBodies = [];
  const hubServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedBodies.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, budgets: [], shared_credits: { enabled: true, remaining: 19_500 } }));
    });
  });
  const lsServer = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        userStatus: {
          email: "family@example.com",
          planStatus: { useG1Credits: false, availableFlowCredits: 19_500 },
        },
      }),
    );
  });

  await new Promise((r) => hubServer.listen(0, "127.0.0.1", r));
  await new Promise((r) => lsServer.listen(0, "127.0.0.1", r));
  try {
    const hubPort = hubServer.address().port;
    const lsPort = lsServer.address().port;
    const stateDir = path.join(dir, "state");
    const settingsPath = path.join(dir, "absent.json");

    // Disabled -> Stop still reports Zero-PII entitlement/overage facts for bound account,
    // while strictly omitting `shared_credits_remaining`!
    setupBoundState(stateDir, {
      hub_url: `http://127.0.0.1:${hubPort}`,
      shared_credits: { enabled: false },
    });
    await handleHookEvent({
      eventName: "Stop",
      input: {},
      stateDir,
      lsConnection: { baseUrl: `http://127.0.0.1:${lsPort}` },
      env: { SUBMATE_AGY_CLI_SETTINGS_PATH: settingsPath },
    });
    assert.equal(receivedBodies.length, 1);
    assert.equal("shared_credits_remaining" in receivedBodies[0], false);
    assert.equal(receivedBodies[0].ls_signed_in_bound, true);
    assert.equal(receivedBodies[0].plan_tier, "unknown");
    assert.equal(receivedBodies[0].overage_enabled, false);

    // Enabled -> shared_credits_remaining IS sent as integer (Zero-PII)
    setupBoundState(stateDir, {
      hub_url: `http://127.0.0.1:${hubPort}`,
      shared_credits: { enabled: true, label: "Flow 积分", monthly_cap: 25_000 },
    });
    await handleHookEvent({
      eventName: "Stop",
      input: {},
      stateDir,
      lsConnection: { baseUrl: `http://127.0.0.1:${lsPort}` },
      env: { SUBMATE_AGY_CLI_SETTINGS_PATH: settingsPath },
    });
    assert.equal(receivedBodies.length, 2);
    assert.equal(receivedBodies[1].shared_credits_remaining, 19_500);
    assert.equal(receivedBodies[1].overage_enabled, false);
    assert.equal(receivedBodies[1].ls_signed_in_bound, true);
  } finally {
    hubServer.close();
    lsServer.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Desktop User/settings.json JSONC probe handles comments, trailing commas, URLs, dot-namespaces, 256KB cap, and cross-OS paths", () => {
  // Cross-OS default path resolution
  assert.match(
    resolveDesktopSettingsPath({ env: { APPDATA: "C:\\Users\\demo\\AppData\\Roaming" }, platform: "win32" }),
    /Antigravity[\\/]+User[\\/]+settings\.json$/,
  );
  assert.match(
    resolveDesktopSettingsPath({ env: { HOME: "/Users/demo" }, platform: "darwin" }),
    /Library\/Application Support\/Antigravity\/User\/settings\.json$/,
  );
  assert.match(
    resolveDesktopSettingsPath({ env: { HOME: "/home/demo" }, platform: "linux" }),
    /\.config\/Antigravity\/User\/settings\.json$/,
  );

  // String-safe JSONC stripping keeps URL literals intact while stripping //, /* */, and trailing commas
  const stripped = stripJsoncCommentsAndTrailingCommas(
    '\uFEFF{\n  // line comment\n  "proxy": "https://example.com/a/*keep*/b",\n  /* block\n     comment */\n  "antigravity.enableAiCreditOverages": true,\n}\n',
  );
  const parsed = JSON.parse(stripped);
  assert.equal(parsed.proxy, "https://example.com/a/*keep*/b");
  assert.equal(parsed["antigravity.enableAiCreditOverages"], true);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-desktop-"));
  try {
    const deskOn = path.join(dir, "desktop-on.json");
    fs.writeFileSync(
      deskOn,
      '\uFEFF{\n  // User IDE settings with comments & trailing comma\n  "editor.fontSize": 14,\n  "http.proxy": "http://127.0.0.1:7890",\n  "antigravity.enableAiCreditOverages": true,\n  /* secret key must never be read/returned */\n  "other.apiKey": "sk-secret-ignored",\n}\n',
      "utf8",
    );
    const resOn = inspectDesktopOverageSetting({ desktopSettingsPath: deskOn });
    assert.deepEqual(resOn, { found: true, overageEnabled: true, source: "desktop_settings" });

    // Non-allowed extension namespace must NOT trigger false positive
    const deskOther = path.join(dir, "desktop-other.json");
    fs.writeFileSync(deskOther, JSON.stringify({ "unrelatedExtension.enableOverages": true, "codeium.useG1Credits": false }), "utf8");
    const resOther = inspectDesktopOverageSetting({ desktopSettingsPath: deskOther });
    assert.deepEqual(resOther, { found: true, overageEnabled: false, source: "desktop_settings" });

    // Oversized > 256KB fails closed / skipped
    const deskHuge = path.join(dir, "desktop-huge.json");
    fs.writeFileSync(deskHuge, " ".repeat(MAX_DESKTOP_SETTINGS_BYTES + 1024), "utf8");
    const resHuge = inspectDesktopOverageSetting({ desktopSettingsPath: deskHuge });
    assert.equal(resHuge.overageEnabled, null);
    assert.equal(resHuge.source, "desktop_settings_skipped");

    // Combined detectLocalOverageState fails closed when desktop=true even if cli=false
    const cliOff = path.join(dir, "cli-off.json");
    fs.writeFileSync(cliOff, JSON.stringify({ useG1Credits: false }), "utf8");
    const combined = detectLocalOverageState({
      env: { SUBMATE_AGY_CLI_SETTINGS_PATH: cliOff, SUBMATE_AGY_DESKTOP_SETTINGS_PATH: deskOn },
    });
    assert.deepEqual(combined, { overageEnabled: true, source: "desktop_settings" });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("extractSanitizedPlanTier + /fc doctor pre-invite probe_ready & missing alert stay Zero-PII and respect personal_bypass", async () => {
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planInfo: { planName: "Google AI Ultra 20x" } } } }), "ultra");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planTier: "Pro Individual" } } }), "pro");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planTier: "Free Starter" } } }), "free");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planInfo: { teamsTier: "TEAMS_TIER_FREE" } } } }), "free");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planInfo: { teamsTier: "TEAMS_TIER_PRO" } } } }), "pro");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planInfo: { teamsTier: "TEAMS_TIER_TEAMS" } } } }), "ultra");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planInfo: { teamsTier: "TEAMS_TIER_UNSPECIFIED" } } } }), "unknown");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planTier: "Free (Individual)" } } }), "free");
  assert.equal(extractSanitizedPlanTier({ userStatus: { planStatus: { planTier: "Standard Free" } } }), "free");
  assert.equal(
    extractSanitizedPlanTier({ userStatus: { planStatus: { planInfo: { teamsTier: "TEAMS_TIER_NONE", planName: "Google AI Pro" } } } }),
    "pro",
  );
  assert.equal(extractSanitizedPlanTier({ userStatus: { email: "secret@gmail.com" } }), "unknown");

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-doc-ent-"));
  const seenSyncs = [];
  const hubServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (req.url === "/api/v2/healthz") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, deploy_mode: "standalone" }));
        return;
      }
      if (req.url?.startsWith("/api/v2/agent/budget")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, car_id: "ng-ultra-2p", seat_number: 1, seat_epoch: 1, access_policy: "authorized", entitlement_state: "unknown", budgets: [] }));
        return;
      }
      if (req.url === "/api/v2/agent/usage/sync") {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        seenSyncs.push(body);
        const stateOut = body.plan_tier === "free" && seenSyncs.length >= 2 ? "missing" : "probe_ready";
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, entitlement_state: stateOut, last_plan_tier: body.plan_tier || "unknown", budgets: [] }));
        return;
      }
      res.writeHead(404);
      res.end("{}");
    });
  });
  const lsServer = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ userStatus: { email: "family@example.com", planStatus: { planTier: "Free" } } }));
  });

  await new Promise((r) => hubServer.listen(0, "127.0.0.1", r));
  await new Promise((r) => lsServer.listen(0, "127.0.0.1", r));
  try {
    const stateDir = path.join(dir, "state");
    const absentCli = path.join(dir, "no-cli.json");
    const { salt } = setupBoundState(stateDir, { hub_url: `http://127.0.0.1:${hubServer.address().port}` });

    const lsSnap = await probeLocalLanguageServer({
      baseUrl: `http://127.0.0.1:${lsServer.address().port}`,
      carBlindSalt: salt,
    });
    assert.equal(lsSnap.planTier, "free");
    assert.equal(lsSnap.signedIn, true);

    // 1. Pre-invite /fc doctor triggers signed handshake -> probe_ready (HEALTHY!)
    const docReady = await runFcDoctor({
      stateDir,
      activeEmail: "family@example.com",
      lsSnapshot: lsSnap,
      settingsPath: absentCli,
      env: { SUBMATE_AGY_CLI_SETTINGS_PATH: absentCli },
    });
    assert.equal(docReady.ok, true);
    const entCheck1 = docReady.checks.find((c) => c.name === "entitlement_probe");
    assert.equal(entCheck1?.ok, true);
    assert.match(entCheck1?.detail || "", /probe_ready/);
    assert.equal(seenSyncs.length, 1);
    assert.equal(seenSyncs[0].plan_tier, "free");
    assert.equal(seenSyncs[0].ls_signed_in_bound, true);

    // 2. When Hub reports `entitlement_state: "missing"`, /fc doctor flags entitlement_probe FAIL
    const docMissing = await runFcDoctor({
      stateDir,
      activeEmail: "family@example.com",
      lsSnapshot: lsSnap,
      settingsPath: absentCli,
      env: { SUBMATE_AGY_CLI_SETTINGS_PATH: absentCli },
    });
    assert.equal(docMissing.ok, false);
    const entCheck2 = docMissing.checks.find((c) => c.name === "entitlement_probe");
    assert.equal(entCheck2?.ok, false);
    assert.match(entCheck2?.detail || "", /missing/);

    // 3. personal_bypass transmits 0 bytes during /fc doctor!
    const syncCountBefore = seenSyncs.length;
    const docPersonal = await runFcDoctor({
      stateDir,
      activeEmail: "my-personal@gmail.com",
      settingsPath: absentCli,
      env: { SUBMATE_AGY_CLI_SETTINGS_PATH: absentCli },
    });
    assert.equal(docPersonal.ok, true);
    assert.equal(seenSyncs.length, syncCountBefore);
  } finally {
    hubServer.close();
    lsServer.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
