import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  PluginStateStore,
  computeAccountBlindId,
  detectLocalOverageState,
  evaluateLocalGuardrail,
  extractLsOverageAndCredits,
  formatFcStatus,
  generateEd25519Keypair,
  handleHookEvent,
  inspectCliOverageSetting,
  runFcDoctor,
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

    // Disabled -> shared_credits_remaining must NOT be sent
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
    assert.equal(receivedBodies.length, 0);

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
    assert.equal(receivedBodies.length, 1);
    assert.equal(receivedBodies[0].shared_credits_remaining, 19_500);
    assert.equal(receivedBodies[0].overage_enabled, false);
  } finally {
    hubServer.close();
    lsServer.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
