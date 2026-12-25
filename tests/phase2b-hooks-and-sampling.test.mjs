/**
 * Phase 2b unit & integration tests:
 * - Native Antigravity `plugin.json` (string author) & `hooks.json` manifest validation
 * - Loopback-only `language_server` probe (HTTP + real self-signed loopback HTTPS bypassing HTTP_PROXY!)
 * - Read-only incremental JSONL transcript meter (BigInt micro-USD, zero PII, `.vscdb`/`.sqlite`/`.db`/`.key.pem` hard reject)
 * - Native hook runner (`SessionStart`, `PreInvocation`, `PreToolUse`, `Stop`):
 *   - `/fc` / `/fc status` / `/fc doctor` / `/fc help` (ZERO `systemMessage.metadata`!)
 *   - `Stop` & `PreToolUse` explicit `{"decision": "allow"}` pass-through
 *   - `PreToolUse` hot path makes 0 network calls
 *   - Slow/blackholed LS & Hub hit hard deadline (< 3s) cleanly without SIGKILL or mis-locking
 *   - L1 restrict, per-bucket hard lock, and automatic `personal_bypass` (0 Hub bytes)
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildDeterministicRelease } from "../scripts/build-release.mjs";
import {
  OutboundPrivacyError,
  PluginStateStore,
  assertSafeOutboundPayload,
  computeAccountBlindId,
  computeTokenCostMicroUsd,
  defaultPassThroughOutput,
  generateEd25519Keypair,
  handleHookEvent,
  meterTranscriptIncremental,
  probeLocalLanguageServer,
  validateLoopbackLsUrl,
} from "../src/index.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOK_BIN = path.join(REPO_ROOT, "bin", "submate-agy-hook.mjs");

/**
 * Pure Node.js zero-dependency ephemeral self-signed X.509 cert generator for loopback HTTPS tests.
 */
function generateSelfSignedLoopbackCert() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const spkiDer = publicKey.export({ type: "spki", format: "der" });

  const derLen = (n) => {
    if (n < 128) return Buffer.from([n]);
    const bytes = [];
    let x = n;
    while (x > 0) { bytes.unshift(x & 0xff); x >>= 8; }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
  };
  const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
  const seq = (...items) => tlv(0x30, Buffer.concat(items));
  const oid = (hex) => tlv(0x06, Buffer.from(hex, "hex"));
  const algEcdsaSha256 = seq(oid("2a8648ce3d040302"));
  const cn = seq(tlv(0x31, seq(oid("550403"), tlv(0x13, Buffer.from("127.0.0.1", "ascii")))));
  const validity = seq(
    tlv(0x17, Buffer.from("250101000000Z", "ascii")),
    tlv(0x17, Buffer.from("350101000000Z", "ascii")),
  );
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([0x02]))), // v3
    tlv(0x02, Buffer.from([0x01])),            // serial 1
    algEcdsaSha256,
    cn,
    validity,
    cn,
    spkiDer,
  );
  const sig = crypto.sign("sha256", tbs, privateKey);
  const certDer = seq(tbs, algEcdsaSha256, tlv(0x03, Buffer.concat([Buffer.from([0x00]), sig])));
  const b64 = certDer.toString("base64").match(/.{1,64}/g).join("\n");
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  return { keyPem, certPem };
}

function runHookSubprocess(eventName, payloadObj, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [HOOK_BIN, eventName], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new Error(`Hook exited ${code}: ${stderr}`));
        return;
      }
      resolve(stdout);
    });
    child.stdin.end(JSON.stringify(payloadObj));
  });
}

function startMockLoopbackLs({
  getEmail,
  statusBuckets,
  summaryBuckets,
  oversize = false,
  useHttps = false,
  delayMs = 0,
  onRequest = null,
}) {
  return new Promise((resolve, reject) => {
    const handler = (req, res) => {
      if (onRequest) onRequest(req.url);
      const respond = () => {
        if (oversize) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end("x".repeat(300 * 1024));
          return;
        }
        if (req.url === "/exa.language_server_pb.LanguageServerService/GetUserStatus") {
          assert.equal(req.headers["connect-protocol-version"], "1");
          assert.equal(req.headers["x-codeium-csrf-token"], "test-csrf-token-local-only");
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              userStatus: {
                email: getEmail(),
                profilePictureUrl: "data:image/png;base64,SENSITIVE",
                cascadeModelConfigData: { clientModelConfigs: statusBuckets },
              },
            }),
          );
          return;
        }
        if (req.url === "/exa.language_server_pb.LanguageServerService/RetrieveUserQuotaSummary") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ buckets: summaryBuckets }));
          return;
        }
        res.writeHead(404);
        res.end("{}");
      };
      if (delayMs > 0) {
        const t = setTimeout(respond, delayMs);
        t.unref?.();
      } else {
        respond();
      }
    };

    const server = useHttps
      ? (() => {
          const { keyPem, certPem } = generateSelfSignedLoopbackCert();
          return https.createServer({ key: keyPem, cert: certPem }, handler);
        })()
      : http.createServer(handler);

    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const proto = useHttps ? "https" : "http";
      resolve({
        baseUrl: `${proto}://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test("Antigravity plugin.json (string author) & hooks.json manifests are valid, injection-free, and packaged", () => {
  const pluginManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "plugin.json"), "utf8"));
  assert.equal(pluginManifest.name, "submate-agy-plugin");
  assert.equal(pluginManifest.version, "0.2.0");
  // P1-2: author MUST be plain string matching official v0.8.6 manifest schema
  assert.equal(typeof pluginManifest.author, "string");
  assert.equal(pluginManifest.author, "SubPieLabs Contributors");

  const hooksManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "hooks.json"), "utf8"));
  const def = hooksManifest["submate-agy-plugin"];
  assert.ok(def);
  for (const ev of ["SessionStart", "PreInvocation", "Stop"]) {
    assert.equal(Array.isArray(def[ev]), true);
    for (const h of def[ev]) {
      assert.equal(h.type, "command");
      assert.match(h.command, /^node \.\/bin\/submate-agy-hook\.mjs (SessionStart|PreInvocation|Stop)$/);
      assert.equal(/[;|&$`<>]/.test(h.command), false);
    }
  }
  assert.equal(Array.isArray(def.PreToolUse), true);
  assert.equal(def.PreToolUse[0].matcher, "*");
  assert.equal(def.PreToolUse[0].hooks[0].command, "node ./bin/submate-agy-hook.mjs PreToolUse");

  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-p2b-rel-"));
  try {
    const built = buildDeterministicRelease({ rootDir: REPO_ROOT, outDir: tmpOut });
    const sums = fs.readFileSync(built.checksumsPath, "utf8");
    for (const expected of [
      "plugin.json",
      "hooks.json",
      "rules/AGENTS.md",
      "bin/submate-agy-hook.mjs",
      "src/ls-probe.mjs",
      "src/transcript-meter.mjs",
      "src/hook-runner.mjs",
    ]) {
      assert.equal(sums.includes(`  ${expected}\n`), true, `Missing ${expected} in SHA256SUMS.txt`);
    }
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("Loopback-only language_server probe works over self-signed HTTPS, bypasses proxies, and leaks zero PII", async () => {
  // Non-loopback hosts, path smuggling, SSRF metadata IPs, and CSRF keys MUST fail closed
  assert.throws(() => validateLoopbackLsUrl("https://evil.example"), OutboundPrivacyError);
  assert.throws(() => validateLoopbackLsUrl("http://169.254.169.254:8080"), OutboundPrivacyError);
  assert.throws(() => validateLoopbackLsUrl("http://10.0.0.5:9000"), OutboundPrivacyError);
  assert.throws(() => validateLoopbackLsUrl("http://127.0.0.1:9000/smuggled"), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ csrf_token: "abc" }), OutboundPrivacyError);

  const salt = "f".repeat(64);
  const reset5h = Date.now() + 4 * 3_600_000;
  const reset7d = Date.now() + 5 * 86_400_000;

  // P0-3: Real self-signed loopback HTTPS server!
  const mockHttpsLs = await startMockLoopbackLs({
    useHttps: true,
    getEmail: () => "Family.Rider@Gmail.com",
    statusBuckets: [
      {
        label: "Claude Sonnet 4",
        modelOrAlias: { model: "claude-sonnet-4" },
        quotaInfo: { remainingFraction: 0.72, resetTime: new Date(reset5h).toISOString() },
      },
      {
        label: "Gemini 2.5 Pro",
        modelOrAlias: { model: "gemini-2.5-pro" },
        quotaInfo: { remainingFraction: 0.88, resetTime: new Date(reset5h).toISOString() },
      },
    ],
    summaryBuckets: [
      { bucketId: "3p-weekly", remainingFraction: 0.65, resetAtMs: reset7d },
      { bucketId: "gemini-weekly", remainingFraction: 0.91, resetAtMs: reset7d },
    ],
  });

  const bigLs = await startMockLoopbackLs({
    useHttps: false,
    getEmail: () => "x@y.com",
    statusBuckets: [],
    summaryBuckets: [],
    oversize: true,
  });

  // Poison HTTP_PROXY/HTTPS_PROXY to prove direct node:https bypasses env proxies!
  const prevHttpProxy = process.env.HTTP_PROXY;
  const prevHttpsProxy = process.env.HTTPS_PROXY;
  const prevTlsReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  process.env.HTTP_PROXY = "http://127.0.0.1:1";
  process.env.HTTPS_PROXY = "http://127.0.0.1:1";

  try {
    const snap = await probeLocalLanguageServer({
      baseUrl: mockHttpsLs.baseUrl,
      csrfToken: "test-csrf-token-local-only",
      carBlindSalt: salt,
      timeoutMs: 1000,
    });
    assert.equal(snap.ok, true);
    assert.equal(snap.signedIn, true);
    assert.equal(snap.accountBlindId, computeAccountBlindId(salt, "family.rider@gmail.com"));
    assert.equal(JSON.stringify(snap).includes("Family.Rider"), false);
    assert.equal(JSON.stringify(snap).includes("SENSITIVE"), false);
    assert.equal(JSON.stringify(snap).includes("test-csrf-token"), false);
    assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, prevTlsReject);

    const byId = Object.fromEntries(snap.buckets.map((b) => [b.bucket_id, b]));
    assert.equal(byId["3p-5h"].official_remaining_ppm, 720_000);
    assert.equal(byId["gemini-5h"].official_remaining_ppm, 880_000);
    assert.equal(byId["3p-weekly"].official_remaining_ppm, 650_000);
    assert.equal(byId["gemini-weekly"].official_remaining_ppm, 910_000);

    // Oversized LS response (>256KB) fails closed
    await assert.rejects(
      () =>
        probeLocalLanguageServer({
          baseUrl: bigLs.baseUrl,
          csrfToken: "test-csrf-token-local-only",
          carBlindSalt: salt,
          timeoutMs: 1000,
        }),
      /exceeds/,
    );
  } finally {
    if (prevHttpProxy === undefined) delete process.env.HTTP_PROXY;
    else process.env.HTTP_PROXY = prevHttpProxy;
    if (prevHttpsProxy === undefined) delete process.env.HTTPS_PROXY;
    else process.env.HTTPS_PROXY = prevHttpsProxy;
    await mockHttpsLs.close();
    await bigLs.close();
  }
});

test("Read-only incremental transcript meter computes BigInt micro-USD deltas and hard-rejects .vscdb/.sqlite/.db/.key.pem", () => {
  const exact = computeTokenCostMicroUsd(
    { inputTokens: 1_000_000, outputTokens: 100_000, cacheReadTokens: 0, cacheWriteTokens: 0, thinkingTokens: 0 },
    "claude-sonnet-4",
  );
  assert.equal(exact.group, "3p");
  assert.equal(exact.costMicroUsd, 4_500_000);
  assert.equal(exact.totalTokens, 1_100_000);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-meter-"));
  const stateDir = path.join(tmpDir, "state");
  const transcriptFile = path.join(tmpDir, "transcript.jsonl");
  try {
    // P1-1: Forbidden database & credential extensions MUST be rejected fail-closed!
    for (const forbiddenName of ["state.vscdb", "auth.sqlite", "cache.sqlite3", "local.db", "device.key.pem", ".env"]) {
      const fpath = path.join(tmpDir, forbiddenName);
      fs.writeFileSync(fpath, '{"usage":{"input_tokens":100}}\n', "utf8");
      assert.throws(
        () => meterTranscriptIncremental({ transcriptPath: fpath, stateDir }),
        /forbidden database or credential file/i,
      );
    }

    const line1 = JSON.stringify({
      stepIdx: 1,
      modelName: "gemini-2.5-pro",
      prompt: "SUPER SECRET USER PROMPT alice@example.com -----BEGIN PRIVATE KEY-----",
      usageMetadata: { promptTokenCount: 200_000, candidatesTokenCount: 50_000, cachedContentTokenCount: 100_000 },
    });
    const line2 = JSON.stringify({
      stepIdx: 2,
      model: "claude-sonnet-4",
      messages: [{ role: "user", content: "DO NOT LEAK 198.51.100.99" }],
      usage: { input_tokens: 100_000, output_tokens: 20_000 },
    });
    fs.writeFileSync(transcriptFile, `${line1}\n${line2}\n`, "utf8");

    const r1 = meterTranscriptIncremental({ transcriptPath: transcriptFile, stateDir });
    assert.equal(r1.totalSteps, 2);
    assert.equal(r1.totalTokens, 470_000);
    assert.equal(r1.buckets.length, 4);
    const jsonOut = JSON.stringify(r1);
    assert.equal(jsonOut.includes("SUPER SECRET"), false);
    assert.equal(jsonOut.includes("alice@example.com"), false);
    assert.equal(jsonOut.includes("198.51.100.99"), false);
    assert.equal(jsonOut.includes("transcript.jsonl"), false);

    // Second scan with no new lines -> 0 deltas
    assert.equal(meterTranscriptIncremental({ transcriptPath: transcriptFile, stateDir }).totalSteps, 0);

    // Partial incomplete line -> cursor does NOT advance past newline
    fs.appendFileSync(transcriptFile, '{"stepIdx":3,"model":"claude-sonnet-4","usage":{"input_tokens":50000', "utf8");
    assert.equal(meterTranscriptIncremental({ transcriptPath: transcriptFile, stateDir }).totalSteps, 0);

    // Complete line -> metered cleanly ONCE
    fs.appendFileSync(transcriptFile, ',"output_tokens":10000}}\n', "utf8");
    const r4 = meterTranscriptIncremental({ transcriptPath: transcriptFile, stateDir });
    assert.equal(r4.totalSteps, 1);
    assert.equal(r4.totalTokens, 60_000);

    // Non-regular directory path is refused fail-closed
    assert.throws(() => meterTranscriptIncremental({ transcriptPath: tmpDir, stateDir }), /non-regular/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Native hooks honor ProtoJSON (/fc without metadata, Stop decision=allow), 0-network PreToolUse, hard timeout, and personal_bypass", async () => {
  assert.deepEqual(defaultPassThroughOutput("PreToolUse"), { decision: "allow" });
  assert.deepEqual(defaultPassThroughOutput("Stop"), { decision: "allow" });
  assert.deepEqual(defaultPassThroughOutput("PreInvocation"), {});
  assert.deepEqual(defaultPassThroughOutput("SessionStart"), {});

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-hook-"));
  const stateDir = path.join(tmpDir, "state");
  const transcriptFile = path.join(tmpDir, "personal-transcript.jsonl");
  const salt = "e".repeat(64);
  const familyEmail = "family-seat@gmail.com";
  const personalEmail = "my-personal@gmail.com";
  let activeLsEmail = familyEmail;
  let lsHits = 0;

  const mockLs = await startMockLoopbackLs({
    getEmail: () => activeLsEmail,
    onRequest: () => { lsHits += 1; },
    statusBuckets: [
      {
        modelOrAlias: { model: "claude-sonnet-4" },
        quotaInfo: { remainingFraction: 0.8, resetAtMs: Date.now() + 3_600_000 },
      },
    ],
    summaryBuckets: [],
  });

  const slowLs = await startMockLoopbackLs({
    getEmail: () => familyEmail,
    delayMs: 4000,
    statusBuckets: [],
    summaryBuckets: [],
  });

  try {
    // 1. Unbound plugin -> explicit decision=allow for PreToolUse & Stop
    assert.deepEqual(await handleHookEvent({ eventName: "PreToolUse", stateDir }), { decision: "allow" });
    assert.deepEqual(await handleHookEvent({ eventName: "Stop", stateDir }), { decision: "allow" });

    // 2. Seed local state with 3p-5h hard-locked, gemini-5h unlocked
    const store = new PluginStateStore(stateDir);
    const { privateKeyPem } = generateEd25519Keypair();
    store.savePrivateKeyPem(privateKeyPem);
    store.saveConfig({
      hub_url: "https://agy.submate.space",
      tenant_id: "standalone",
      car_id: "car-hook-test",
      seat_number: 1,
      seat_label: "1号席",
      seat_epoch: 1,
      device_id: "dev-hook-01",
      account_blind_id: computeAccountBlindId(salt, familyEmail),
      car_blind_salt: salt,
      privacy_mode: "zero_pii",
      access_policy: "authorized",
      lifecycle_state: "active",
      last_budgets: [
        { bucket_id: "3p-5h", hard_locked: true, used_estimated_ppm: 350_000, effective_ceiling_ppm: 350_000 },
        { bucket_id: "gemini-5h", hard_locked: false, used_estimated_ppm: 50_000, effective_ceiling_ppm: 350_000 },
      ],
    });

    // Model-aware PreInvocation: claude (3p-5h locked) -> terminate; gemini -> allow!
    const preInv3p = await handleHookEvent({
      eventName: "PreInvocation",
      input: { invocationNum: 0, modelName: "claude-sonnet-4", lastUserInput: "write code" },
      stateDir,
      lsConnection: { baseUrl: mockLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
    });
    assert.equal(preInv3p.terminationBehavior, "terminate");
    assert.match(preInv3p.injectSteps[0].errorMessage.userMessage, /3p-5h/);

    const preInvGem = await handleHookEvent({
      eventName: "PreInvocation",
      input: { invocationNum: 0, modelName: "gemini-2.5-pro", lastUserInput: "write code" },
      stateDir,
      lsConnection: { baseUrl: mockLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
    });
    assert.deepEqual(preInvGem, {});

    // P0-2: Hot-path PreToolUse makes ZERO network calls (0 LS requests, 0 Hub requests!)
    const hitsBeforePreTool = lsHits;
    const preTool3p = await handleHookEvent({
      eventName: "PreToolUse",
      input: { modelName: "claude-sonnet-4", toolCall: { name: "run_command" } },
      stateDir,
      lsConnection: { baseUrl: mockLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
    });
    assert.equal(preTool3p.decision, "deny");
    assert.match(preTool3p.reason, /3p-5h/);
    assert.equal(lsHits, hitsBeforePreTool, "PreToolUse hot path MUST NOT call language_server synchronously!");

    const preToolGem = await handleHookEvent({
      eventName: "PreToolUse",
      input: { modelName: "gemini-2.5-pro", toolCall: { name: "run_command" } },
      stateDir,
      lsConnection: { baseUrl: mockLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
    });
    assert.deepEqual(preToolGem, { decision: "allow" });
    assert.equal(lsHits, hitsBeforePreTool);

    // P0-1: Zero-token `/fc status` & `/fc help` MUST use errorMessage (ZERO systemMessage.metadata!)
    for (const cmd of ["/fc status", "/fc help"]) {
      const fcRes = await handleHookEvent({
        eventName: "PreInvocation",
        input: { invocationNum: 0, lastUserInput: cmd },
        stateDir,
        lsConnection: { baseUrl: mockLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
      });
      assert.equal(fcRes.terminationBehavior, "terminate");
      assert.equal(JSON.stringify(fcRes).includes("metadata"), false);
      assert.equal(Boolean(fcRes.injectSteps[0].errorMessage?.userMessage), true);
    }

    // P0-2: Slow/blackholed LS + slow Hub MUST finish well under 3s and return explicit Stop decision=allow!
    const t0 = Date.now();
    const slowStop = await handleHookEvent({
      eventName: "Stop",
      input: { modelName: "claude-sonnet-4" },
      stateDir,
      lsConnection: { baseUrl: slowLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
      lsTimeoutMs: 200,
      hubTimeoutMs: 250,
      hookBudgetMs: 800,
      fetchImpl: async () => new Promise(() => {}), // hangs forever unless aborted/raced!
    });
    const elapsed = Date.now() - t0;
    assert.deepEqual(slowStop, { decision: "allow" });
    assert.ok(elapsed < 1500, `Expected slow Stop hook to stay well under deadline, took ${elapsed}ms`);

    // 3. Switch seat to L1 restricted -> real subprocess `PreToolUse` denies with exit 0!
    store.saveConfig({
      ...store.loadConfig(),
      access_policy: "restricted",
      lifecycle_state: "restricted",
    });
    const denyOut = await runHookSubprocess(
      "PreToolUse",
      { hookEventName: "PreToolUse", toolCall: { name: "run_command" } },
      { ...process.env, SUBMATE_AGY_STATE_DIR: stateDir },
    );
    const denyJson = JSON.parse(denyOut);
    assert.equal(denyJson.decision, "deny");
    assert.match(denyJson.reason, /L1 软停权/);

    // 4. Switch LS active account to PERSONAL email -> PreInvocation detects & caches blind hash -> PreToolUse & Stop allow with 0 Hub bytes!
    activeLsEmail = personalEmail;
    fs.writeFileSync(
      transcriptFile,
      `${JSON.stringify({ model: "claude-sonnet-4", usage: { input_tokens: 900_000, output_tokens: 100_000 } })}\n`,
      "utf8",
    );

    const preInvPersonal = await runHookSubprocess(
      "PreInvocation",
      { hookEventName: "PreInvocation", invocationNum: 0, lastUserInput: "hello" },
      {
        ...process.env,
        SUBMATE_AGY_STATE_DIR: stateDir,
        SUBMATE_AGY_LS_URL: mockLs.baseUrl,
        SUBMATE_AGY_LS_CSRF_TOKEN: "test-csrf-token-local-only",
      },
    );
    assert.deepEqual(JSON.parse(preInvPersonal), {});

    // PreToolUse reads cached personal blind identity with ZERO network calls & allows!
    const hitsBeforePersonalTool = lsHits;
    const allowOut = await runHookSubprocess(
      "PreToolUse",
      { hookEventName: "PreToolUse", toolCall: { name: "run_command" } },
      {
        ...process.env,
        SUBMATE_AGY_STATE_DIR: stateDir,
        SUBMATE_AGY_LS_URL: mockLs.baseUrl,
        SUBMATE_AGY_LS_CSRF_TOKEN: "test-csrf-token-local-only",
      },
    );
    assert.deepEqual(JSON.parse(allowOut), { decision: "allow" });
    assert.equal(lsHits, hitsBeforePersonalTool);

    let hubNetworkCalls = 0;
    const stopRes = await handleHookEvent({
      eventName: "Stop",
      input: { transcriptPath: transcriptFile, modelName: "claude-sonnet-4" },
      stateDir,
      lsConnection: { baseUrl: mockLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
      fetchImpl: async (url, init) => {
        if (String(url).startsWith(mockLs.baseUrl)) {
          return fetch(url, init);
        }
        hubNetworkCalls += 1;
        throw new Error("Hub MUST NOT be contacted during personal_bypass!");
      },
    });
    assert.deepEqual(stopRes, { decision: "allow" });
    assert.equal(hubNetworkCalls, 0);
    assert.equal(fs.existsSync(path.join(stateDir, "meter-cursors.json")), false);

    // 5. P1-2 regression: ALL malformed/missing/out-of-range `/fc borrow` commands terminate at 0-Token (never leak to LLM!)
    activeLsEmail = familyEmail;
    for (const badBorrow of ["/fc borrow", "/fc borrow 3p-5h", "/fc borrow 3p-5h 0", "/fc borrow 3p-5h 60", "/fc borrow bad-bucket 10"]) {
      let leakCalls = 0;
      const out = await handleHookEvent({
        eventName: "PreInvocation",
        input: { invocationNum: 0, lastUserInput: badBorrow },
        stateDir,
        lsConnection: { baseUrl: mockLs.baseUrl, csrfToken: "test-csrf-token-local-only" },
        fetchImpl: async (url, init) => {
          if (String(url).startsWith(mockLs.baseUrl)) return fetch(url, init);
          leakCalls += 1;
          throw new Error("Invalid /fc borrow must fail locally before Hub!");
        },
      });
      assert.equal(out.terminationBehavior, "terminate", `Expected 0-token terminate for: ${badBorrow}`);
      assert.equal(typeof out.injectSteps?.[0]?.errorMessage?.userMessage, "string");
      assert.equal(out.injectSteps?.[0]?.systemMessage, undefined);
      assert.equal(leakCalls, 0);
    }
  } finally {
    await mockLs.close();
    await slowLs.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
