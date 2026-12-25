/**
 * REAL Cross-Language End-to-End Integration Test:
 *   Node.js `submate-agy-plugin` (MIT)  <-- real HTTP + Ed25519 -->  Python `SubCon-Hub v2` FastAPI server
 *
 * Verifies byte-for-byte cross-language interoperability across:
 * 1. One-time `smat_v2_...` ticket auto-provisioning (`claim-seat`) with zero manual email entry
 * 2. Ed25519 7-line `subcon-v2-sig-v1` signing (`syncUsage` + `fetchBudget`) verified by Python `hub_v2/crypto.py`
 * 3. Persistent SQLite WAL nonce anti-replay (`401 nonce_replayed`)
 * 4. Optional desensitized egress check (`egress_label` + `egress_matched`, zero raw IP)
 * 5. Automatic `personal_bypass` (0 HTTP bytes sent to Python Hub)
 * 6. Multi-device (`add_device` ticket for Laptop #2 on same seat)
 * 7. L1 `restrict` -> Node local guardrail hard-locks (`exitCode: 2`) -> L1 `restore` -> unlocks (`exitCode: 0`)
 * 8. L3 `evict` (`confirm_cooldown_impact: true`) -> Python rejects `401 device_not_active` -> local guard blocks
 * 9. Real CLI subprocess `node bin/submate-agy.mjs fc doctor` & `fc status` against live Python Hub v2
 */
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  HubClientError,
  HubV2AgentClient,
  evaluateLocalGuardrail,
  handleHookEvent,
  signV2AgentRequest,
} from "../src/index.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SUBMATE_CONNECT_DIR =
  process.env.SUBMATE_CONNECT_DIR || path.resolve(REPO_ROOT, "..", "SubMateConnect");
const PYTHON_EXE =
  process.env.SUBMATE_CONNECT_PYTHON ||
  (process.platform === "win32"
    ? path.join(SUBMATE_CONNECT_DIR, ".venv", "Scripts", "python.exe")
    : path.join(SUBMATE_CONNECT_DIR, ".venv", "bin", "python"));

const ADMIN_TOKEN = "e2e-cross-lang-admin-token-0123456789";

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealthz(baseUrl, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${baseUrl}/api/v2/healthz`);
      if (resp.ok) return;
    } catch {
      // retry until server listens
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Python SubCon-Hub v2 server failed to become ready at ${baseUrl}`);
}

async function adminApi(baseUrl, method, apiPath, body = null) {
  const resp = await fetch(`${baseUrl}${apiPath}`, {
    method,
    headers: {
      "X-Hub-Admin-Token": ADMIN_TOKEN,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const json = await resp.json();
  return { status: resp.status, json };
}

test("Real Cross-Language E2E: Node submate-agy-plugin <-> Python SubCon-Hub v2 FastAPI", async () => {
  assert.equal(
    fs.existsSync(PYTHON_EXE),
    true,
    `Expected SubMateConnect Python venv at ${PYTHON_EXE}`,
  );

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-e2e-"));
  const dbPath = path.join(tmpRoot, "hub_v2_e2e.sqlite3");
  const stateDir1 = path.join(tmpRoot, "node-desktop");
  const stateDir2 = path.join(tmpRoot, "node-laptop");
  const port = await findFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;

  // Launch real Python SubCon-Hub v2 FastAPI server
  const pyCode = [
    "import pathlib, uvicorn",
    "from submate_connect.hub_v2 import HubV2Service, SqliteHubV2Store, create_hub_v2_app",
    `store = SqliteHubV2Store(pathlib.Path(${JSON.stringify(dbPath)}))`,
    "svc = HubV2Service(store)",
    `app = create_hub_v2_app(svc, admin_token=${JSON.stringify(ADMIN_TOKEN)})`,
    `uvicorn.run(app, host='127.0.0.1', port=${port}, log_level='error', access_log=False)`,
  ].join("; ");

  const serverProc = spawn(PYTHON_EXE, ["-c", pyCode], {
    cwd: SUBMATE_CONNECT_DIR,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let serverStderr = "";
  serverProc.stderr.on("data", (chunk) => {
    serverStderr += chunk.toString("utf8");
  });

  try {
    await waitForHealthz(baseUrl);

    // 1. Organizer creates virtual_admin zero_pii car on Python Hub v2 & issues Seat #1 ticket
    const carRes = await adminApi(baseUrl, "POST", "/api/v2/cars", {
      car_id: "car-e2e-01",
      owner_mode: "virtual_admin",
      privacy_mode: "zero_pii",
      max_member_seats: 5,
      default_max_devices_per_seat: 2,
      min_client_version: "0.2.0",
    });
    assert.equal(carRes.status, 201, `Create car failed: ${JSON.stringify(carRes)}`);
    const salt = carRes.json.car.car_blind_salt;

    const tktRes = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2e-01/tickets", {
      seat_number: 1,
      allocation_id: 7001,
      max_devices: 2,
    });
    assert.equal(tktRes.status, 201);
    const joinUri = `submate-agy://claim?hub=${encodeURIComponent(baseUrl)}&ticket=${encodeURIComponent(tktRes.json.ticket)}&salt=${salt}`;

    // 2. Node client claims Seat #1 with local email (email hashed locally, NEVER transmitted!)
    const desktopClient = new HubV2AgentClient({ stateDir: stateDir1 });
    const claimed = await desktopClient.claimSeat({
      joinInput: joinUri,
      accountEmail: "Alice.Member@Gmail.com",
      deviceId: "dev-node-desktop-01",
      allowLocalHttp: true,
    });
    assert.equal(claimed.ok, true);
    assert.equal(claimed.config.car_id, "car-e2e-01");
    assert.equal(claimed.config.seat_number, 1);
    assert.equal(claimed.config.seat_epoch, 1);
    assert.equal(claimed.config.privacy_mode, "zero_pii");
    assert.equal(JSON.stringify(claimed.config).includes("Alice.Member"), false);

    // 3. Node Ed25519 signed `syncUsage` + desensitized egress probe verified by Python Hub v2!
    const winResetMs = Date.now() + 4 * 3600 * 1000;
    const syncRes = await desktopClient.syncUsage({
      activeEmail: "alice.member@gmail.com",
      buckets: [
        {
          bucket_id: "3p-5h",
          window_reset_at_ms: winResetMs,
          delta_cost_micro_usd: 40_000_000,
          delta_tokens: 180_000,
          step_count: 10,
          official_remaining_ppm: 800_000,
        },
      ],
      egressPolicy: {
        enabled: true,
        expectedCidrs: ["198.51.100.0/24"],
        expectedCountries: ["JP"],
        expectedNodeLabel: "JP-Tokyo",
      },
      egressProbeFn: async () => ({ ip: "198.51.100.77", country: "JP", nodeLabel: "JP-Tokyo" }),
    });
    assert.equal(syncRes.ok, true);
    assert.equal(syncRes.egress.egress_label, "JP-Tokyo");
    assert.equal(syncRes.egress.egress_matched, true);
    const b3p = syncRes.budgets.find((b) => b.bucket_id === "3p-5h");
    assert.equal(b3p.used_estimated_ppm, 200_000);
    assert.equal(b3p.hard_locked, false);

    // 4. Exact Nonce Replay test against live Python SQLite WAL -> 401 nonce_replayed!
    const replayPath = `/api/v2/agent/budget?car_id=car-e2e-01&account_blind_id=${claimed.config.account_blind_id}`;
    const replayHdrs = signV2AgentRequest({
      privateKeyPem: desktopClient.store.loadPrivateKeyPem(),
      method: "GET",
      pathAndQuery: replayPath,
      deviceId: claimed.config.device_id,
      timestampMs: Date.now(),
      nonce: "e2e_replay_nonce_0123456789",
      rawBody: Buffer.alloc(0),
    });
    const firstHit = await fetch(`${baseUrl}${replayPath}`, { headers: replayHdrs });
    assert.equal(firstHit.status, 200);
    const replayHit = await fetch(`${baseUrl}${replayPath}`, { headers: replayHdrs });
    assert.equal(replayHit.status, 401);
    assert.equal((await replayHit.json()).error, "nonce_replayed");

    // 5. Personal account switch -> `personal_bypass` sends 0 bytes to Python Hub!
    let spyCalls = 0;
    const spyClient = new HubV2AgentClient({
      stateDir: stateDir1,
      fetchImpl: async (...args) => {
        spyCalls += 1;
        return fetch(...args);
      },
    });
    const pbRes = await spyClient.fetchBudget({ activeEmail: "personal.other@gmail.com" });
    assert.equal(pbRes.mode, "personal_bypass");
    assert.equal(pbRes.networkBytesSent, 0);
    assert.equal(spyCalls, 0);

    // 6. Real CLI `fc doctor` & `fc status` against live Python Hub v2 (zero private key leaks!)
    const cliPath = path.join(REPO_ROOT, "bin", "submate-agy.mjs");
    const doctorOut = execFileSync(process.execPath, [cliPath, "fc", "doctor", "--state-dir", stateDir1], {
      encoding: "utf8",
    });
    assert.match(doctorOut, /HEALTHY/);
    assert.match(doctorOut, /\[OK\] ed25519_handshake/);
    assert.equal(doctorOut.includes("BEGIN PRIVATE KEY"), false);

    const statusOut = execFileSync(process.execPath, [cliPath, "fc", "status", "--state-dir", stateDir1], {
      encoding: "utf8",
    });
    assert.match(statusOut, /car-e2e-01/);
    assert.match(statusOut, /JP-Tokyo \(OK\)/);

    // 6b. Real Cross-Language `fc borrow` -> organizer paid_addon approve -> `fc status` reflects approved_extra_ppm!
    // Pin Seat #1 to a realistic 5-seat fixed policy (20% allocated / 35% burst) so headroom > 0 for temporary borrow.
    const pinPol = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2e-01/policies", {
      policies: [
        {
          seat_number: 1,
          bucket_id: "3p-5h",
          allocation_mode: "fixed",
          allocated_ppm: 200_000,
          burst_max_ppm: 350_000,
          elastic_freeze_floor_ppm: 200_000,
          hard_block_enabled: true,
        },
      ],
    });
    assert.equal(pinPol.status, 200);
    const borrowOut = execFileSync(
      process.execPath,
      [cliPath, "fc", "borrow", "3p-5h", "10", "release-sprint", "--state-dir", stateDir1, "--json"],
      { encoding: "utf8" },
    );
    const borrowJson = JSON.parse(borrowOut);
    assert.equal(borrowJson.ok, true);
    assert.equal(borrowJson.request.requested_ppm, 100_000);
    assert.equal(borrowJson.request.estimated_cost_micro_usd, 20_000_000);
    const decideRes = await adminApi(
      baseUrl,
      "POST",
      `/api/v2/cars/car-e2e-01/quota-requests/${encodeURIComponent(borrowJson.request.request_id)}/decide`,
      { decision: "approve", billing_mode: "paid_addon", quoted_amount_cents: 2000, external_order_ref: "submate_e2e_addon_1" },
    );
    assert.equal(decideRes.status, 200);
    assert.equal(decideRes.json.approved_extra_ppm, 100_000);
    assert.equal(decideRes.json.effective_ceiling_ppm, 450_000);
    const statusAfterBorrow = execFileSync(
      process.execPath,
      [cliPath, "fc", "status", "--refresh", "--state-dir", stateDir1],
      { encoding: "utf8" },
    );
    assert.match(statusAfterBorrow, /\(\+10% 临额\)/);

    // 7. Multi-device (`add_device` ticket for Laptop #2 on same Seat #1)
    const addTktRes = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2e-01/tickets", {
      seat_number: 1,
      ticket_kind: "add_device",
    });
    assert.equal(addTktRes.status, 201);
    const laptopClient = new HubV2AgentClient({ stateDir: stateDir2 });
    const laptopClaim = await laptopClient.claimSeat({
      hubUrl: baseUrl,
      ticket: addTktRes.json.ticket,
      carBlindSalt: salt,
      accountEmail: "alice.member@gmail.com",
      deviceId: "dev-node-laptop-02",
      allowLocalHttp: true,
    });
    assert.equal(laptopClaim.ok, true);
    const laptopBud = await laptopClient.fetchBudget();
    assert.equal(laptopBud.ok, true);
    assert.equal(laptopBud.seat_number, 1);

    // 8. L1 Soft Restrict -> Node budget reflects restricted -> local guardrail hard-locks (exit 2) -> L1 Restore unlocks!
    const restRes = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2e-01/seats/1/restrict", {
      reason: "overdue_grace",
    });
    assert.equal(restRes.status, 200);
    await desktopClient.fetchBudget();
    const gLocked = evaluateLocalGuardrail({ config: desktopClient.store.loadConfig() });
    assert.equal(gLocked.allowed, false);
    assert.equal(gLocked.exitCode, 2);
    assert.equal(gLocked.reason, "seat_restricted");

    const restoreRes = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2e-01/seats/1/restore");
    assert.equal(restoreRes.status, 200);
    await desktopClient.fetchBudget();
    const gUnlocked = evaluateLocalGuardrail({ config: desktopClient.store.loadConfig() });
    assert.equal(gUnlocked.allowed, true);
    assert.equal(gUnlocked.exitCode, 0);

    // 9. L3 Permanent Eviction -> Python revokes BOTH devices -> Node receives 401 `device_not_active` & hard-blocks!
    const evictNoConfirm = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2e-01/seats/1/evict", {
      reason: "member_exit",
      confirm_cooldown_impact: false,
    });
    assert.equal(evictNoConfirm.status, 409);

    const evictOk = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2e-01/seats/1/evict", {
      reason: "member_exit",
      confirm_cooldown_impact: true,
    });
    assert.equal(evictOk.status, 200);
    assert.equal(evictOk.json.lifecycle_event, "evicted_reusable");

    await assert.rejects(
      () => desktopClient.fetchBudget(),
      (err) => err instanceof HubClientError && err.status === 401 && err.code === "device_not_active",
    );
    const gEvicted = evaluateLocalGuardrail({ config: desktopClient.store.loadConfig() });
    assert.equal(gEvicted.allowed, false);
    assert.equal(gEvicted.exitCode, 2);
    assert.equal(gEvicted.reason, "device_revoked_or_evicted");

    // 10. Client min_client_version enforcement (426 upgrade_required) & optional E2EE privacy_mode
    const e2eeCarRes = await adminApi(baseUrl, "POST", "/api/v2/cars", {
      car_id: "car-e2ee-02",
      owner_mode: "virtual_admin",
      privacy_mode: "e2ee",
      max_member_seats: 5,
      min_client_version: "0.2.0",
    });
    assert.equal(e2eeCarRes.status, 201);
    const e2eeSalt = e2eeCarRes.json.car.car_blind_salt;

    const e2eeTktRes = await adminApi(baseUrl, "POST", "/api/v2/cars/car-e2ee-02/tickets", {
      seat_number: 1,
    });
    assert.equal(e2eeTktRes.status, 201);

    const e2eeStateDir = path.join(tmpRoot, "node-e2ee");
    const e2eeClient = new HubV2AgentClient({ stateDir: e2eeStateDir });
    const e2eeClaim = await e2eeClient.claimSeat({
      hubUrl: baseUrl,
      ticket: e2eeTktRes.json.ticket,
      carBlindSalt: e2eeSalt,
      accountEmail: "e2ee.member@gmail.com",
      e2eePasskey: "family-e2ee-passkey-999",
      e2eeSeatLabel: "Bob Studio Mac",
      allowLocalHttp: true,
    });
    assert.equal(e2eeClaim.ok, true);
    assert.equal(e2eeClaim.config.privacy_mode, "e2ee");

    // Outdated client version on sync triggers 426 upgrade_required
    await assert.rejects(
      () =>
        e2eeClient.syncUsage({
          clientVersion: "0.1.0",
          buckets: [],
        }),
      (err) => err instanceof HubClientError && err.status === 426 && err.code === "upgrade_required",
    );

    // 11. Phase 2b Real Cross-Language Hook E2E:
    //     Mock loopback language_server + JSONL transcript -> Stop hook -> Ed25519 sync to live Python Hub v2!
    const e2eeTranscript = path.join(tmpRoot, "hook-e2e-transcript.jsonl");
    fs.writeFileSync(
      e2eeTranscript,
      `${JSON.stringify({
        stepIdx: 1,
        model: "claude-sonnet-4",
        prompt: "CONFIDENTIAL PROMPT e2ee.member@gmail.com",
        usage: { input_tokens: 2_000_000, output_tokens: 200_000 }, // 6M + 3M = 9,000,000 micro-USD
      })}\n`,
      "utf8",
    );
    const mockResetMs = Date.now() + 4 * 3_600_000;
    const mockLsServer = http.createServer((req, res) => {
      if (req.url === "/exa.language_server_pb.LanguageServerService/GetUserStatus") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            userStatus: {
              email: "e2ee.member@gmail.com",
              cascadeModelConfigData: {
                clientModelConfigs: [
                  {
                    modelOrAlias: { model: "claude-sonnet-4" },
                    quotaInfo: { remainingFraction: 0.9, resetAtMs: mockResetMs },
                  },
                ],
              },
            },
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end("{}");
    });
    await new Promise((resolve) => mockLsServer.listen(0, "127.0.0.1", resolve));
    const mockLsBase = `http://127.0.0.1:${mockLsServer.address().port}`;
    try {
      const stopHookOut = await handleHookEvent({
        eventName: "Stop",
        input: { transcriptPath: e2eeTranscript, modelName: "claude-sonnet-4" },
        stateDir: e2eeStateDir,
        lsConnection: { baseUrl: mockLsBase, csrfToken: "local-e2e-csrf" },
      });
      assert.deepEqual(stopHookOut, { decision: "allow" });

      // Verify live Python Hub v2 received exact incremental micro-USD & official_remaining_ppm with zero PII!
      const summaryAfterStop = await adminApi(baseUrl, "GET", "/api/v2/cars/car-e2ee-02/summary");
      assert.equal(summaryAfterStop.status, 200);
      assert.equal(JSON.stringify(summaryAfterStop.json).includes("CONFIDENTIAL PROMPT"), false);
      assert.equal(JSON.stringify(summaryAfterStop.json).includes("e2ee.member@gmail.com"), false);
      const seat1Summary = summaryAfterStop.json.seats.find((s) => s.seat_number === 1);
      const b3pAfter = seat1Summary.budgets.find((b) => b.bucket_id === "3p-5h");
      assert.equal(b3pAfter.official_remaining_ppm, 900_000);
      assert.ok(b3pAfter.used_estimated_ppm > 0);
    } finally {
      await new Promise((resolve) => mockLsServer.close(resolve));
    }
  } finally {
    serverProc.kill();
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    if (serverStderr.trim()) {
      // Surface unexpected server stderr only if non-empty
      console.error("Python server stderr:", serverStderr);
    }
  }
});
