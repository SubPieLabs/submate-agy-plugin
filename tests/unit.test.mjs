/**
 * Pure Node.js (>=22.5) unit tests for `submate-agy-plugin`.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { buildDeterministicRelease } from "../scripts/build-release.mjs";
import {
  HubClientError,
  HubV2AgentClient,
  MAX_HUB_RESPONSE_BYTES,
  OutboundPrivacyError,
  PluginStateStore,
  assertSafeEgressProbeUrl,
  assertSafeOutboundPayload,
  buildCanonicalV2SignatureBytes,
  computeAccountBlindId,
  containsRawIp,
  decryptE2eeBlob,
  defaultHttpsEgressProbe,
  deriveE2eeKeyFromPasskey,
  encryptE2eeBlob,
  evaluateAccountContext,
  evaluateDesensitizedEgress,
  evaluateLocalGuardrail,
  formatBorrowReceipt,
  formatFcStatus,
  formatMicroUsd,
  generateEd25519Keypair,
  ipMatchesCidr,
  isPrivateOrMetadataIp,
  parseBorrowPercentToPpm,
  parseJoinInput,
  serializeAndAuditOutboundJson,
  sha256Hex,
  signV2AgentRequest,
  validateHubUrl,
} from "../src/index.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("Ed25519 canonical signing, blind ID derivation, join URI parsing, and optional E2EE roundtrip", () => {
  const { publicKeySpkiB64, privateKeyPem } = generateEd25519Keypair();
  assert.equal(Buffer.from(publicKeySpkiB64, "base64").length, 44);

  const rawBody = Buffer.from('{"car_id":"car-1"}', "utf8");
  const hdrs = signV2AgentRequest({
    privateKeyPem,
    method: "POST",
    pathAndQuery: "/api/v2/agent/usage/sync",
    deviceId: "dev-unit-01",
    timestampMs: 1_700_000_000_000,
    nonce: "nonce_unit_test_0123456789",
    rawBody,
  });

  const canonical = buildCanonicalV2SignatureBytes({
    method: "POST",
    pathAndQuery: "/api/v2/agent/usage/sync",
    deviceId: "dev-unit-01",
    timestampMs: "1700000000000",
    nonce: "nonce_unit_test_0123456789",
    bodySha256Hex: sha256Hex(rawBody),
  });
  const pubObj = crypto.createPublicKey({
    key: Buffer.from(publicKeySpkiB64, "base64"),
    type: "spki",
    format: "der",
  });
  assert.equal(
    crypto.verify(null, canonical, pubObj, Buffer.from(hdrs["X-SubCon-Signature"], "base64")),
    true,
  );

  // Local blind ID is case-insensitive on email and deterministic
  const salt = "a".repeat(64);
  const b1 = computeAccountBlindId(salt, "Alice@Example.com");
  const b2 = computeAccountBlindId(salt, "  alice@example.com ");
  assert.equal(b1, b2);
  assert.equal(b1.length, 64);

  // Join URI parser
  const tkt = `smat_v2_${"X".repeat(32)}`;
  const parsed = parseJoinInput(`submate-agy://claim?hub=https://agy.submate.space&ticket=${tkt}&salt=${salt}&tenant=t1`);
  assert.equal(parsed.hubUrl, "https://agy.submate.space");
  assert.equal(parsed.ticket, tkt);
  assert.equal(parsed.salt, salt);
  assert.equal(parsed.tenantId, "t1");

  // Optional E2EE roundtrip
  const key = deriveE2eeKeyFromPasskey("family-secret-passkey-123", salt);
  const blob = encryptE2eeBlob("Alice Workstation", key);
  assert.equal(decryptE2eeBlob(blob, key), "Alice Workstation");
});

test("Outbound Privacy Auditor fails closed on PII keys, emails, raw IPs, secrets, and non-HTTPS remote URLs", () => {
  assert.throws(() => assertSafeOutboundPayload({ email: "user@gmail.com" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ note: "contact alice@gmail.com" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "203.0.113.42" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "2001:db8:85a3:0:0:8a2e:370:7334" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "2001:db8::1" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "fe80::1" }), OutboundPrivacyError);
  // P0-1 regression: glued/CIDR/prefixed IPv6 & non-PKCS8 private key headers MUST fail closed
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "node=2001:db8::1" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "2001:db8::1/64" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "region:fe80::1" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "fe80::1.hk" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "hk_203.0.113.5" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ "198.51.100.10": true }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ note: "vless://uuid@example.com:443" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ note: "tskey-auth-k1234567890abcdef" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ note: "sac_abcdef1234567890" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ note: "smat%5Fv2%5F1234567890abcdef12345678" }), OutboundPrivacyError);
  assert.throws(
    () =>
      serializeAndAuditOutboundJson({
        safe: "ok",
        toJSON() {
          return { egress_label: "hk_198.51.100.99" };
        },
      }),
    OutboundPrivacyError,
  );
  assert.equal(containsRawIp("hk_203.0.113.5"), true);
  assert.equal(containsRawIp("fe80::1.hk"), true);
  assert.equal(isPrivateOrMetadataIp("198.18.0.1"), true);
  assert.equal(isPrivateOrMetadataIp("64:ff9b::169.254.169.254"), true);
  assert.equal(isPrivateOrMetadataIp("2002:c000:0201::1"), true);
  assert.equal(
    evaluateAccountContext({ config: { account_blind_id: "b".repeat(64) }, failClosedOnMissingIdentity: true }).mode,
    "unknown_bypass",
  );
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "edge2001:db8::1" }), OutboundPrivacyError);
  assert.throws(
    () => assertSafeOutboundPayload({ egress_label: "edge2001:0db8:85a3:0000:0000:8a2e:0370:7334" }),
    OutboundPrivacyError,
  );
  assert.throws(() => assertSafeOutboundPayload({ egress_label: "[::ffff:192.0.2.1]:443" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ prompt: "hello" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ cookies: "sid=123" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ vscdb_path: "/tmp/state.vscdb" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ data: "-----BEGIN PRIVATE KEY-----" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ data: "-----BEGIN OPENSSH PRIVATE KEY-----" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ data: "-----BEGIN ENCRYPTED PRIVATE KEY-----" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ data: "scp_abcdefghijklmnopqrstuvwxyz0123456789" }), OutboundPrivacyError);
  assert.throws(() => assertSafeOutboundPayload({ ticket: `smat_v2_${"a".repeat(32)}` }), OutboundPrivacyError);

  // Safe payload (including benign colons & timestamps) passes without false positives
  assert.doesNotThrow(() =>
    assertSafeOutboundPayload({
      car_id: "car-1",
      account_blind_id: "b".repeat(64),
      egress_label: "region:JP",
      egress_matched: true,
      note: "window 12:34:56 at 2026-12-25T12:34:56Z JP-Tokyo",
      buckets: [{ bucket_id: "3p-5h", delta_cost_micro_usd: 1000 }],
    }),
  );

  // Remote HTTP rejected; loopback allowed only when explicitly enabled
  assert.throws(() => validateHubUrl("http://agy.submate.space"), OutboundPrivacyError);
  assert.equal(validateHubUrl("https://agy.submate.space/"), "https://agy.submate.space");
  assert.equal(validateHubUrl("http://127.0.0.1:18600", { allowLocalHttp: true }), "http://127.0.0.1:18600");
});

test("Automatic personal_bypass sends 0 bytes to Hub and unlocks local guardrail even when family seat is restricted", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-pb-"));
  try {
    const store = new PluginStateStore(tmpDir);
    const { privateKeyPem } = generateEd25519Keypair();
    const salt = "c".repeat(64);
    const familyBlind = computeAccountBlindId(salt, "family-seat@gmail.com");

    store.savePrivateKeyPem(privateKeyPem);
    store.saveConfig({
      hub_url: "https://agy.submate.space",
      tenant_id: "standalone",
      car_id: "car-pb",
      seat_number: 1,
      seat_label: "1号席",
      seat_epoch: 1,
      device_id: "dev-pb-1",
      account_blind_id: familyBlind,
      car_blind_salt: salt,
      privacy_mode: "zero_pii",
      access_policy: "restricted",
      lifecycle_state: "restricted",
      last_budgets: [{ bucket_id: "3p-5h", hard_locked: true, used_estimated_ppm: 0, effective_ceiling_ppm: 0 }],
    });

    let fetchCalls = 0;
    const client = new HubV2AgentClient({
      stateDir: tmpDir,
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error("Network must NEVER be called during personal_bypass!");
      },
    });

    // Personal email triggers personal_bypass -> 0 bytes sent!
    const syncRes = await client.syncUsage({ activeEmail: "my-personal@gmail.com", buckets: [] });
    const budRes = await client.fetchBudget({ activeEmail: "my-personal@gmail.com" });
    assert.equal(syncRes.mode, "personal_bypass");
    assert.equal(syncRes.networkBytesSent, 0);
    assert.equal(budRes.mode, "personal_bypass");
    assert.equal(budRes.networkBytesSent, 0);
    assert.equal(fetchCalls, 0);

    // Local guardrail unlocks for personal account, blocks for restricted family account!
    const cfg = store.loadConfig();
    const guardPersonal = evaluateLocalGuardrail({ config: cfg, activeEmail: "my-personal@gmail.com" });
    assert.equal(guardPersonal.allowed, true);
    assert.equal(guardPersonal.exitCode, 0);
    assert.equal(guardPersonal.mode, "personal_bypass");

    const guardFamily = evaluateLocalGuardrail({ config: cfg, activeEmail: "family-seat@gmail.com" });
    assert.equal(guardFamily.allowed, false);
    assert.equal(guardFamily.exitCode, 2);
    assert.equal(guardFamily.reason, "seat_restricted");

    // /fc status reflects personal_bypass cleanly without leaking email or private key
    const fcText = formatFcStatus({ config: cfg, activeEmail: "my-personal@gmail.com" });
    assert.match(fcText, /personal_bypass/);
    assert.equal(fcText.includes("my-personal@gmail.com"), false);
    assert.equal(fcText.includes("BEGIN PRIVATE KEY"), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Desensitized egress probe matches CIDR locally and strips raw IP before outbound audit", async () => {
  assert.equal(ipMatchesCidr("198.51.100.42", "198.51.100.0/24"), true);
  assert.equal(ipMatchesCidr("203.0.113.9", "198.51.100.0/24"), false);

  const okRes = await evaluateDesensitizedEgress({
    egressPolicy: {
      enabled: true,
      expectedCidrs: ["198.51.100.0/24"],
      expectedCountries: ["JP"],
      expectedNodeLabel: "JP-Tokyo",
    },
    probeFn: async () => ({ ip: "198.51.100.42", country: "JP", nodeLabel: "JP-Tokyo" }),
  });
  assert.equal(okRes.enabled, true);
  assert.equal(okRes.egress_matched, true);
  assert.equal(okRes.egress_label, "JP-Tokyo");
  assert.equal(JSON.stringify(okRes).includes("198.51.100.42"), false);
  assert.doesNotThrow(() => assertSafeOutboundPayload(okRes));

  const badRes = await evaluateDesensitizedEgress({
    egressPolicy: { enabled: true, expectedCountries: ["JP"] },
    probeFn: async () => ({ ip: "203.0.113.9", country: "US", nodeLabel: "" }),
  });
  assert.equal(badRes.egress_matched, false);
  assert.equal(badRes.egress_label, "region:US");
  assert.equal(JSON.stringify(badRes).includes("203.0.113.9"), false);
  assert.doesNotThrow(() => assertSafeOutboundPayload(badRes));

  // P0-1 regression: raw IPv6 embedded in nodeLabel MUST be stripped & pass outbound auditor
  const gluedV6 = await evaluateDesensitizedEgress({
    egressPolicy: { enabled: true, expectedCidrs: ["2001:db8:abcd::/48"] },
    probeFn: async () => ({ ip: "2001:db8:abcd::42", country: "JP", nodeLabel: "edge=2001:db8::1" }),
  });
  assert.equal(gluedV6.egress_matched, true);
  assert.equal(gluedV6.egress_label.includes("2001:db8"), false);
  assert.doesNotThrow(() => assertSafeOutboundPayload(gluedV6));

  const prefixedV6 = await evaluateDesensitizedEgress({
    egressPolicy: { enabled: true, expectedCidrs: ["2001:db8:abcd::/48"] },
    probeFn: async () => ({ ip: "2001:db8:abce::42", country: "JP", nodeLabel: "region:fe80::1" }),
  });
  assert.equal(prefixedV6.egress_matched, false);
  assert.equal(prefixedV6.egress_label.includes("fe80::1"), false);
  assert.doesNotThrow(() => assertSafeOutboundPayload(prefixedV6));

  // P1-3 regression: 128-bit BigInt IPv6 CIDR matching & SSRF private/metadata IP block
  assert.equal(ipMatchesCidr("2001:db8:abcd::1", "2001:db8:abcd::/48"), true);
  assert.equal(ipMatchesCidr("2001:db8:abce::1", "2001:db8:abcd::/48"), false);
  assert.equal(ipMatchesCidr("::ffff:192.0.2.5", "::ffff:192.0.2.0/120"), true);
  assert.equal(isPrivateOrMetadataIp("169.254.169.254"), true);
  assert.equal(isPrivateOrMetadataIp("::ffff:169.254.169.254"), true);
  assert.equal(isPrivateOrMetadataIp("198.51.100.42"), false);

  for (const blockedUrl of [
    "https://169.254.169.254/latest/meta-data",
    "https://10.0.0.1/ip",
    "https://192.168.1.1/ip",
    "https://[fe80::1]/ip",
    "https://[fc00::1]/ip",
    "https://[::ffff:169.254.169.254]/ip",
    "https://metadata.google.internal/computeMetadata/v1/",
  ]) {
    await assert.rejects(() => assertSafeEgressProbeUrl(blockedUrl, { resolveDns: false }), OutboundPrivacyError);
  }
});

test("P0-2 & P1-3 regressions: full outbound query/header audit, Join URI validation, 256KB cap, and key permissions", async () => {
  const validTkt = `smat_v2_${"Y".repeat(32)}`;
  const validSalt = "d".repeat(64);

  // Join URI rejects malformed tenant & salt
  assert.throws(
    () => parseJoinInput(`submate-agy://claim?hub=https://agy.submate.space&ticket=${validTkt}&salt=${validSalt}&tenant=alice@evil.com`),
    /Invalid tenant_id/,
  );
  assert.throws(
    () => parseJoinInput(`submate-agy://claim?hub=https://agy.submate.space&ticket=${validTkt}&salt=short&tenant=t1`),
    /Invalid car_blind_salt/,
  );

  // Tampered config.json carrying PII/IP in query or headers MUST fail closed with 0 fetch calls
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-p02-"));
  try {
    const store = new PluginStateStore(tmpDir);
    const { privateKeyPem } = generateEd25519Keypair();
    store.savePrivateKeyPem(privateKeyPem);
    const baseCfg = {
      hub_url: "https://agy.submate.space",
      tenant_id: "standalone",
      car_id: "car-audit",
      seat_number: 1,
      seat_epoch: 1,
      device_id: "dev-audit-01",
      account_blind_id: "e".repeat(64),
      car_blind_salt: validSalt,
    };

    let calls = 0;
    const client = new HubV2AgentClient({
      stateDir: tmpDir,
      fetchImpl: async () => {
        calls += 1;
        return new Response("{}", { status: 200 });
      },
    });

    // fetchBudget blocks email in car_id & raw IP in tenant_id header
    store.saveConfig({ ...baseCfg, car_id: "alice@evil.com" });
    await assert.rejects(() => client.fetchBudget(), OutboundPrivacyError);
    store.saveConfig({ ...baseCfg, tenant_id: "203.0.113.9" });
    await assert.rejects(() => client.fetchBudget(), OutboundPrivacyError);

    // syncUsage blocks IP/email in tenant_id & device_id headers
    store.saveConfig({ ...baseCfg, tenant_id: "node=2001:db8::1" });
    await assert.rejects(() => client.syncUsage({ buckets: [] }), OutboundPrivacyError);
    store.saveConfig({ ...baseCfg, device_id: "alice@evil.com" });
    await assert.rejects(() => client.syncUsage({ buckets: [] }), OutboundPrivacyError);
    assert.equal(calls, 0);

    // 256KB response cap on Hub client & egress probe
    store.saveConfig(baseCfg);
    const hugeBody = "x".repeat(MAX_HUB_RESPONSE_BYTES + 1024);
    const oversizedClient = new HubV2AgentClient({
      stateDir: tmpDir,
      fetchImpl: async () => new Response(hugeBody, { status: 200 }),
    });
    await assert.rejects(
      () => oversizedClient.fetchBudget(),
      (err) => err instanceof HubClientError && err.status === 413 && err.code === "response_too_large",
    );
    await assert.rejects(
      () =>
        defaultHttpsEgressProbe("https://198.51.100.10/ip", {
          resolveDns: false,
          fetchImpl: async () => new Response(hugeBody, { status: 200 }),
        }),
      /exceeds/,
    );

    // Windows key permissions check: inside homedir -> restricted=true; outside homedir -> restricted=false
    if (process.platform === "win32") {
      assert.equal(store.inspectKeyPermissions().restricted, true);
      const repoDrive = path.parse(REPO_ROOT).root.toLowerCase();
      const homeDrive = path.parse(os.homedir()).root.toLowerCase();
      if (repoDrive !== homeDrive) {
        const outsideDir = path.join(REPO_ROOT, `.tmp-perm-check-${process.pid}`);
        try {
          const outStore = new PluginStateStore(outsideDir);
          outStore.savePrivateKeyPem(privateKeyPem);
          const perm = outStore.inspectKeyPermissions();
          assert.equal(perm.exists, true);
          assert.equal(perm.restricted, false);
          assert.equal(perm.modeOctal, "ntfs-outside-home");
        } finally {
          fs.rmSync(outsideDir, { recursive: true, force: true });
        }
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("P1-2 CLI parseArgs regression: boolean flags do not swallow positional arguments", () => {
  const cliPath = path.join(REPO_ROOT, "bin", "submate-agy.mjs");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-cli-"));
  try {
    // `--json` before positional `status` MUST NOT swallow `status`
    const out = execFileSync(process.execPath, [cliPath, "fc", "--json", "status", "--state-dir", tmpDir], {
      encoding: "utf8",
    });
    const parsed = JSON.parse(out);
    assert.equal(parsed.ok, false);

    // `--allow-local-http` before positional ticket MUST NOT swallow the ticket
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [cliPath, "claim", "--allow-local-http", "not-a-valid-ticket", "--hub", "http://127.0.0.1:18600", "--state-dir", tmpDir],
          { encoding: "utf8", stdio: "pipe" },
        ),
      (err) => String(err.stderr || "").includes("Invalid ticket"),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function makeCraftedTarGz(entries, destPath) {
  const chunks = [];
  for (const { name, typeflag = "0", linkname = "", content = "" } of entries) {
    const data = Buffer.from(content, "utf8");
    const header = Buffer.alloc(512, 0);
    header.write(name, 0, 100, "utf8");
    header.write("0000644\0", 100, 8, "ascii");
    header.write("0000000\0", 108, 8, "ascii");
    header.write("0000000\0", 116, 8, "ascii");
    header.write(`${(typeflag === "0" ? data.length : 0).toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
    header.write("00000000000\0", 136, 12, "ascii");
    header.fill(0x20, 148, 156);
    header.write(typeflag, 156, 1, "ascii");
    if (linkname) header.write(linkname, 157, 100, "utf8");
    header.write("ustar\0", 257, 6, "ascii");
    header.write("00", 263, 2, "ascii");
    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += header[i];
    header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
    chunks.push(header);
    if (typeflag === "0" && data.length > 0) {
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad > 0) chunks.push(Buffer.alloc(pad, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  const gz = zlib.gzipSync(Buffer.concat(chunks), { level: 9 });
  fs.writeFileSync(destPath, gz);
  return crypto.createHash("sha256").update(gz).digest("hex");
}

test("Reproducible release build yields byte-identical SHA256SUMS.txt and install.ps1 enforces SHA-256, Unicode shim, safe dirs, and Tar-Slip checks", () => {
  const out1 = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-rel1-"));
  const out2 = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-rel2-"));
  const instBase = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-inst-"));
  const unicodeInstallDir = path.join(instBase, "中文 用户 submate-agy");
  const unrelatedDir = path.join(instBase, "unrelated-user-docs");
  try {
    const r1 = buildDeterministicRelease({ rootDir: REPO_ROOT, outDir: out1 });
    const r2 = buildDeterministicRelease({ rootDir: REPO_ROOT, outDir: out2 });

    assert.equal(r1.archiveSha, r2.archiveSha);
    assert.equal(
      fs.readFileSync(r1.checksumsPath, "utf8"),
      fs.readFileSync(r2.checksumsPath, "utf8"),
    );

    if (process.platform === "win32") {
      const installPs1 = path.join(REPO_ROOT, "scripts", "install.ps1");
      const runPs1 = (bundle, sums, targetDir) =>
        execFileSync(
          "powershell",
          [
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            installPs1,
            "-BundlePath",
            bundle,
            "-ChecksumsPath",
            sums,
            "-InstallDir",
            targetDir,
          ],
          { stdio: "pipe", encoding: "utf8" },
        );

      // 1. Valid SHA-256 installs cleanly into a Chinese + space path and shim uses relative %~dp0
      runPs1(r1.archivePath, r1.checksumsPath, unicodeInstallDir);
      assert.equal(fs.existsSync(path.join(unicodeInstallDir, "bin", "submate-agy.mjs")), true);
      const shimPath = path.join(unicodeInstallDir, "shim", "submate-agy.cmd");
      const shimBody = fs.readFileSync(shimPath, "utf8");
      assert.match(shimBody, /%~dp0\.\.\\bin\\submate-agy\.mjs/);
      assert.equal(shimBody.includes("中文"), false);
      const helpOut = execFileSync("cmd.exe", ["/c", shimPath, "help"], { encoding: "utf8" });
      assert.match(helpOut, /submate-agy v0\.2\.0/);

      // 1b. Atomic re-install / upgrade on existing submate-agy-plugin dir leaves zero backup/staging leftovers
      runPs1(r1.archivePath, r1.checksumsPath, unicodeInstallDir);
      const leftovers = fs
        .readdirSync(instBase)
        .filter((n) => n.startsWith(".submate-agy-staging-") || n.startsWith(".submate-agy-backup-"));
      assert.deepEqual(leftovers, []);

      // 2. Tampered archive fails closed!
      const tampered = path.join(out2, r2.archiveName);
      fs.appendFileSync(tampered, Buffer.from("tamper"));
      assert.throws(() => runPs1(tampered, r2.checksumsPath, unicodeInstallDir));

      // 3. Dangerous InstallDir ($USERPROFILE, '.', non-empty unrelated dir) fails closed without deleting files
      assert.throws(() => runPs1(r1.archivePath, r1.checksumsPath, os.homedir()));
      assert.throws(() => runPs1(r1.archivePath, r1.checksumsPath, "."));
      fs.mkdirSync(unrelatedDir, { recursive: true });
      const sentinel = path.join(unrelatedDir, "important.txt");
      fs.writeFileSync(sentinel, "do-not-delete", "utf8");
      assert.throws(() => runPs1(r1.archivePath, r1.checksumsPath, unrelatedDir));
      assert.equal(fs.readFileSync(sentinel, "utf8"), "do-not-delete");

      // 4. Tar-Slip (`../escape.txt`) archive fails closed EVEN when SHA256SUMS.txt matches!
      const slipArchive = path.join(out2, "evil-slip.tar.gz");
      const slipSha = makeCraftedTarGz(
        [{ name: "../escape.txt", content: "pwned" }],
        slipArchive,
      );
      const slipSums = path.join(out2, "SLIP_SHA256SUMS.txt");
      fs.writeFileSync(slipSums, `${slipSha}  evil-slip.tar.gz\n`, "utf8");
      assert.throws(() => runPs1(slipArchive, slipSums, path.join(instBase, "slip-target")));
      assert.equal(fs.existsSync(path.join(instBase, "escape.txt")), false);

      // 5. Symlink archive fails closed EVEN when SHA256SUMS.txt matches!
      const symArchive = path.join(out2, "evil-sym.tar.gz");
      const symSha = makeCraftedTarGz(
        [{ name: "bin/link", typeflag: "2", linkname: "/etc/passwd" }],
        symArchive,
      );
      const symSums = path.join(out2, "SYM_SHA256SUMS.txt");
      fs.writeFileSync(symSums, `${symSha}  evil-sym.tar.gz\n`, "utf8");
      assert.throws(() => runPs1(symArchive, symSums, path.join(instBase, "sym-target")));
    }
  } finally {
    fs.rmSync(out1, { recursive: true, force: true });
    fs.rmSync(out2, { recursive: true, force: true });
    fs.rmSync(instBase, { recursive: true, force: true });
  }
});

test("Quota borrow parser, integer micro-USD formatter, approved_extra_ppm status, zero-PII audit & personal_bypass", async () => {
  assert.equal(parseBorrowPercentToPpm("10"), 100_000);
  assert.equal(parseBorrowPercentToPpm("25%"), 250_000);
  assert.throws(() => parseBorrowPercentToPpm("0"), /between 1% and 50%/);
  assert.throws(() => parseBorrowPercentToPpm("55"), /between 1% and 50%/);
  assert.throws(() => parseBorrowPercentToPpm("10.5"), /integer/);
  assert.equal(formatMicroUsd(33_300_000), "$33.30");
  assert.equal(formatMicroUsd(0), "$0.00");

  const statusText = formatFcStatus({
    config: {
      car_id: "car-extra",
      seat_number: 1,
      seat_label: "1号席",
      seat_epoch: 1,
      account_blind_id: "a".repeat(64),
      car_blind_salt: "b".repeat(64),
      access_policy: "authorized",
      lifecycle_state: "active",
      last_budgets: [
        { bucket_id: "3p-5h", used_estimated_ppm: 100_000, effective_ceiling_ppm: 450_000, approved_extra_ppm: 100_000, official_remaining_ppm: 800_000 },
      ],
    },
  });
  assert.match(statusText, /\(\+10% 临额\)/);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-borrow-"));
  try {
    const store = new PluginStateStore(tmpDir);
    const salt = "c".repeat(64);
    const { privateKeyPem } = generateEd25519Keypair();
    store.savePrivateKeyPem(privateKeyPem);
    store.saveConfig({
      hub_url: "https://agy.submate.space",
      tenant_id: "standalone",
      car_id: "car-borrow",
      seat_number: 1,
      seat_epoch: 1,
      device_id: "dev-borrow-01",
      account_blind_id: computeAccountBlindId(salt, "member@example.com"),
      car_blind_salt: salt,
      access_policy: "authorized",
      lifecycle_state: "active",
    });

    let calls = 0;
    const client = new HubV2AgentClient({
      stateDir: tmpDir,
      fetchImpl: async () => {
        calls += 1;
        throw new Error("Should not call network");
      },
    });

    // PII inside reason fails closed locally with 0 network calls!
    await assert.rejects(
      () => client.requestQuotaBorrow({ bucketId: "3p-5h", requestedPpm: 100_000, reason: "contact me@gmail.com" }),
      OutboundPrivacyError,
    );
    await assert.rejects(
      () => client.requestQuotaBorrow({ bucketId: "3p-5h", requestedPpm: 100_000, reason: "from 8.8.8.8" }),
      OutboundPrivacyError,
    );
    assert.equal(calls, 0);

    // Personal account -> personal_bypass sends 0 bytes
    const pb = await client.requestQuotaBorrow({ bucketId: "3p-5h", requestedPpm: 100_000, activeEmail: "other@gmail.com" });
    assert.equal(pb.mode, "personal_bypass");
    assert.equal(pb.networkBytesSent, 0);
    assert.equal(calls, 0);
    assert.match(formatBorrowReceipt(pb), /personal_bypass/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("O1-P0-2 / O1-P2-2 / O1-P2-3: SKILL.md Case B + release URL, keep-alive fetch, timeout wiring, and buyer recovery hints", async () => {
  // 1. SKILL.md Case B reveal loop & self-contained GitHub Release URL (zero placeholders + L2-P0-2 single-archive SHA-256 check)
  const skillText = fs.readFileSync(path.join(REPO_ROOT, "skills", "submate-agy-join", "SKILL.md"), "utf8");
  assert.match(skillText, /submate_group_request_status/);
  assert.match(skillText, /submate_group_reveal_verification/);
  assert.match(skillText, /https:\/\/github\.com\/SubPieLabs\/submate-agy-plugin\/releases\/latest\/download/);
  assert.equal(skillText.includes("<RELEASE_BASE_URL>"), false);
  assert.match(skillText, /set -euo pipefail/);
  assert.match(skillText, /grep -F "  \$\{PKG\}" SHA256SUMS\.txt/);
  assert.match(skillText, /sha256sum -c - \|\| shasum -a 256 -c -/);
  assert.equal(skillText.includes("sha256sum -c SHA256SUMS.txt"), false);
  assert.match(skillText, /-Pattern \("  " \+ \[regex\]::Escape\(\$pkg\) \+ "\$"\)/);

  // 2. formatFcStatus unbound prompt & venue-neutral formatBorrowReceipt
  const unboundMsg = formatFcStatus({ config: null });
  assert.match(unboundMsg, /submate-agy claim "<submate-agy:\/\/claim\?\.\.\.>"/);
  const receipt = formatBorrowReceipt({
    request: {
      request_id: "qreq_1",
      bucket_id: "3p-5h",
      requested_ppm: 100_000,
      estimated_cost_micro_usd: 20_000_000,
      status: "pending",
    },
  });
  assert.match(receipt, /团长批准后生效/);
  assert.match(receipt, /SubMate「我的服务」页查看团长免费审批或 CNY 报价结账/);
  assert.equal(receipt.includes("在工作台"), false);

  // 3. _fetchJson omits Connection: close on remote HTTPS & claimSeat maps buyer-friendly hints + respects requestTimeoutMs
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "submate-agy-hints-"));
  try {
    let seenHeaders = null;
    const makeErrClient = (status, code) =>
      new HubV2AgentClient({
        stateDir: tmpDir,
        requestTimeoutMs: 1234,
        fetchImpl: async (_url, init) => {
          seenHeaders = init.headers;
          return new Response(JSON.stringify({ ok: false, error: code, message: code }), {
            status,
            headers: { "Content-Type": "application/json" },
          });
        },
      });

    const joinUri = `submate-agy://claim?hub=https://agy.submate.space&ticket=smat_v2_${"Z".repeat(32)}&salt=${"f".repeat(64)}`;
    await assert.rejects(
      () => makeErrClient(410, "ticket_expired").claimSeat({ joinInput: joinUri, accountEmail: "buyer@example.com" }),
      (err) => err instanceof HubClientError && err.code === "ticket_expired" && err.message.includes("24 小时上车码已过期"),
    );
    assert.equal(seenHeaders.Connection, undefined);

    await assert.rejects(
      () => makeErrClient(409, "ticket_already_consumed").claimSeat({ joinInput: joinUri, accountEmail: "buyer@example.com" }),
      (err) => err instanceof HubClientError && err.code === "ticket_already_consumed" && err.message.includes("已被使用"),
    );

    await assert.rejects(
      () => makeErrClient(409, "seat_already_occupied").claimSeat({ joinInput: joinUri, accountEmail: "buyer@example.com" }),
      (err) => err instanceof HubClientError && err.code === "seat_already_occupied" && err.message.includes("add_device"),
    );

    // Timeout wiring: slow fetch aborts using client.requestTimeoutMs
    const slowClient = new HubV2AgentClient({
      stateDir: tmpDir,
      requestTimeoutMs: 40,
      fetchImpl: (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener("abort", () => reject(init.signal.reason || new Error("aborted")));
        }),
    });
    await assert.rejects(
      () => slowClient.claimSeat({ joinInput: joinUri, accountEmail: "buyer@example.com" }),
      /timed out/i,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
