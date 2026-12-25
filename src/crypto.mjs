/**
 * Ed25519 request signing, blind ID derivation, and optional E2EE helpers.
 *
 * Byte-for-byte compatible with SubCon-Hub v2 (`submate_connect/hub_v2/crypto.py`):
 *   subcon-v2-sig-v1\n
 *   <HTTP_METHOD>\n
 *   <PATH_AND_QUERY>\n
 *   <X-SubCon-Device-Id>\n
 *   <X-SubCon-Timestamp>\n
 *   <X-SubCon-Nonce>\n
 *   <SHA256_HEX(RAW_REQUEST_BODY)>
 */
import crypto from "node:crypto";

export const SIG_SCHEME_V2 = "subcon-v2-sig-v1";
export const EMPTY_BODY_SHA256_HEX =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const HEX64_RE = /^[0-9a-f]{64}$/;
const TICKET_RE = /^smat_v2_[A-Za-z0-9_-]{24,128}$/;
const TENANT_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const CAR_BLIND_SALT_RE = /^[A-Za-z0-9_-]{16,128}$/;
const DEVICE_ID_RE = /^[a-z0-9][a-z0-9._-]{5,63}$/;
const CAR_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;

export function sha256Hex(rawBytes) {
  const buf = Buffer.isBuffer(rawBytes)
    ? rawBytes
    : Buffer.from(rawBytes ?? "", "utf8");
  if (buf.length === 0) {
    return EMPTY_BODY_SHA256_HEX;
  }
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeySpkiB64 = publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const privateKeyPem = privateKey
    .export({ type: "pkcs8", format: "pem" })
    .toString();
  return { publicKeySpkiB64, privateKeyPem };
}

export function derivePublicKeySpkiB64(privateKeyPem) {
  const priv = crypto.createPrivateKey(privateKeyPem);
  const pub = crypto.createPublicKey(priv);
  return pub.export({ type: "spki", format: "der" }).toString("base64");
}

export function generateDeviceId(prefix = "dev-agy") {
  const cleanPrefix = String(prefix || "dev-agy")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "-")
    .slice(0, 20);
  return `${cleanPrefix}-${crypto.randomBytes(8).toString("hex")}`;
}

export function generateNonce() {
  return crypto.randomBytes(24).toString("base64url");
}

/**
 * Local-only irreversible blind ID derivation: `HMAC-SHA256(carBlindSalt, lower(trim(email)))`.
 * The raw email MUST NEVER leave the user's machine.
 */
export function computeAccountBlindId(carBlindSalt, email) {
  const salt = String(carBlindSalt ?? "").trim();
  const normEmail = String(email ?? "").trim().toLowerCase();
  if (salt.length < 16 || !normEmail || !normEmail.includes("@")) {
    throw new Error("carBlindSalt (>=16 chars) and valid email are required");
  }
  return crypto
    .createHmac("sha256", Buffer.from(salt, "utf8"))
    .update(Buffer.from(normEmail, "utf8"))
    .digest("hex");
}

export function validateHex64(value, fieldName = "account_blind_id") {
  const cleaned = String(value ?? "").trim().toLowerCase();
  if (!HEX64_RE.test(cleaned)) {
    throw new Error(`Invalid ${fieldName}: expected 64 lowercase hex characters`);
  }
  return cleaned;
}

export function validateTicket(ticket) {
  const cleaned = String(ticket ?? "").trim();
  if (!TICKET_RE.test(cleaned)) {
    throw new Error("Invalid ticket: expected smat_v2_<24..128 URL-safe chars>");
  }
  return cleaned;
}

export function validateTenantId(tenantId, { allowEmpty = true } = {}) {
  const cleaned = String(tenantId ?? "").trim().toLowerCase();
  if (!cleaned) {
    if (allowEmpty) return "";
    throw new Error("Invalid tenant_id: empty");
  }
  if (!TENANT_ID_RE.test(cleaned)) {
    throw new Error("Invalid tenant_id: expected lowercase ^[a-z0-9][a-z0-9._-]{1,63}$");
  }
  return cleaned;
}

export function validateCarBlindSalt(salt, { allowEmpty = true } = {}) {
  const cleaned = String(salt ?? "").trim();
  if (!cleaned) {
    if (allowEmpty) return "";
    throw new Error("Invalid car_blind_salt: empty");
  }
  if (!CAR_BLIND_SALT_RE.test(cleaned)) {
    throw new Error("Invalid car_blind_salt: expected 16..128 URL-safe [A-Za-z0-9_-] chars");
  }
  return cleaned;
}

export function validateDeviceId(deviceId) {
  const cleaned = String(deviceId ?? "").trim().toLowerCase();
  if (!DEVICE_ID_RE.test(cleaned)) {
    throw new Error("Invalid device_id: expected lowercase ^[a-z0-9][a-z0-9._-]{5,63}$");
  }
  return cleaned;
}

export function validateCarId(carId) {
  const cleaned = String(carId ?? "").trim().toLowerCase();
  if (!CAR_ID_RE.test(cleaned)) {
    throw new Error("Invalid car_id: expected lowercase ^[a-z0-9][a-z0-9._-]{1,63}$");
  }
  return cleaned;
}

export function buildCanonicalV2SignatureBytes({
  method,
  pathAndQuery,
  deviceId,
  timestampMs,
  nonce,
  bodySha256Hex,
}) {
  const lines = [
    SIG_SCHEME_V2,
    String(method).trim().toUpperCase(),
    String(pathAndQuery),
    String(deviceId).trim().toLowerCase(),
    String(timestampMs).trim(),
    String(nonce).trim(),
    String(bodySha256Hex).trim().toLowerCase(),
  ];
  return Buffer.from(lines.join("\n"), "utf8");
}

export function signV2AgentRequest({
  privateKeyPem,
  method,
  pathAndQuery,
  deviceId,
  timestampMs = Date.now(),
  nonce = generateNonce(),
  rawBody = Buffer.alloc(0),
}) {
  const bodyBuf = Buffer.isBuffer(rawBody)
    ? rawBody
    : Buffer.from(rawBody ?? "", "utf8");
  const tsStr = String(Math.trunc(Number(timestampMs)));
  const cleanDev = String(deviceId).trim().toLowerCase();
  const cleanNonce = String(nonce).trim();
  const canonical = buildCanonicalV2SignatureBytes({
    method,
    pathAndQuery,
    deviceId: cleanDev,
    timestampMs: tsStr,
    nonce: cleanNonce,
    bodySha256Hex: sha256Hex(bodyBuf),
  });
  const privKey = crypto.createPrivateKey(privateKeyPem);
  const sig = crypto.sign(null, canonical, privKey).toString("base64");
  return {
    "X-SubCon-Device-Id": cleanDev,
    "X-SubCon-Timestamp": tsStr,
    "X-SubCon-Nonce": cleanNonce,
    "X-SubCon-Signature": sig,
  };
}

/**
 * Optional E2EE AES-256-GCM helpers for `privacy_mode="e2ee"` (opaque base64 blobs).
 * Commercial default `zero_pii` never requires or sends E2EE blobs.
 */
export function deriveE2eeKeyFromPasskey(passkey, carBlindSalt) {
  const pk = String(passkey ?? "").trim();
  const salt = String(carBlindSalt ?? "").trim();
  if (pk.length < 12 || salt.length < 16) {
    throw new Error("E2EE passkey (>=12 chars) and carBlindSalt are required");
  }
  return crypto.scryptSync(pk, `submate-agy-e2ee:${salt}`, 32, {
    N: 16384,
    r: 8,
    p: 1,
  });
}

export function encryptE2eeBlob(plaintext, keyBytes32) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBytes32, iv);
  const ct = Buffer.concat([
    cipher.update(Buffer.from(String(plaintext), "utf8")),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from([1]), iv, tag, ct]).toString("base64");
}

export function decryptE2eeBlob(blobB64, keyBytes32) {
  const buf = Buffer.from(String(blobB64 ?? "").trim(), "base64");
  if (buf.length < 1 + 12 + 16 || buf[0] !== 1) {
    throw new Error("Invalid E2EE blob format");
  }
  const iv = buf.subarray(1, 13);
  const tag = buf.subarray(13, 29);
  const ct = buf.subarray(29);
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBytes32, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

/**
 * Parse either a one-click `submate-agy://claim?hub=...&ticket=smat_v2_...&salt=...` URI
 * or a raw `smat_v2_...` ticket string.
 */
export function parseJoinInput(rawInput) {
  const text = String(rawInput ?? "").trim();
  if (text.startsWith("submate-agy://")) {
    const parsed = new URL(text);
    if (parsed.hostname.toLowerCase() !== "claim") {
      throw new Error("Unsupported submate-agy:// action (expected submate-agy://claim)");
    }
    const hubUrl = (parsed.searchParams.get("hub") || "").trim();
    const ticket = validateTicket(parsed.searchParams.get("ticket") || "");
    const salt = validateCarBlindSalt(parsed.searchParams.get("salt") || "", { allowEmpty: true });
    const tenantId = validateTenantId(parsed.searchParams.get("tenant") || "", { allowEmpty: true });
    return { hubUrl, ticket, salt, tenantId };
  }
  return { hubUrl: "", ticket: validateTicket(text), salt: "", tenantId: "" };
}
