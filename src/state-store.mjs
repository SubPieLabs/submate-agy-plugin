/**
 * User-space state & Ed25519 private key store (zero admin privileges required).
 *
 * - Default directory: `~/.submate-agy` (override via `SUBMATE_AGY_STATE_DIR` or `--state-dir`).
 * - Ed25519 private key is written atomically to `device.key.pem` with restrictive `0o600` permissions
 *   and is NEVER included in `config.json` or printed to stdout/logs.
 * - `config.json` stores ONLY non-PII binding state (zero raw email, zero prompts, zero cookies).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CONFIG_FILENAME = "config.json";
const KEY_FILENAME = "device.key.pem";
const IDENTITY_FILENAME = "active-identity.json";

export function resolveStateDir(overrideDir) {
  const chosen = String(overrideDir || process.env.SUBMATE_AGY_STATE_DIR || "").trim();
  if (chosen) {
    return path.resolve(chosen);
  }
  return path.join(os.homedir(), ".submate-agy");
}

function writeFileAtomic(filePath, content, mode) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const rand = crypto.randomBytes(6).toString("hex");
  const tmpPath = `${filePath}.${process.pid}.${rand}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode });
  try {
    fs.chmodSync(tmpPath, mode);
  } catch {
    // Windows NTFS ignores POSIX chmod bits; directory stays user-profile scoped.
  }
  fs.renameSync(tmpPath, filePath);
}

export class PluginStateStore {
  constructor(stateDir) {
    this.stateDir = resolveStateDir(stateDir);
    this.configPath = path.join(this.stateDir, CONFIG_FILENAME);
    this.keyPath = path.join(this.stateDir, KEY_FILENAME);
    this.identityPath = path.join(this.stateDir, IDENTITY_FILENAME);
  }

  exists() {
    return fs.existsSync(this.configPath) && fs.existsSync(this.keyPath);
  }

  loadConfig() {
    if (!fs.existsSync(this.configPath)) {
      return null;
    }
    const raw = fs.readFileSync(this.configPath, "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Corrupted plugin config.json");
    }
    return parsed;
  }

  saveConfig(config) {
    // Belt-and-suspenders: never allow privateKeyPem or raw email to land in config.json
    const sanitized = { ...config };
    delete sanitized.privateKeyPem;
    delete sanitized.private_key;
    delete sanitized.email;
    delete sanitized.password;
    writeFileAtomic(this.configPath, `${JSON.stringify(sanitized, null, 2)}\n`, 0o600);
    return sanitized;
  }

  loadPrivateKeyPem() {
    if (!fs.existsSync(this.keyPath)) {
      return null;
    }
    return fs.readFileSync(this.keyPath, "utf8");
  }

  savePrivateKeyPem(privateKeyPem) {
    if (!String(privateKeyPem || "").includes("BEGIN PRIVATE KEY")) {
      throw new Error("Refusing to write invalid PKCS8 private key");
    }
    writeFileAtomic(this.keyPath, String(privateKeyPem), 0o600);
  }

  loadActiveIdentity() {
    if (!fs.existsSync(this.identityPath)) {
      return null;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.identityPath, "utf8"));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
      return {
        active_blind_id: typeof parsed.active_blind_id === "string" ? parsed.active_blind_id : "",
        mode: typeof parsed.mode === "string" ? parsed.mode : "",
        overage_enabled: typeof parsed.overage_enabled === "boolean" ? parsed.overage_enabled : null,
        detected_at_ms: Number(parsed.detected_at_ms || 0),
      };
    } catch {
      return null;
    }
  }

  saveActiveIdentity({ active_blind_id = "", mode = "", overage_enabled = null, detected_at_ms = Date.now() }) {
    // Strictly non-PII: stores ONLY 64-hex blind hash, coarse mode & boolean overage switch (NEVER raw email)
    const sanitized = {
      active_blind_id: String(active_blind_id || "").trim().toLowerCase(),
      mode: String(mode || "").trim(),
      overage_enabled: typeof overage_enabled === "boolean" ? overage_enabled : null,
      detected_at_ms: Math.trunc(Number(detected_at_ms || 0)),
    };
    writeFileAtomic(this.identityPath, `${JSON.stringify(sanitized, null, 2)}\n`, 0o600);
    return sanitized;
  }

  clearAll() {
    for (const target of [
      this.configPath,
      this.keyPath,
      this.identityPath,
      path.join(this.stateDir, "meter-cursors.json"),
    ]) {
      if (fs.existsSync(target)) {
        fs.unlinkSync(target);
      }
    }
  }

  inspectKeyPermissions() {
    if (!fs.existsSync(this.keyPath)) {
      return { exists: false, restricted: false, modeOctal: null };
    }
    const st = fs.statSync(this.keyPath);
    if (process.platform === "win32") {
      const resolvedKey = path.resolve(this.keyPath).toLowerCase();
      const homeRoot = path.resolve(os.homedir()).toLowerCase();
      const homePrefix = homeRoot.endsWith(path.sep) ? homeRoot : `${homeRoot}${path.sep}`;
      const insideHome = resolvedKey.startsWith(homePrefix);
      return {
        exists: true,
        restricted: insideHome,
        modeOctal: insideHome ? "ntfs-user-profile" : "ntfs-outside-home",
      };
    }
    const perms = st.mode & 0o777;
    return {
      exists: true,
      restricted: (perms & 0o077) === 0,
      modeOctal: perms.toString(8).padStart(4, "0"),
    };
  }
}
