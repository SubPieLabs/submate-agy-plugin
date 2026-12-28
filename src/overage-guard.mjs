/**
 * Read-Only Local Overage Credit Switch & Optional Shared Credits Guard (Strict Zero-PII).
 *
 * Privacy & Safety Invariants:
 * - Never reads `.vscdb`, OAuth tokens, cookies, passwords, API keys, prompts, or raw emails.
 * - Inspects ONLY a single boolean overage switch (`useG1Credits` / `enableAiCreditOverages` / `enableOverages`) from:
 *   1. Antigravity CLI `settings.json` (`~/.gemini/antigravity-cli/settings.json`, read-only, <= 64KB, `O_NOFOLLOW`, no symlinks)
 *   2. Antigravity Desktop IDE `User/settings.json` (Windows `%APPDATA%\Antigravity\User\settings.json`,
 *      macOS `~/Library/Application Support/Antigravity/User/settings.json`, Linux `~/.config/Antigravity/User/settings.json`;
 *      read-only, <= 256KB, `O_NOFOLLOW`, no symlinks, string-safe JSONC comment/trailing-comma stripping,
 *      dot-namespaced boolean keys ONLY)
 *   3. Loopback `language_server` `GetUserStatus` / `RetrieveUserQuotaSummary` response (already in memory)
 * - Optionally extracts a coarse non-negative integer `sharedCreditsRemaining` from loopback LS response
 *   (ONLY transmitted outbound when the car explicitly enables `shared_credits.enabled === true`).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { assertSafeOutboundPayload } from "./outbound-auditor.mjs";

export const MAX_SETTINGS_BYTES = 64 * 1024;
export const MAX_DESKTOP_SETTINGS_BYTES = 256 * 1024;
export const MAX_SHARED_CREDITS_VALUE = 100_000_000;

const OVERAGE_BOOL_KEYS = [
  "useG1Credits",
  "use_g1_credits",
  "enableAiCreditOverages",
  "enable_ai_credit_overages",
  "aiCreditOveragesEnabled",
  "ai_credit_overages_enabled",
  "creditOverageEnabled",
  "credit_overage_enabled",
  "enableOverages",
  "enable_overages",
  "overageEnabled",
  "overage_enabled",
];

const OVERAGE_BOOL_KEYS_LOWER = new Set(OVERAGE_BOOL_KEYS.map((k) => k.toLowerCase()));
const ALLOWED_DESKTOP_NAMESPACES = new Set(["antigravity", "codeium", "gemini", "windsurf", "agy"]);

const SHARED_CREDITS_INT_KEYS = [
  "availableFlowCredits",
  "available_flow_credits",
  "availablePromptCredits",
  "available_prompt_credits",
  "aiCreditsRemaining",
  "ai_credits_remaining",
  "availableAiCredits",
  "available_ai_credits",
  "remainingAiCredits",
  "remaining_ai_credits",
  "creditBalance",
  "credit_balance",
];

export function resolveCliSettingsPath(env = process.env) {
  const override = String(env?.SUBMATE_AGY_CLI_SETTINGS_PATH || "").trim();
  if (override) {
    return path.resolve(override);
  }
  return path.join(os.homedir(), ".gemini", "antigravity-cli", "settings.json");
}

export function resolveDesktopSettingsPath({
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
} = {}) {
  if (env && Object.prototype.hasOwnProperty.call(env, "SUBMATE_AGY_DESKTOP_SETTINGS_PATH")) {
    const override = String(env.SUBMATE_AGY_DESKTOP_SETTINGS_PATH || "").trim();
    return override ? path.resolve(override) : "";
  }
  const hasExplicitHomeEnv = Boolean(env?.APPDATA || env?.HOME || env?.XDG_CONFIG_HOME || env?.USERPROFILE);
  if (env !== process.env && !hasExplicitHomeEnv) {
    // Hermetic isolation for custom test env objects that do not specify desktop paths/home roots
    return "";
  }
  const effectiveHome = String(env?.HOME || env?.USERPROFILE || homeDir || "").trim();
  if (platform === "win32") {
    const appData = String(env?.APPDATA || (effectiveHome ? path.win32.join(effectiveHome, "AppData", "Roaming") : "")).trim();
    return appData ? path.win32.join(appData, "Antigravity", "User", "settings.json") : "";
  }
  if (platform === "darwin") {
    return effectiveHome
      ? path.posix.join(effectiveHome, "Library", "Application Support", "Antigravity", "User", "settings.json")
      : "";
  }
  const xdgConfig = String(env?.XDG_CONFIG_HOME || (effectiveHome ? path.posix.join(effectiveHome, ".config") : "")).trim();
  return xdgConfig ? path.posix.join(xdgConfig, "Antigravity", "User", "settings.json") : "";
}

/**
 * String-safe JSONC preprocessor: strips UTF-8 BOM, `//` line comments, `/* ... *\/` block comments,
 * and trailing commas before `}` / `]` strictly outside JSON string literals.
 */
export function stripJsoncCommentsAndTrailingCommas(rawText) {
  const input = String(rawText || "").replace(/^\uFEFF/, "");
  let noComments = "";
  let inString = false;
  let escaped = false;
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    const next = i + 1 < input.length ? input[i + 1] : "";
    if (inString) {
      noComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      noComments += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n" && input[i] !== "\r") {
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        i += 1;
      }
      i = i + 1 < input.length ? i + 2 : input.length;
      continue;
    }
    noComments += ch;
    i += 1;
  }

  let out = "";
  inString = false;
  escaped = false;
  for (let j = 0; j < noComments.length; j += 1) {
    const ch = noComments[j];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let k = j + 1;
      while (k < noComments.length && /\s/.test(noComments[k])) {
        k += 1;
      }
      if (k < noComments.length && (noComments[k] === "}" || noComments[k] === "]")) {
        continue;
      }
    }
    out += ch;
  }
  return out;
}

function readBooleanFromContainers(containers, keys, { matchDotNamespaced = false } = {}) {
  let sawFalse = false;
  for (const obj of containers) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
    for (const key of keys) {
      const val = obj[key];
      if (val === true) return true;
      if (val === false) sawFalse = true;
    }
    if (matchDotNamespaced) {
      for (const [k, val] of Object.entries(obj)) {
        if (typeof val !== "boolean" || !k.includes(".")) continue;
        const segments = k.split(".").map((seg) => seg.trim().toLowerCase()).filter(Boolean);
        if (segments.length < 2) continue;
        const ns = segments[0];
        const leaf = segments[segments.length - 1];
        if (ALLOWED_DESKTOP_NAMESPACES.has(ns) && OVERAGE_BOOL_KEYS_LOWER.has(leaf)) {
          if (val === true) return true;
          sawFalse = true;
        }
      }
    }
  }
  return sawFalse ? false : null;
}

function readNonNegIntFromContainers(containers, keys) {
  for (const obj of containers) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
    for (const key of keys) {
      const val = obj[key];
      if (typeof val === "number" && Number.isFinite(val) && val >= 0) {
        return Math.min(MAX_SHARED_CREDITS_VALUE, Math.trunc(val));
      }
    }
  }
  return null;
}

function readBoundedSettingsFile(target, maxBytes, sourcePrefix) {
  if (!target) {
    return { ok: false, found: false, source: `${sourcePrefix}_absent`, raw: "" };
  }
  try {
    if (!fs.existsSync(target)) {
      return { ok: false, found: false, source: `${sourcePrefix}_absent`, raw: "" };
    }
    const lst = fs.lstatSync(target);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size > maxBytes) {
      return { ok: false, found: false, source: `${sourcePrefix}_skipped`, raw: "" };
    }
    const openFlags =
      (fs.constants.O_RDONLY || 0) |
      (process.platform !== "win32" && typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0);
    const fd = fs.openSync(target, openFlags);
    try {
      const fst = fs.fstatSync(fd);
      if (!fst.isFile() || fst.size > maxBytes) {
        return { ok: false, found: false, source: `${sourcePrefix}_skipped`, raw: "" };
      }
      const buf = Buffer.alloc(fst.size);
      const readBytes = fs.readSync(fd, buf, 0, fst.size, 0);
      return { ok: true, found: true, source: sourcePrefix, raw: buf.subarray(0, readBytes).toString("utf8") };
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return { ok: false, found: false, source: `${sourcePrefix}_unreadable`, raw: "" };
  }
}

/**
 * Strictly read-only inspection of `~/.gemini/antigravity-cli/settings.json` for `useG1Credits`.
 * Rejects symlinks, non-regular files, and files > 64KB; returns ONLY `{ found, overageEnabled, source }`.
 */
export function inspectCliOverageSetting({ settingsPath = "", env = process.env } = {}) {
  const target = settingsPath ? path.resolve(String(settingsPath)) : resolveCliSettingsPath(env);
  const read = readBoundedSettingsFile(target, MAX_SETTINGS_BYTES, "cli_settings");
  if (!read.ok) {
    return { found: read.found, overageEnabled: null, source: read.source };
  }
  try {
    const parsed = JSON.parse(stripJsoncCommentsAndTrailingCommas(read.raw));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { found: true, overageEnabled: null, source: "cli_settings_invalid" };
    }
    const containers = [parsed, parsed.model, parsed.models, parsed.billing, parsed.usage];
    const flag = readBooleanFromContainers(containers, OVERAGE_BOOL_KEYS, { matchDotNamespaced: true });
    return {
      found: true,
      overageEnabled: flag,
      source: "cli_settings",
    };
  } catch {
    return { found: false, overageEnabled: null, source: "cli_settings_unreadable" };
  }
}

/**
 * Strictly read-only JSONC inspection of Antigravity Desktop IDE `User/settings.json` (<= 256KB, no symlinks).
 * Supports VS Code dot-namespaced keys (e.g. `antigravity.enableAiCreditOverages`) and returns ONLY `{ found, overageEnabled, source }`.
 */
export function inspectDesktopOverageSetting({
  desktopSettingsPath = "",
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
} = {}) {
  const target = desktopSettingsPath
    ? path.resolve(String(desktopSettingsPath))
    : resolveDesktopSettingsPath({ env, platform, homeDir });
  const read = readBoundedSettingsFile(target, MAX_DESKTOP_SETTINGS_BYTES, "desktop_settings");
  if (!read.ok) {
    return { found: read.found, overageEnabled: null, source: read.source };
  }
  try {
    const parsed = JSON.parse(stripJsoncCommentsAndTrailingCommas(read.raw));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { found: true, overageEnabled: null, source: "desktop_settings_invalid" };
    }
    const containers = [
      parsed,
      parsed.model,
      parsed.models,
      parsed.billing,
      parsed.usage,
      parsed.antigravity,
      parsed.codeium,
      parsed.gemini,
    ];
    const flag = readBooleanFromContainers(containers, OVERAGE_BOOL_KEYS, { matchDotNamespaced: true });
    return {
      found: true,
      overageEnabled: flag,
      source: "desktop_settings",
    };
  } catch {
    return { found: false, overageEnabled: null, source: "desktop_settings_unreadable" };
  }
}

/**
 * Extract ONLY boolean `overageEnabled` and optional non-negative integer `sharedCreditsRemaining`
 * from loopback `language_server` RPC payloads (strictly Zero-PII).
 */
export function extractLsOverageAndCredits({ userStatus = null, quotaSummary = null } = {}) {
  const containers = [
    userStatus,
    userStatus?.planStatus,
    userStatus?.planInfo,
    userStatus?.settings,
    userStatus?.preferences,
    userStatus?.creditInfo,
    quotaSummary,
    quotaSummary?.creditInfo,
    quotaSummary?.aiCredits,
  ];
  const overageEnabled = readBooleanFromContainers(containers, OVERAGE_BOOL_KEYS, { matchDotNamespaced: true });
  const sharedCreditsRemaining = readNonNegIntFromContainers(containers, SHARED_CREDITS_INT_KEYS);
  const out = { overageEnabled, sharedCreditsRemaining };
  assertSafeOutboundPayload(out, { allowTicketField: false });
  return out;
}

/**
 * Combine local loopback LS signal + local CLI settings + Desktop IDE User/settings.json into one verdict.
 * Fail-closed: if ANY source explicitly reports `overageEnabled === true`, verdict is `true`.
 */
export function detectLocalOverageState({
  lsSnapshot = null,
  settingsPath = "",
  desktopSettingsPath = "",
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
} = {}) {
  const cli = inspectCliOverageSetting({ settingsPath, env });
  const desktop = inspectDesktopOverageSetting({ desktopSettingsPath, env, platform, homeDir });
  const lsFlag = typeof lsSnapshot?.overageEnabled === "boolean" ? lsSnapshot.overageEnabled : null;

  const trueSources = [];
  if (lsFlag === true) trueSources.push("ls_probe");
  if (cli.overageEnabled === true) trueSources.push("cli_settings");
  if (desktop.overageEnabled === true) trueSources.push("desktop_settings");
  if (trueSources.length > 0) {
    if (trueSources.length === 2 && trueSources[0] === "ls_probe" && trueSources[1] === "cli_settings") {
      return { overageEnabled: true, source: "ls_and_cli_settings" };
    }
    return { overageEnabled: true, source: trueSources.join("_and_") };
  }

  if (lsFlag === false) return { overageEnabled: false, source: "ls_probe" };
  if (cli.overageEnabled === false) return { overageEnabled: false, source: "cli_settings" };
  if (desktop.overageEnabled === false) return { overageEnabled: false, source: "desktop_settings" };

  if (desktop.found) return { overageEnabled: null, source: desktop.source };
  return { overageEnabled: null, source: cli.source || desktop.source || "unavailable" };
}
