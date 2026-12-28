/**
 * Read-Only Local Overage Credit Switch & Optional Shared Credits Guard (Strict Zero-PII).
 *
 * Privacy & Safety Invariants:
 * - Never reads `.vscdb`, OAuth tokens, cookies, passwords, API keys, prompts, or raw emails.
 * - Inspects ONLY a single boolean overage switch (`useG1Credits` / `enableOverages`) from:
 *   1. Antigravity CLI `settings.json` (`~/.gemini/antigravity-cli/settings.json`, strictly read-only, <= 64KB, no symlinks)
 *   2. Loopback `language_server` `GetUserStatus` / `RetrieveUserQuotaSummary` response (already in memory)
 * - Optionally extracts a coarse non-negative integer `sharedCreditsRemaining` from loopback LS response
 *   (ONLY transmitted outbound when the car explicitly enables `shared_credits.enabled === true`).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { assertSafeOutboundPayload } from "./outbound-auditor.mjs";

export const MAX_SETTINGS_BYTES = 64 * 1024;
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

function readBooleanFromContainers(containers, keys) {
  let sawFalse = false;
  for (const obj of containers) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
    for (const key of keys) {
      const val = obj[key];
      if (val === true) return true;
      if (val === false) sawFalse = true;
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

/**
 * Strictly read-only inspection of `~/.gemini/antigravity-cli/settings.json` for `useG1Credits`.
 * Rejects symlinks, non-regular files, and files > 64KB; returns ONLY `{ found, overageEnabled, source }`.
 */
export function inspectCliOverageSetting({ settingsPath = "", env = process.env } = {}) {
  const target = settingsPath ? path.resolve(String(settingsPath)) : resolveCliSettingsPath(env);
  try {
    if (!fs.existsSync(target)) {
      return { found: false, overageEnabled: null, source: "cli_settings_absent" };
    }
    const lst = fs.lstatSync(target);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size > MAX_SETTINGS_BYTES) {
      return { found: false, overageEnabled: null, source: "cli_settings_skipped" };
    }
    const openFlags =
      (fs.constants.O_RDONLY || 0) |
      (process.platform !== "win32" && typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0);
    const fd = fs.openSync(target, openFlags);
    let raw = "";
    try {
      const fst = fs.fstatSync(fd);
      if (!fst.isFile() || fst.size > MAX_SETTINGS_BYTES) {
        return { found: false, overageEnabled: null, source: "cli_settings_skipped" };
      }
      const buf = Buffer.alloc(fst.size);
      const readBytes = fs.readSync(fd, buf, 0, fst.size, 0);
      raw = buf.subarray(0, readBytes).toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { found: true, overageEnabled: null, source: "cli_settings_invalid" };
    }
    const containers = [parsed, parsed.model, parsed.models, parsed.billing, parsed.usage];
    const flag = readBooleanFromContainers(containers, OVERAGE_BOOL_KEYS);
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
  const overageEnabled = readBooleanFromContainers(containers, OVERAGE_BOOL_KEYS);
  const sharedCreditsRemaining = readNonNegIntFromContainers(containers, SHARED_CREDITS_INT_KEYS);
  const out = { overageEnabled, sharedCreditsRemaining };
  assertSafeOutboundPayload(out, { allowTicketField: false });
  return out;
}

/**
 * Combine local loopback LS signal + local CLI settings check into one authoritative local verdict.
 * If EITHER source explicitly reports `overageEnabled === true`, fail closed to `true`.
 */
export function detectLocalOverageState({ lsSnapshot = null, settingsPath = "", env = process.env } = {}) {
  const cli = inspectCliOverageSetting({ settingsPath, env });
  const lsFlag = typeof lsSnapshot?.overageEnabled === "boolean" ? lsSnapshot.overageEnabled : null;

  if (lsFlag === true && cli.overageEnabled === true) {
    return { overageEnabled: true, source: "ls_and_cli_settings" };
  }
  if (lsFlag === true) {
    return { overageEnabled: true, source: "ls_probe" };
  }
  if (cli.overageEnabled === true) {
    return { overageEnabled: true, source: "cli_settings" };
  }
  if (lsFlag === false || cli.overageEnabled === false) {
    return { overageEnabled: false, source: lsFlag === false ? "ls_probe" : "cli_settings" };
  }
  return { overageEnabled: null, source: cli.source || "unavailable" };
}
