/**
 * Automatic `personal_bypass` detector.
 *
 * When a user switches Antigravity to their personal Google account, this guard derives
 * `HMAC-SHA256(car_blind_salt, lower(activeEmail))` strictly in memory (never persisted or sent).
 * If it does not match the seat's bound `account_blind_id`, the plugin enters `personal_bypass`
 * and sends **0 bytes** to SubCon-Hub while keeping local usage completely unrestricted.
 */
import { computeAccountBlindId, validateHex64 } from "./crypto.mjs";

export function evaluateAccountContext({
  config,
  activeEmail = "",
  activeBlindId = "",
  failClosedOnMissingIdentity = false,
}) {
  if (!config || !config.account_blind_id) {
    return {
      mode: "unbound",
      matched: false,
      networkAllowed: false,
      reason: "plugin_not_claimed",
    };
  }

  const boundBlind = String(config.account_blind_id).trim().toLowerCase();
  let candidateBlind = "";

  if (String(activeBlindId || "").trim()) {
    candidateBlind = validateHex64(activeBlindId, "activeBlindId");
  } else if (String(activeEmail || "").trim()) {
    if (!config.car_blind_salt) {
      throw new Error("Cannot verify activeEmail without car_blind_salt in local config");
    }
    candidateBlind = computeAccountBlindId(config.car_blind_salt, activeEmail);
  } else {
    if (failClosedOnMissingIdentity) {
      return {
        mode: "unknown_bypass",
        matched: false,
        networkAllowed: false,
        reason: "identity_unverified_zero_network",
      };
    }
    // No active account switch signal supplied -> treat as currently operating on the bound seat.
    return {
      mode: "family_bound",
      matched: true,
      networkAllowed: true,
      reason: "bound_seat_active",
    };
  }

  if (candidateBlind !== boundBlind) {
    return {
      mode: "personal_bypass",
      matched: false,
      networkAllowed: false,
      reason: "personal_account_detected_zero_network",
    };
  }

  return {
    mode: "family_bound",
    matched: true,
    networkAllowed: true,
    reason: "bound_seat_verified",
  };
}
