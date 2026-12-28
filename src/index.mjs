/**
 * Public ESM entrypoint for `submate-agy-plugin` (MIT License, zero external runtime dependencies).
 */
export { HubClientError, HubV2AgentClient, MAX_HUB_RESPONSE_BYTES, PLUGIN_VERSION } from "./client.mjs";
export {
  checkNodeVersion,
  formatBorrowReceipt,
  formatFcHelp,
  formatFcStatus,
  formatMicroUsd,
  parseBorrowPercentToPpm,
  runFcDoctor,
} from "./commands.mjs";
export {
  EMPTY_BODY_SHA256_HEX,
  SIG_SCHEME_V2,
  buildCanonicalV2SignatureBytes,
  computeAccountBlindId,
  decryptE2eeBlob,
  deriveE2eeKeyFromPasskey,
  derivePublicKeySpkiB64,
  encryptE2eeBlob,
  generateDeviceId,
  generateEd25519Keypair,
  generateNonce,
  parseJoinInput,
  sha256Hex,
  signV2AgentRequest,
  validateCarBlindSalt,
  validateCarId,
  validateDeviceId,
  validateHex64,
  validateTenantId,
  validateTicket,
} from "./crypto.mjs";
export {
  MAX_EGRESS_RESPONSE_BYTES,
  assertSafeEgressProbeUrl,
  defaultHttpsEgressProbe,
  evaluateDesensitizedEgress,
  ipMatchesCidr,
  ipv6ToBigInt,
  isPrivateOrMetadataIp,
} from "./egress-probe.mjs";
export { evaluateLocalGuardrail } from "./guard.mjs";
export {
  DEFAULT_HOOK_BUDGET_MS,
  DEFAULT_HOOK_HUB_TIMEOUT_MS,
  DEFAULT_HOOK_LS_TIMEOUT_MS,
  DEFAULT_IDENTITY_CACHE_TTL_MS,
  defaultPassThroughOutput,
  handleHookEvent,
} from "./hook-runner.mjs";
export {
  MAX_LS_RESPONSE_BYTES,
  POOL_TOTAL_PPM,
  VALID_PLAN_TIERS,
  classifyModelToBucketGroup,
  extractSanitizedPlanTier,
  extractSanitizedQuotaBuckets,
  probeLocalLanguageServer,
  resolveEnvLsConnection,
  validateLoopbackLsUrl,
} from "./ls-probe.mjs";
export {
  OutboundPrivacyError,
  assertSafeOutboundPayload,
  containsRawIp,
  serializeAndAuditOutboundJson,
  validateHubUrl,
} from "./outbound-auditor.mjs";
export {
  MAX_DESKTOP_SETTINGS_BYTES,
  MAX_SETTINGS_BYTES,
  MAX_SHARED_CREDITS_VALUE,
  detectLocalOverageState,
  extractLsOverageAndCredits,
  inspectCliOverageSetting,
  inspectDesktopOverageSetting,
  resolveCliSettingsPath,
  resolveDesktopSettingsPath,
  stripJsoncCommentsAndTrailingCommas,
} from "./overage-guard.mjs";
export { evaluateAccountContext } from "./personal-guard.mjs";
export { PluginStateStore, resolveStateDir } from "./state-store.mjs";
export {
  MAX_INCREMENTAL_SCAN_BYTES,
  computeTokenCostMicroUsd,
  extractNumericUsageFromRecord,
  meterTranscriptIncremental,
  resolveModelPricing,
} from "./transcript-meter.mjs";
