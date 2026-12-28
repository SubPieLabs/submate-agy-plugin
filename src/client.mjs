/**
 * Zero-PII HTTP client for SubCon-Hub v2 (`/api/v2/agent/claim-seat`, `/budget`, `/usage/sync`).
 *
 * Security invariants:
 * - Every outbound payload passes `assertSafeOutboundPayload()` BEFORE `fetch()`.
 * - All post-claim calls sign the exact 7-line `subcon-v2-sig-v1` canonical string with local Ed25519 key.
 * - Redirects are disabled (`redirect: "error"`), and remote URLs require HTTPS.
 * - Automatic `personal_bypass`: if local active account != bound `account_blind_id`, 0 bytes are sent.
 */
import {
  computeAccountBlindId,
  deriveE2eeKeyFromPasskey,
  encryptE2eeBlob,
  generateDeviceId,
  generateEd25519Keypair,
  parseJoinInput,
  signV2AgentRequest,
  validateCarBlindSalt,
  validateCarId,
  validateDeviceId,
  validateHex64,
  validateTenantId,
  validateTicket,
} from "./crypto.mjs";
import { evaluateDesensitizedEgress } from "./egress-probe.mjs";
import { assertSafeOutboundPayload, serializeAndAuditOutboundJson, validateHubUrl } from "./outbound-auditor.mjs";
import { evaluateAccountContext } from "./personal-guard.mjs";
import { PluginStateStore } from "./state-store.mjs";

export const PLUGIN_VERSION = "0.2.0";
export const MAX_HUB_RESPONSE_BYTES = 256 * 1024;

export class HubClientError extends Error {
  constructor(status, code, message, body = null) {
    super(message || `Hub request failed (${code})`);
    this.name = "HubClientError";
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

export class HubV2AgentClient {
  constructor({ stateDir, fetchImpl = globalThis.fetch, clockMs = () => Date.now(), requestTimeoutMs = 10_000 } = {}) {
    this.store = new PluginStateStore(stateDir);
    this.fetchImpl = fetchImpl;
    this.clockMs = clockMs;
    this.requestTimeoutMs = requestTimeoutMs;
  }

  _auditOutboundRequest({ query = null, headers = null, body = null, allowTicketField = false }) {
    assertSafeOutboundPayload(
      {
        ...(query ? { query } : {}),
        ...(headers ? { headers } : {}),
        ...(body !== null ? { body } : {}),
      },
      { allowTicketField },
    );
  }

  async _readResponseTextBounded(resp) {
    const cl = Number(resp.headers?.get?.("content-length") || 0);
    if (Number.isFinite(cl) && cl > MAX_HUB_RESPONSE_BYTES) {
      throw new HubClientError(
        413,
        "response_too_large",
        `Hub response exceeds ${MAX_HUB_RESPONSE_BYTES} byte limit`,
      );
    }
    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_HUB_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw new HubClientError(
            413,
            "response_too_large",
            `Hub response exceeds ${MAX_HUB_RESPONSE_BYTES} byte limit`,
          );
        }
        chunks.push(Buffer.from(value));
      }
      return Buffer.concat(chunks).toString("utf8");
    }
    const text = await resp.text();
    if (Buffer.byteLength(text, "utf8") > MAX_HUB_RESPONSE_BYTES) {
      throw new HubClientError(
        413,
        "response_too_large",
        `Hub response exceeds ${MAX_HUB_RESPONSE_BYTES} byte limit`,
      );
    }
    return text;
  }

  async _fetchJson(url, { method, headers = {}, rawBody = null, timeoutMs = this.requestTimeoutMs }) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("Hub request timed out")), timeoutMs);
    timer.unref?.();
    let resp;
    let text;
    try {
      resp = await this.fetchImpl(url, {
        method,
        headers: { ...headers },
        body: rawBody !== null && method !== "GET" ? rawBody : undefined,
        redirect: "error",
        signal: controller.signal,
      });
      text = await this._readResponseTextBounded(resp);
    } finally {
      clearTimeout(timer);
    }
    let parsed = {};
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new HubClientError(resp.status, "invalid_json", "Hub returned non-JSON response");
      }
    }
    if (!resp.ok) {
      const code = String(parsed?.error || `http_${resp.status}`);
      const msg = String(parsed?.message || `Hub HTTP ${resp.status} (${code})`);
      throw new HubClientError(resp.status, code, msg, parsed);
    }
    return parsed;
  }

  /**
   * Claim a seat or add a second device via one-time `smat_v2_...` ticket (or `submate-agy://claim?...` URI).
   * Raw email (if passed) is hashed locally with `carBlindSalt` and NEVER transmitted or saved!
   */
  async claimSeat({
    joinInput = "",
    hubUrl = "",
    ticket = "",
    carBlindSalt = "",
    tenantId = "",
    accountEmail = "",
    accountBlindId = "",
    deviceId = "",
    clientVersion = PLUGIN_VERSION,
    e2eePasskey = "",
    e2eeSeatLabel = "",
    allowLocalHttp = false,
    timeoutMs = this.requestTimeoutMs,
  }) {
    const parsedJoin = joinInput ? parseJoinInput(joinInput) : { hubUrl: "", ticket: "", salt: "", tenantId: "" };
    const effectiveHub = validateHubUrl(hubUrl || parsedJoin.hubUrl, { allowLocalHttp });
    const effectiveTicket = validateTicket(ticket || parsedJoin.ticket);
    const effectiveSalt = validateCarBlindSalt(carBlindSalt || parsedJoin.salt || "", { allowEmpty: true });
    const effectiveTenant = validateTenantId(tenantId || parsedJoin.tenantId || "", { allowEmpty: true });

    let resolvedBlindId;
    if (String(accountBlindId || "").trim()) {
      resolvedBlindId = validateHex64(accountBlindId, "account_blind_id");
    } else if (String(accountEmail || "").trim()) {
      if (!effectiveSalt) {
        throw new Error("carBlindSalt (--salt or URI ?salt=) is required to derive local account_blind_id from email");
      }
      resolvedBlindId = computeAccountBlindId(effectiveSalt, accountEmail);
    } else {
      throw new Error("Either accountBlindId or local accountEmail (+ carBlindSalt) is required");
    }

    // Always generate a fresh Ed25519 keypair + device_id per claim for clean epoch/car isolation.
    const { privateKeyPem, publicKeySpkiB64 } = generateEd25519Keypair();
    const existingCfg = this.store.loadConfig();
    const effectiveDeviceId = validateDeviceId(deviceId || generateDeviceId());

    const body = {
      ticket: effectiveTicket,
      device_id: effectiveDeviceId,
      public_key_spki_b64: publicKeySpkiB64,
      account_blind_id: resolvedBlindId,
      client_version: clientVersion,
    };

    if (e2eePasskey && e2eeSeatLabel) {
      if (!effectiveSalt) {
        throw new Error("carBlindSalt is required to encrypt e2ee_seat_label_blob");
      }
      const key = deriveE2eeKeyFromPasskey(e2eePasskey, effectiveSalt);
      body.e2ee_seat_label_blob = encryptE2eeBlob(e2eeSeatLabel, key);
    }

    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };

    // Hard Zero-PII gate on serialized bytes & headers BEFORE network call
    const rawJson = serializeAndAuditOutboundJson(body, { allowTicketField: true });
    this._auditOutboundRequest({ headers, body: null, allowTicketField: true });
    const rawBody = Buffer.from(rawJson, "utf8");
    let res;
    try {
      res = await this._fetchJson(`${effectiveHub}/api/v2/agent/claim-seat`, {
        method: "POST",
        headers,
        rawBody,
        timeoutMs,
      });
    } catch (err) {
      if (err instanceof HubClientError) {
        const hintMap = {
          ticket_expired: "该 24 小时上车码已过期，请回 SubMate 订单页或联系团长重新提取新的上车码后再试。",
          ticket_already_consumed: "该一次性上车码已被使用，请确认是否已绑定或回 SubMate 订单页重新提取新码。",
          ticket_revoked: "该上车码已被作废，请回 SubMate 订单页或联系团长重新提取最新上车码。",
          seat_already_occupied:
            "该席位已被绑定：如需绑定第二台设备请使用团长签发的增绑设备码（add_device）；如需更换成员请联系团长处理。",
        };
        const hint = hintMap[err.code];
        if (hint) {
          throw new HubClientError(err.status, err.code, `${hint} (${err.code})`, err.body);
        }
      }
      throw err;
    }

    this.store.savePrivateKeyPem(privateKeyPem);
    const savedConfig = this.store.saveConfig({
      hub_url: effectiveHub,
      allow_local_http: Boolean(allowLocalHttp),
      tenant_id: res.tenant_id || effectiveTenant || "standalone",
      car_id: res.car_id,
      seat_number: res.seat_number,
      seat_label: res.seat_label || `${res.seat_number}号席`,
      seat_epoch: res.seat_epoch,
      allocation_id: res.allocation_id || 0,
      device_id: res.device_id || effectiveDeviceId,
      account_blind_id: resolvedBlindId,
      car_blind_salt: res.car_blind_salt || effectiveSalt,
      privacy_mode: res.privacy_mode || "zero_pii",
      key_epoch: res.key_epoch || 1,
      access_policy: "authorized",
      lifecycle_state: "active",
      remote_host_fingerprint: res.remote_host_fingerprint || "",
      entitlement_state: res.entitlement_state || "unknown",
      last_plan_tier: res.last_plan_tier || "unknown",
      guard_policy: res.guard_policy || null,
      shared_credits: res.shared_credits || { enabled: false },
      enforcement_matrix: res.enforcement_matrix || null,
      last_budgets: res.budgets || [],
      cooldown: res.cooldown || null,
      egress_policy: existingCfg?.egress_policy || { enabled: false },
      claimed_at_ms: this.clockMs(),
      updated_at_ms: this.clockMs(),
    });
    return { ok: true, config: savedConfig, response: res };
  }

  _requireBoundState() {
    const config = this.store.loadConfig();
    const privateKeyPem = this.store.loadPrivateKeyPem();
    if (!config || !privateKeyPem) {
      throw new Error("Plugin is not claimed yet. Run `submate-agy claim` first.");
    }
    return { config, privateKeyPem };
  }

  _markRevokedIfNeeded(config, err) {
    if (err instanceof HubClientError && err.status === 401 && (err.code === "device_not_active" || err.code === "seat_epoch_revoked")) {
      this.store.saveConfig({
        ...config,
        lifecycle_state: "evicted_or_revoked",
        updated_at_ms: this.clockMs(),
      });
    }
  }

  async checkHealth({ timeoutMs = this.requestTimeoutMs } = {}) {
    const config = this.store.loadConfig();
    if (!config?.hub_url) {
      return { ok: false, error: "not_claimed" };
    }
    const safeHub = validateHubUrl(config.hub_url, { allowLocalHttp: Boolean(config.allow_local_http) });
    return await this._fetchJson(`${safeHub}/api/v2/healthz`, {
      method: "GET",
      headers: { Accept: "application/json" },
      timeoutMs,
    });
  }

  async fetchBudget({ activeEmail = "", activeBlindId = "", timeoutMs = this.requestTimeoutMs } = {}) {
    const { config, privateKeyPem } = this._requireBoundState();
    const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
    if (ctx.mode === "personal_bypass") {
      return {
        ok: true,
        mode: "personal_bypass",
        networkBytesSent: 0,
        budgets: [],
      };
    }

    // Audit raw outbound identifiers first so tampered config.json raises OutboundPrivacyError fail-closed
    this._auditOutboundRequest({
      query: { car_id: config.car_id, account_blind_id: config.account_blind_id },
      headers: {
        "X-SubCon-Device-Id": config.device_id,
        ...(config.tenant_id ? { "X-Hub-Tenant-Id": config.tenant_id } : {}),
      },
      body: null,
      allowTicketField: false,
    });

    const safeHub = validateHubUrl(config.hub_url, { allowLocalHttp: Boolean(config.allow_local_http) });
    const safeCarId = validateCarId(config.car_id);
    const safeBlindId = validateHex64(config.account_blind_id, "account_blind_id");
    const safeDeviceId = validateDeviceId(config.device_id);
    const safeTenantId = validateTenantId(config.tenant_id || "", { allowEmpty: true });

    const query = {
      car_id: safeCarId,
      account_blind_id: safeBlindId,
    };
    const pathAndQuery = `/api/v2/agent/budget?car_id=${encodeURIComponent(safeCarId)}&account_blind_id=${encodeURIComponent(safeBlindId)}`;
    const authHeaders = signV2AgentRequest({
      privateKeyPem,
      method: "GET",
      pathAndQuery,
      deviceId: safeDeviceId,
      timestampMs: this.clockMs(),
      rawBody: Buffer.alloc(0),
    });
    const headers = {
      Accept: "application/json",
      ...authHeaders,
    };
    if (safeTenantId) {
      headers["X-Hub-Tenant-Id"] = safeTenantId;
    }

    // Hard Zero-PII gate on ALL outbound query params & headers BEFORE network call
    this._auditOutboundRequest({ query, headers, body: null, allowTicketField: false });

    try {
      const res = await this._fetchJson(`${safeHub}${pathAndQuery}`, { method: "GET", headers, timeoutMs });
      this.store.saveConfig({
        ...config,
        seat_epoch: res.seat_epoch ?? config.seat_epoch,
        access_policy: res.access_policy ?? config.access_policy,
        lifecycle_state: res.lifecycle_state ?? config.lifecycle_state,
        key_epoch: res.key_epoch ?? config.key_epoch,
        remote_host_fingerprint: res.remote_host_fingerprint ?? config.remote_host_fingerprint ?? "",
        entitlement_state: res.entitlement_state ?? config.entitlement_state ?? "unknown",
        last_plan_tier: res.last_plan_tier ?? config.last_plan_tier ?? "unknown",
        guard_policy: res.guard_policy ?? config.guard_policy ?? null,
        shared_credits: res.shared_credits ?? config.shared_credits ?? { enabled: false },
        enforcement_matrix: res.enforcement_matrix ?? config.enforcement_matrix ?? null,
        last_budgets: res.budgets ?? config.last_budgets,
        cooldown: res.cooldown ?? config.cooldown,
        updated_at_ms: this.clockMs(),
      });
      return { ok: true, mode: "family_bound", ...res };
    } catch (err) {
      this._markRevokedIfNeeded(config, err);
      throw err;
    }
  }

  async syncUsage({
    buckets = [],
    integrityStatus = "ok",
    overageEnabled = null,
    sharedCreditsRemaining = null,
    planTier = null,
    lsSignedInBound = null,
    clientVersion = PLUGIN_VERSION,
    activeEmail = "",
    activeBlindId = "",
    egressPolicy = null,
    egressProbeFn = null,
    timeoutMs = this.requestTimeoutMs,
  } = {}) {
    const { config, privateKeyPem } = this._requireBoundState();
    const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
    if (ctx.mode === "personal_bypass") {
      return {
        ok: true,
        mode: "personal_bypass",
        networkBytesSent: 0,
        budgets: [],
      };
    }

    const effEgressPolicy = egressPolicy || config.egress_policy || { enabled: false };
    const egressResult = await evaluateDesensitizedEgress({
      egressPolicy: effEgressPolicy,
      probeFn: egressProbeFn,
      fetchImpl: this.fetchImpl,
      timeoutMs: Math.min(timeoutMs, 5000),
    });

    // Audit raw outbound identifiers first so tampered config.json raises OutboundPrivacyError fail-closed
    this._auditOutboundRequest({
      headers: {
        "X-SubCon-Device-Id": config.device_id,
        ...(config.tenant_id ? { "X-Hub-Tenant-Id": config.tenant_id } : {}),
      },
      body: { car_id: config.car_id, account_blind_id: config.account_blind_id },
      allowTicketField: false,
    });

    const safeCarId = validateCarId(config.car_id);
    const safeBlindId = validateHex64(config.account_blind_id, "account_blind_id");
    const safeDeviceId = validateDeviceId(config.device_id);
    const safeTenantId = validateTenantId(config.tenant_id || "", { allowEmpty: true });

    const cleanPlanTier =
      typeof planTier === "string" && ["unknown", "free", "pro", "ultra"].includes(planTier.trim().toLowerCase())
        ? planTier.trim().toLowerCase()
        : null;

    const payload = {
      car_id: safeCarId,
      account_blind_id: safeBlindId,
      client_version: clientVersion,
      integrity_status: integrityStatus,
      egress_label: egressResult.egress_label,
      egress_matched: egressResult.egress_matched,
      ...(typeof overageEnabled === "boolean" ? { overage_enabled: overageEnabled } : {}),
      ...(cleanPlanTier !== null ? { plan_tier: cleanPlanTier } : {}),
      ...(typeof lsSignedInBound === "boolean" ? { ls_signed_in_bound: lsSignedInBound } : {}),
      ...(config.shared_credits?.enabled === true &&
      typeof sharedCreditsRemaining === "number" &&
      Number.isInteger(sharedCreditsRemaining) &&
      sharedCreditsRemaining >= 0
        ? { shared_credits_remaining: sharedCreditsRemaining }
        : {}),
      buckets,
    };

    // Serialize FIRST, then audit final JSON bytes (prevents `.toJSON()` TOCTOU)
    const rawJson = serializeAndAuditOutboundJson(payload, { allowTicketField: false });
    const rawBody = Buffer.from(rawJson, "utf8");
    const safeHub = validateHubUrl(config.hub_url, { allowLocalHttp: Boolean(config.allow_local_http) });
    const pathAndQuery = "/api/v2/agent/usage/sync";
    const authHeaders = signV2AgentRequest({
      privateKeyPem,
      method: "POST",
      pathAndQuery,
      deviceId: safeDeviceId,
      timestampMs: this.clockMs(),
      rawBody,
    });
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
      ...authHeaders,
    };
    if (safeTenantId) {
      headers["X-Hub-Tenant-Id"] = safeTenantId;
    }

    // Hard Zero-PII gate on outbound headers BEFORE network call
    this._auditOutboundRequest({ headers, body: null, allowTicketField: false });

    try {
      const res = await this._fetchJson(`${safeHub}${pathAndQuery}`, {
        method: "POST",
        headers,
        rawBody,
        timeoutMs,
      });
      this.store.saveConfig({
        ...config,
        seat_epoch: res.seat_epoch ?? config.seat_epoch,
        access_policy: res.access_policy ?? config.access_policy,
        lifecycle_state: res.lifecycle_state ?? config.lifecycle_state,
        entitlement_state: res.entitlement_state ?? config.entitlement_state ?? "unknown",
        last_plan_tier: res.last_plan_tier ?? config.last_plan_tier ?? "unknown",
        guard_policy: res.guard_policy ?? config.guard_policy ?? null,
        shared_credits: res.shared_credits ?? config.shared_credits ?? { enabled: false },
        last_budgets: res.budgets ?? config.last_budgets,
        last_egress: egressResult.enabled ? egressResult : (config.last_egress ?? egressResult),
        updated_at_ms: this.clockMs(),
      });
      return { ok: true, mode: "family_bound", egress: egressResult, ...res };
    } catch (err) {
      this._markRevokedIfNeeded(config, err);
      throw err;
    }
  }

  /**
   * Submit a member temporary quota borrow request (`POST /api/v2/agent/quota-requests`).
   * Passes strict Zero-PII `outbound-auditor` BEFORE sending so raw emails/IPs in `reason` fail closed locally.
   */
  async requestQuotaBorrow({
    bucketId,
    requestedPpm,
    reason = "temporary_burst",
    activeEmail = "",
    activeBlindId = "",
    timeoutMs = this.requestTimeoutMs,
  } = {}) {
    const { config, privateKeyPem } = this._requireBoundState();
    const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
    if (ctx.mode === "personal_bypass") {
      return {
        ok: true,
        mode: "personal_bypass",
        networkBytesSent: 0,
      };
    }

    const cleanBucket = String(bucketId || "").trim().toLowerCase();
    if (!["3p-5h", "3p-weekly", "gemini-5h", "gemini-weekly"].includes(cleanBucket)) {
      throw new Error("bucketId must be one of: 3p-5h, 3p-weekly, gemini-5h, gemini-weekly");
    }
    const cleanPpm = Number(requestedPpm);
    if (!Number.isInteger(cleanPpm) || cleanPpm < 10_000 || cleanPpm > 500_000) {
      throw new Error("requestedPpm must be an integer between 10000 (1%) and 500000 (50%)");
    }
    const cleanReason = String(reason || "temporary_burst").trim().slice(0, 160) || "temporary_burst";

    this._auditOutboundRequest({
      headers: {
        "X-SubCon-Device-Id": config.device_id,
        ...(config.tenant_id ? { "X-Hub-Tenant-Id": config.tenant_id } : {}),
      },
      body: { car_id: config.car_id, account_blind_id: config.account_blind_id, reason: cleanReason },
      allowTicketField: false,
    });

    const safeCarId = validateCarId(config.car_id);
    const safeBlindId = validateHex64(config.account_blind_id, "account_blind_id");
    const safeDeviceId = validateDeviceId(config.device_id);
    const safeTenantId = validateTenantId(config.tenant_id || "", { allowEmpty: true });

    const payload = {
      car_id: safeCarId,
      account_blind_id: safeBlindId,
      bucket_id: cleanBucket,
      requested_ppm: cleanPpm,
      reason: cleanReason,
    };
    const rawJson = serializeAndAuditOutboundJson(payload, { allowTicketField: false });
    const rawBody = Buffer.from(rawJson, "utf8");
    const safeHub = validateHubUrl(config.hub_url, { allowLocalHttp: Boolean(config.allow_local_http) });
    const pathAndQuery = "/api/v2/agent/quota-requests";
    const authHeaders = signV2AgentRequest({
      privateKeyPem,
      method: "POST",
      pathAndQuery,
      deviceId: safeDeviceId,
      timestampMs: this.clockMs(),
      rawBody,
    });
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
      ...authHeaders,
    };
    if (safeTenantId) {
      headers["X-Hub-Tenant-Id"] = safeTenantId;
    }

    this._auditOutboundRequest({ headers, body: null, allowTicketField: false });

    try {
      const res = await this._fetchJson(`${safeHub}${pathAndQuery}`, {
        method: "POST",
        headers,
        rawBody,
        timeoutMs,
      });
      return { ok: true, mode: "family_bound", ...res };
    } catch (err) {
      this._markRevokedIfNeeded(config, err);
      throw err;
    }
  }

  /**
   * List this seat's current-window quota borrow requests (`GET /api/v2/agent/quota-requests`).
   */
  async listQuotaRequests({ bucketId = "", activeEmail = "", activeBlindId = "", timeoutMs = this.requestTimeoutMs } = {}) {
    const { config, privateKeyPem } = this._requireBoundState();
    const ctx = evaluateAccountContext({ config, activeEmail, activeBlindId });
    if (ctx.mode === "personal_bypass") {
      return { ok: true, mode: "personal_bypass", networkBytesSent: 0, requests: [] };
    }

    const cleanBucket = String(bucketId || "").trim().toLowerCase();
    if (cleanBucket && !["3p-5h", "3p-weekly", "gemini-5h", "gemini-weekly"].includes(cleanBucket)) {
      throw new Error("bucketId must be one of: 3p-5h, 3p-weekly, gemini-5h, gemini-weekly");
    }

    const safeHub = validateHubUrl(config.hub_url, { allowLocalHttp: Boolean(config.allow_local_http) });
    const safeCarId = validateCarId(config.car_id);
    const safeBlindId = validateHex64(config.account_blind_id, "account_blind_id");
    const safeDeviceId = validateDeviceId(config.device_id);
    const safeTenantId = validateTenantId(config.tenant_id || "", { allowEmpty: true });

    const query = {
      car_id: safeCarId,
      account_blind_id: safeBlindId,
      ...(cleanBucket ? { bucket_id: cleanBucket } : {}),
    };
    let pathAndQuery = `/api/v2/agent/quota-requests?car_id=${encodeURIComponent(safeCarId)}&account_blind_id=${encodeURIComponent(safeBlindId)}`;
    if (cleanBucket) {
      pathAndQuery += `&bucket_id=${encodeURIComponent(cleanBucket)}`;
    }
    const authHeaders = signV2AgentRequest({
      privateKeyPem,
      method: "GET",
      pathAndQuery,
      deviceId: safeDeviceId,
      timestampMs: this.clockMs(),
      rawBody: Buffer.alloc(0),
    });
    const headers = { Accept: "application/json", ...authHeaders };
    if (safeTenantId) {
      headers["X-Hub-Tenant-Id"] = safeTenantId;
    }

    this._auditOutboundRequest({ query, headers, body: null, allowTicketField: false });

    try {
      const res = await this._fetchJson(`${safeHub}${pathAndQuery}`, { method: "GET", headers, timeoutMs });
      return { ok: true, mode: "family_bound", ...res };
    } catch (err) {
      this._markRevokedIfNeeded(config, err);
      throw err;
    }
  }
}
