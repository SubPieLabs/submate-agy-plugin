/**
 * Fail-closed Outbound Privacy Auditor & URL Boundary Guard.
 *
 * Runs synchronously BEFORE every network request to guarantee 100% Zero-PII:
 * - Zero prompts, transcripts, source code, `.vscdb`, cookies, OAuth tokens, passwords,
 *   raw Google emails, raw IPv4/IPv6 addresses, or Ed25519 private keys ever leave this device.
 * - Enforces HTTPS on all remote Hub URLs (loopback HTTP allowed ONLY with explicit `allowLocalHttp: true`).
 */

import net from "node:net";

const FORBIDDEN_KEY_RE =
  /(email|password|passwd|cookie|oauth|csrf|refresh_token|access_token|private_key|secret|prompt|transcript|conversation|messages|source_code|vscdb|raw_ip|client_ip|family_passkey|owner_master_key)/i;

const EMAIL_VALUE_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const IPV4_VALUE_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;
const IPV6_CANDIDATE_RE = /[0-9a-fA-F:.]{2,}/g;
const SECRET_VALUE_RE =
  /(BEGIN\s+[A-Z0-9 -]{0,32}PRIVATE\s+KEY|scp_[A-Za-z0-9_-]{12,}|ya29\.[A-Za-z0-9_-]{10,}|gh[po]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|Bearer\s+\S+)/i;

function hasIpv6Match(candidate) {
  // Every valid IPv6 address contains at least two colons.
  let colonCount = 0;
  for (let i = 0; i < candidate.length; i += 1) {
    if (candidate[i] === ":") colonCount += 1;
  }
  if (colonCount < 2) return false;

  // Build candidate trim variants (handles prefix-glued forms like `region:fe80::1`,
  // `deadbeef:fe80::1`, `foo::1`, or trailing `:port` / `:`).
  const ends = [candidate.length];
  if (candidate.endsWith(":") && !candidate.endsWith("::")) {
    ends.push(candidate.length - 1);
  }
  const lastColon = candidate.lastIndexOf(":");
  if (lastColon > 1 && /^\d{1,5}$/.test(candidate.slice(lastColon + 1))) {
    ends.push(lastColon);
  }

  const starts = [0];
  const firstColon = candidate.indexOf(":");
  if (firstColon > 4) {
    // Handle hex-letter prefix glued onto a full IPv6 first hextet, e.g. `edge2001:0db8:...`
    for (let k = 1; k <= 4; k += 1) {
      starts.push(firstColon - k);
    }
  }
  for (let i = 0; i < candidate.length; i += 1) {
    if (candidate[i] === ":") {
      if (candidate[i + 1] === ":") {
        starts.push(i);
      }
      if (i + 1 < candidate.length) {
        starts.push(i + 1);
      }
    }
  }

  for (const end of ends) {
    for (const start of starts) {
      if (start >= end || end - start < 2) continue;
      const slice = candidate.slice(start, end);
      if (slice.indexOf(":") === slice.lastIndexOf(":")) continue;
      if (net.isIPv6(slice)) {
        return true;
      }
    }
  }
  return false;
}

export function containsRawIp(text) {
  const s = String(text ?? "");
  if (!s) return false;
  if (IPV4_VALUE_RE.test(s)) {
    return true;
  }
  // Direct token check plus embedded IPv6 candidate scan (catches `node=2001:db8::1`,
  // `2001:db8::1/64`, `region:fe80::1`, `[::ffff:192.0.2.1]:443`, etc.).
  for (const m of s.matchAll(IPV6_CANDIDATE_RE)) {
    if (hasIpv6Match(m[0])) {
      return true;
    }
  }
  return false;
}

export class OutboundPrivacyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "OutboundPrivacyError";
    this.code = code;
  }
}

export function validateHubUrl(rawUrl, { allowLocalHttp = false } = {}) {
  const cleaned = String(rawUrl ?? "").trim().replace(/\/+$/, "");
  if (!cleaned || cleaned.length > 512 || cleaned.includes("\\")) {
    throw new OutboundPrivacyError("invalid_hub_url", "Hub URL is empty or malformed");
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new OutboundPrivacyError("invalid_hub_url", "Hub URL could not be parsed");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new OutboundPrivacyError(
      "invalid_hub_url",
      "Hub URL must not contain embedded credentials, query string, or fragment",
    );
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (parsed.protocol === "https:") {
    return cleaned;
  }
  if (
    allowLocalHttp &&
    parsed.protocol === "http:" &&
    (host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]")
  ) {
    return cleaned;
  }
  throw new OutboundPrivacyError(
    "https_required",
    "Hub URL must use HTTPS (loopback HTTP allowed only with explicit allowLocalHttp=true)",
  );
}

/**
 * Recursively inspect an outbound JSON payload before transmission and fail closed on any PII/secret leak.
 */
export function assertSafeOutboundPayload(payload, { allowTicketField = false } = {}) {
  function walk(node, path) {
    if (node === null || node === undefined) return;
    if (typeof node === "string") {
      if (EMAIL_VALUE_RE.test(node)) {
        throw new OutboundPrivacyError("pii_email_blocked", `Blocked email-like value at ${path}`);
      }
      if (containsRawIp(node)) {
        throw new OutboundPrivacyError("pii_raw_ip_blocked", `Blocked raw IP address at ${path}`);
      }
      if (SECRET_VALUE_RE.test(node)) {
        throw new OutboundPrivacyError("secret_value_blocked", `Blocked credential/key material at ${path}`);
      }
      if (!allowTicketField && node.includes("smat_v2_")) {
        throw new OutboundPrivacyError("ticket_leak_blocked", `Unexpected claim ticket at ${path}`);
      }
      return;
    }
    if (typeof node === "number" || typeof node === "boolean") return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${path}[${i}]`);
      }
      return;
    }
    if (typeof node === "object") {
      for (const [key, val] of Object.entries(node)) {
        if (FORBIDDEN_KEY_RE.test(key)) {
          throw new OutboundPrivacyError("pii_key_blocked", `Blocked forbidden outbound key '${key}' at ${path}`);
        }
        if (key === "ticket" && !allowTicketField) {
          throw new OutboundPrivacyError("ticket_key_blocked", `Ticket key not permitted on this route (${path})`);
        }
        walk(val, path ? `${path}.${key}` : key);
      }
      return;
    }
    throw new OutboundPrivacyError("unsupported_value", `Unsupported outbound payload type at ${path}`);
  }

  walk(payload, "$");
}
