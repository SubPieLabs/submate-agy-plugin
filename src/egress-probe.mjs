/**
 * Optional Unified Desensitized Egress Probe (single-plugin convergence).
 *
 * Privacy invariants:
 * - Disabled by default unless explicitly enabled in local egress policy.
 * - Matches raw egress IP/country ONLY inside local memory against expected allowlists/CIDRs.
 * - Emits ONLY coarse `{ egress_label, egress_matched }` — NEVER stores, logs, or uploads raw IPv4/IPv6!
 */
import dns from "node:dns/promises";
import net from "node:net";
import { OutboundPrivacyError, containsRawIp, validateHubUrl } from "./outbound-auditor.mjs";

export const MAX_EGRESS_RESPONSE_BYTES = 256 * 1024;

function ipv4ToInt(ip) {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

export function ipv6ToBigInt(rawIp) {
  const clean = String(rawIp ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (!net.isIPv6(clean)) return null;

  const halves = clean.split("::");
  if (halves.length > 2) return null;

  function expandPart(part) {
    if (!part) return [];
    const pieces = part.split(":");
    const groups = [];
    for (let i = 0; i < pieces.length; i += 1) {
      const piece = pieces[i];
      if (piece.includes(".")) {
        if (i !== pieces.length - 1) return null;
        const v4 = ipv4ToInt(piece);
        if (v4 === null) return null;
        groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(piece)) return null;
        groups.push(parseInt(piece, 16));
      }
    }
    return groups;
  }

  const left = expandPart(halves[0]);
  if (left === null) return null;
  let full;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    full = left;
  } else {
    const right = expandPart(halves[1]);
    if (right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    full = [...left, ...new Array(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const g of full) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

export function ipMatchesCidr(ip, cidr) {
  const cleanIp = String(ip ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0];
  const [rawNet, prefixStr] = String(cidr ?? "").trim().split("/");
  const netAddr = String(rawNet ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0];
  if (!netAddr || prefixStr === undefined) return false;

  if (net.isIPv4(cleanIp) && net.isIPv4(netAddr)) {
    const bits = Number(prefixStr);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const ipInt = ipv4ToInt(cleanIp);
    const netInt = ipv4ToInt(netAddr);
    if (ipInt === null || netInt === null) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipInt & mask) === (netInt & mask);
  }

  if (net.isIPv6(cleanIp) && net.isIPv6(netAddr)) {
    const bits = Number(prefixStr);
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
    const ipBig = ipv6ToBigInt(cleanIp);
    const netBig = ipv6ToBigInt(netAddr);
    if (ipBig === null || netBig === null) return false;
    if (bits === 0) return true;
    const shift = BigInt(128 - bits);
    return (ipBig >> shift) === (netBig >> shift);
  }
  return false;
}

const BLOCKED_V4_CIDRS = [
  "0.0.0.0/8",       // Current network
  "10.0.0.0/8",      // RFC1918
  "100.64.0.0/10",   // CGNAT
  "127.0.0.0/8",     // Loopback
  "169.254.0.0/16",  // Link-local / Cloud IMDS (169.254.169.254)
  "172.16.0.0/12",   // RFC1918
  "192.168.0.0/16",  // RFC1918
  "198.18.0.0/15",   // Clash/Mihomo fake-ip & benchmark range
  "224.0.0.0/4",     // Multicast
  "240.0.0.0/4",     // Reserved
];

const BLOCKED_V6_CIDRS = [
  "::/128",          // Unspecified
  "::1/128",         // Loopback
  "::/96",           // Deprecated IPv4-compatible IPv6
  "64:ff9b::/96",    // NAT64 well-known prefix
  "2002::/16",       // 6to4
  "fc00::/7",        // Unique local (ULA)
  "fe80::/10",       // Link-local
  "ff00::/8",        // Multicast
];

export function isPrivateOrMetadataIp(ip) {
  const clean = String(ip ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (net.isIPv4(clean)) {
    return BLOCKED_V4_CIDRS.some((cidr) => ipMatchesCidr(clean, cidr));
  }
  if (net.isIPv6(clean)) {
    if (BLOCKED_V6_CIDRS.some((cidr) => ipMatchesCidr(clean, cidr))) {
      return true;
    }
    // Check IPv4-mapped IPv6 (`::ffff:169.254.169.254` or `::ffff:a9fe:a9fe`)
    if (ipMatchesCidr(clean, "::ffff:0:0/96")) {
      const big = ipv6ToBigInt(clean);
      if (big !== null) {
        const low32 = Number(big & 0xffffffffn);
        const mappedV4 = `${(low32 >>> 24) & 255}.${(low32 >>> 16) & 255}.${(low32 >>> 8) & 255}.${low32 & 255}`;
        return BLOCKED_V4_CIDRS.some((cidr) => ipMatchesCidr(mappedV4, cidr));
      }
    }
  }
  return false;
}

export async function assertSafeEgressProbeUrl(probeUrl, { allowLocalHttp = false, resolveDns = true } = {}) {
  const safeUrl = validateHubUrl(probeUrl, { allowLocalHttp });
  const parsed = new URL(safeUrl);
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  const isLoopbackHost = host === "127.0.0.1" || host === "localhost" || host === "::1";

  if (allowLocalHttp && isLoopbackHost) {
    return safeUrl;
  }

  if (
    host === "localhost" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata" ||
    host === "metadata.google.internal"
  ) {
    throw new OutboundPrivacyError("ssrf_host_blocked", `Blocked private/metadata egress probe host '${host}'`);
  }

  if (net.isIP(host) !== 0) {
    if (isPrivateOrMetadataIp(host)) {
      throw new OutboundPrivacyError("ssrf_ip_blocked", `Blocked private/metadata egress probe IP '${host}'`);
    }
    return safeUrl;
  }

  if (resolveDns) {
    const records = await dns.lookup(host, { all: true });
    for (const rec of records) {
      if (isPrivateOrMetadataIp(rec.address)) {
        throw new OutboundPrivacyError(
          "ssrf_dns_blocked",
          `Blocked egress probe host resolving to private/metadata IP`,
        );
      }
    }
  }
  return safeUrl;
}

function sanitizeCoarseLabel(raw) {
  const str = String(raw ?? "").trim();
  if (!str) return "egress-checked";
  // Split on whitespace AND punctuation (including `_`) that can glue raw IPv4/IPv6
  const tokens = str
    .split(/[\s_=,;|?&()[\]{}]+/)
    .filter(Boolean)
    .map((tok) => (containsRawIp(tok) ? "masked" : tok));
  const cleaned = tokens
    .join(" ")
    .replace(/[0-9]{1,3}(?:\.[0-9]{1,3}){3}/g, "masked")
    .replace(/[^A-Za-z0-9._:/ -]/g, "")
    .trim()
    .slice(0, 64);
  if (!cleaned || containsRawIp(cleaned)) {
    return "egress-masked";
  }
  return cleaned;
}

async function readResponseTextBounded(resp, maxBytes = MAX_EGRESS_RESPONSE_BYTES) {
  const cl = Number(resp.headers?.get?.("content-length") || 0);
  if (Number.isFinite(cl) && cl > maxBytes) {
    throw new Error(`Egress probe response exceeds ${maxBytes} bytes`);
  }
  if (resp.body && typeof resp.body.getReader === "function") {
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Egress probe response exceeds ${maxBytes} bytes`);
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks).toString("utf8");
  }
  const text = await resp.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new Error(`Egress probe response exceeds ${maxBytes} bytes`);
  }
  return text;
}

export async function defaultHttpsEgressProbe(
  probeUrl,
  { fetchImpl = globalThis.fetch, allowLocalHttp = false, resolveDns = fetchImpl === globalThis.fetch, timeoutMs = 5000 } = {},
) {
  const safeUrl = await assertSafeEgressProbeUrl(probeUrl, { allowLocalHttp, resolveDns });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("Egress probe timed out")), timeoutMs);
  timer.unref?.();
  try {
    const resp = await fetchImpl(safeUrl, {
      method: "GET",
      redirect: "error",
      headers: { Accept: "application/json", Connection: "close" },
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`Egress probe HTTP ${resp.status}`);
    }
    const text = await readResponseTextBounded(resp, MAX_EGRESS_RESPONSE_BYTES);
    const data = JSON.parse(text);
    return {
      ip: typeof data.ip === "string" ? data.ip.trim() : "",
      country: typeof data.country === "string" ? data.country.trim().toUpperCase() : "",
      nodeLabel: typeof data.node_label === "string" ? data.node_label.trim() : "",
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Evaluate optional egress policy locally and return ONLY desensitized `{ enabled, egress_label, egress_matched }`.
 */
export async function evaluateDesensitizedEgress({
  egressPolicy,
  probeFn = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 5000,
}) {
  if (!egressPolicy || !egressPolicy.enabled) {
    return { enabled: false, egress_label: "", egress_matched: null };
  }

  let observed;
  try {
    if (typeof probeFn === "function") {
      observed = await probeFn();
    } else if (egressPolicy.probeUrl) {
      observed = await defaultHttpsEgressProbe(egressPolicy.probeUrl, {
        fetchImpl,
        allowLocalHttp: Boolean(egressPolicy.allowLocalHttp),
        timeoutMs,
      });
    } else {
      return { enabled: true, egress_label: "egress-unconfigured", egress_matched: null };
    }
  } catch {
    return { enabled: true, egress_label: "egress-probe-unavailable", egress_matched: null };
  }

  const rawIp = String(observed?.ip ?? "").trim();
  const country = String(observed?.country ?? "").trim().toUpperCase();
  const nodeLabel = String(observed?.nodeLabel ?? "").trim();

  const expectedIps = Array.isArray(egressPolicy.expectedIps) ? egressPolicy.expectedIps : [];
  const expectedCidrs = Array.isArray(egressPolicy.expectedCidrs) ? egressPolicy.expectedCidrs : [];
  const expectedCountries = Array.isArray(egressPolicy.expectedCountries)
    ? egressPolicy.expectedCountries.map((c) => String(c).trim().toUpperCase())
    : [];
  const expectedNodeLabel = String(egressPolicy.expectedNodeLabel ?? "").trim();

  let matched = true;
  let hasConstraint = false;

  if (expectedIps.length > 0 || expectedCidrs.length > 0) {
    hasConstraint = true;
    const ipHit =
      (rawIp && expectedIps.includes(rawIp)) ||
      (rawIp && expectedCidrs.some((cidr) => ipMatchesCidr(rawIp, cidr)));
    if (!ipHit) matched = false;
  }
  if (expectedCountries.length > 0) {
    hasConstraint = true;
    if (!country || !expectedCountries.includes(country)) matched = false;
  }
  if (expectedNodeLabel) {
    hasConstraint = true;
    if (!nodeLabel || nodeLabel.toLowerCase() !== expectedNodeLabel.toLowerCase()) matched = false;
  }

  // Raw IP is strictly discarded here; emit ONLY safe coarse label!
  const safeLabel = sanitizeCoarseLabel(
    nodeLabel || (matched && expectedNodeLabel ? expectedNodeLabel : "") || (country ? `region:${country}` : "egress-masked"),
  );
  return {
    enabled: true,
    egress_label: safeLabel,
    egress_matched: hasConstraint ? matched : true,
  };
}
