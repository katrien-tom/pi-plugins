import { isIP } from "node:net";

const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function parseIpv4NumberPart(part: string): number | undefined {
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const v = Number.parseInt(part.slice(2), 16);
    return Number.isSafeInteger(v) && v >= 0 ? v : undefined;
  }
  if (/^0[0-7]+$/.test(part)) {
    const v = Number.parseInt(part, 8);
    return Number.isSafeInteger(v) && v >= 0 ? v : undefined;
  }
  if (/^(?:0|[1-9][0-9]*)$/.test(part)) {
    const v = Number.parseInt(part, 10);
    return Number.isSafeInteger(v) && v >= 0 ? v : undefined;
  }
  return undefined;
}

/**
 * Canonicalizes dotted/shorthand IPv4 representations (`127.1`, `2130706433`, `0x7f.0.0.1`)
 * into standard dotted-quad form, returning undefined for ordinary hostnames.
 */
function tryCanonicalizeIpv4(host: string): string | undefined {
  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4) {
    return undefined;
  }
  const nums: number[] = [];
  for (const part of parts) {
    const n = parseIpv4NumberPart(part);
    if (n === undefined) {
      return undefined;
    }
    nums.push(n);
  }
  let value: number;
  if (nums.length === 1) {
    if (nums[0]! > 0xffffffff) return undefined;
    value = nums[0]!;
  } else if (nums.length === 2) {
    if (nums[0]! > 0xff || nums[1]! > 0xffffff) return undefined;
    value = ((nums[0]! << 24) >>> 0) + nums[1]!;
  } else if (nums.length === 3) {
    if (nums[0]! > 0xff || nums[1]! > 0xff || nums[2]! > 0xffff) return undefined;
    value = ((nums[0]! << 24) >>> 0) + (nums[1]! << 16) + nums[2]!;
  } else {
    if (nums.some((n) => n > 0xff)) return undefined;
    value = ((nums[0]! << 24) >>> 0) + (nums[1]! << 16) + (nums[2]! << 8) + nums[3]!;
  }
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ].join(".");
}

/**
 * Canonicalizes IPv6 literals via WHATWG URL parsing (RFC 5952 compression)
 * and unwraps IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` / `::ffff:7f00:1` -> `127.0.0.1`).
 */
function tryCanonicalizeIpv6(host: string): string | undefined {
  if (isIP(host) !== 6) {
    return undefined;
  }
  let canonical: string;
  try {
    const parsed = new URL(`http://[${host}]/`).hostname;
    canonical = parsed.startsWith("[") && parsed.endsWith("]") ? parsed.slice(1, -1) : parsed;
  } catch {
    canonical = host.toLowerCase();
  }
  const mappedDotted = canonical.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mappedDotted?.[1] && isIP(mappedDotted[1]) === 4) {
    return mappedDotted[1];
  }
  const mappedHex = canonical.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (mappedHex?.[1] && mappedHex?.[2]) {
    const hi = Number.parseInt(mappedHex[1], 16);
    const lo = Number.parseInt(mappedHex[2], 16);
    return [(hi >>> 8) & 0xff, hi & 0xff, (lo >>> 8) & 0xff, lo & 0xff].join(".");
  }
  return canonical;
}

export function normalizeNetworkHost(rawHost: string): string {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  if (!host) {
    return "";
  }
  const ipv6 = tryCanonicalizeIpv6(host);
  if (ipv6 !== undefined) {
    return ipv6;
  }
  const ipv4 = tryCanonicalizeIpv4(host);
  if (ipv4 !== undefined) {
    return ipv4;
  }
  return host;
}

export function isValidNetworkHost(rawHost: string): boolean {
  const trimmed = rawHost.trim();
  if (!trimmed || trimmed.length > 253 || /[\s/*?\0]/.test(trimmed)) {
    return false;
  }
  const stripped =
    trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (isIP(stripped) !== 0) {
    return true;
  }
  if (stripped.includes(":")) {
    return false;
  }
  const withoutTrailingDot = stripped.endsWith(".") ? stripped.slice(0, -1) : stripped;
  if (!withoutTrailingDot) {
    return false;
  }
  if (tryCanonicalizeIpv4(withoutTrailingDot) !== undefined) {
    return true;
  }
  return withoutTrailingDot.split(".").every((label) => HOST_LABEL_RE.test(label));
}

export function isValidDenyDomainPattern(pattern: string): boolean {
  const trimmed = pattern.trim().toLowerCase();
  if (!trimmed || trimmed.includes("/") || trimmed.includes(" ") || trimmed.includes("\0")) {
    return false;
  }
  if (trimmed.startsWith("*.")) {
    const rest = trimmed.slice(2);
    if (!rest || rest.includes("*") || rest.includes(":") || !rest.includes(".")) {
      return false;
    }
    // Disallow wildcard patterns over IPv4 numeric suffixes (e.g. `*.0.0.1`)
    const labels = (rest.endsWith(".") ? rest.slice(0, -1) : rest).split(".");
    if (labels.every((label) => /^\d+$/.test(label))) {
      return false;
    }
    return labels.every((label) => HOST_LABEL_RE.test(label));
  }
  if (trimmed.includes("*")) {
    return false;
  }
  return isValidNetworkHost(trimmed);
}

export function normalizeDenyDomainPattern(pattern: string): string {
  const trimmed = pattern.trim().toLowerCase();
  if (trimmed.startsWith("*.")) {
    const rest = trimmed.slice(2).replace(/\.$/, "");
    return `*.${rest}`;
  }
  return normalizeNetworkHost(trimmed);
}

export function matchesDomainDenyRule(host: string, rule: string): boolean {
  const normHost = normalizeNetworkHost(host);
  const normRule = normalizeDenyDomainPattern(rule);
  if (!normHost || !normRule) {
    return false;
  }
  if (normRule.startsWith("*.")) {
    if (isIP(normHost) !== 0) {
      return false;
    }
    const baseDomain = normRule.slice(2);
    // Subdomain wildcard strictly excludes the bare domain itself
    return normHost.length > baseDomain.length + 1 && normHost.endsWith(`.${baseDomain}`);
  }
  return normHost === normRule;
}

export function isValidNetworkPort(port: unknown): port is number {
  return typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function formatHostPort(host: string, port: number): string {
  const normalized = normalizeNetworkHost(host);
  return normalized.includes(":") ? `[${normalized}]:${port}` : `${normalized}:${port}`;
}

export function validateNetworkHostPort(
  rawHost: string,
  rawPort: number | undefined,
): { readonly host: string; readonly port: number; readonly targetKey: string } | undefined {
  if (typeof rawHost !== "string" || !isValidNetworkHost(rawHost)) {
    return undefined;
  }
  if (!isValidNetworkPort(rawPort)) {
    return undefined;
  }
  const host = normalizeNetworkHost(rawHost);
  return {
    host,
    port: rawPort,
    targetKey: formatHostPort(host, rawPort),
  };
}

export function isLoopbackHost(rawHost: string): boolean {
  const host = normalizeNetworkHost(rawHost);
  if (host === "localhost" || host.endsWith(".localhost") || host === "::1" || host === "0.0.0.0") {
    return true;
  }
  return isIP(host) === 4 && host.startsWith("127.");
}
