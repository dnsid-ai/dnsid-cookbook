// Which destinations an evidence fetch may connect to. An identity names its own document hosts, before the caller has
// been authenticated, so every address a host resolves to must be public, and the URL must be HTTPS on 443 to a DNS
// name. The list of non-public addresses is the DNSid SDK transport's own (`isUnsafeIp` in @dnsid-ai/transport 0.37.0),
// plus NAT64 (64:ff9b::/96, checked as its embedded IPv4; 64:ff9b:1::/48, local use) and site-local fec0::/10, which
// that list doesn't cover. Unlike the SDK's function, anything that doesn't parse as an address counts as unsafe.

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** Parses a dotted-decimal IPv4 address without leading zeros; null if it isn't one. */
export function parseIpv4(text) {
  if (typeof text !== "string" || !IPV4.test(text)) return null;
  return text.split(".").map(Number);
}

/** Parses an IPv6 address (optionally with an embedded IPv4 tail) into 16 bytes; null if it isn't one. */
export function parseIpv6(text) {
  if (typeof text !== "string" || !text.includes(":") || text.includes("%")) return null;
  let normalized = text;
  const lastColon = text.lastIndexOf(":");
  const tail = text.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4(tail);
    if (!v4) return null;
    normalized = `${text.slice(0, lastColon + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = normalized.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (halves.length === 2 && missing < 1) return null;
  const groups = halves.length === 2 ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (groups.length !== 8) return null;
  const bytes = [];
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    const value = Number.parseInt(group, 16);
    bytes.push((value >> 8) & 255, value & 255);
  }
  return bytes;
}

function isUnsafeIpv4Octets([a, b, c]) {
  return a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224;
}

const allZero = (bytes, from, to) => bytes.slice(from, to).every(byte => byte === 0);

function isUnsafeIpv6Bytes(bytes) {
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) addresses are checked as IPv4.
  if (allZero(bytes, 0, 10) && bytes[10] === 255 && bytes[11] === 255) return isUnsafeIpv4Octets(bytes.slice(12));
  if (allZero(bytes, 0, 12)) return isUnsafeIpv4Octets(bytes.slice(12));
  // NAT64 well-known prefix 64:ff9b::/96: the embedded IPv4 address decides. Local-use 64:ff9b:1::/48 is refused.
  if (bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b) {
    if (allZero(bytes, 4, 12)) return isUnsafeIpv4Octets(bytes.slice(12));
    if (bytes[4] === 0x00 && bytes[5] === 0x01) return true;
  }
  const [first, second] = bytes;
  return (first & 0xfe) === 0xfc ||                                   // fc00::/7 unique local
    (first === 0xfe && (second & 0xc0) === 0x80) ||                   // fe80::/10 link-local
    (first === 0xfe && (second & 0xc0) === 0xc0) ||                   // fec0::/10 site-local (deprecated)
    first === 0xff ||                                                 // ff00::/8 multicast
    (first === 0x20 && second === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) || // 2001:db8::/32 documentation
    (first === 0x20 && second === 0x02) ||                            // 2002::/16 6to4
    (first === 0x20 && second === 0x01 && bytes[2] === 0x00 && bytes[3] === 0x00);   // 2001::/32 Teredo
}

/** True unless `text` is a well-formed public IPv4 or IPv6 address. */
export function isUnsafeAddress(text) {
  const v4 = parseIpv4(text);
  if (v4) return isUnsafeIpv4Octets(v4);
  const v6 = parseIpv6(text);
  if (v6) return isUnsafeIpv6Bytes(v6);
  return true;
}

/** True when `text` is any IPv4 or IPv6 literal (with or without brackets). */
export function isIpLiteral(text) {
  const host = text.startsWith("[") && text.endsWith("]") ? text.slice(1, -1) : text;
  return parseIpv4(host) !== null || parseIpv6(host) !== null || /^[0-9.]+$/.test(host) || host.includes(":");
}

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** True for a lowercase, multi-label DNS name that is not an address, `localhost`, or a single label. */
export function isPublicDnsName(host) {
  if (typeof host !== "string" || host.length === 0 || host.length > 253) return false;
  if (host !== host.toLowerCase() || host.endsWith(".")) return false;
  if (isIpLiteral(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2 || !labels.every(label => LABEL.test(label))) return false;
  if (host === "localhost" || host.endsWith(".localhost")) return false;
  return !/^\d+$/.test(labels[labels.length - 1]);
}

/** A backend `target` for a validated address and port: IPv6 in brackets. */
export function backendTarget(address, port) {
  return parseIpv6(address) ? `[${address}]:${port}` : `${address}:${port}`;
}
