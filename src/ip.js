// IPv4 / IPv6 / CIDR matching for the allowlist, the deny list and the gate.
// Ported from the owner's employees portal (src/ip.js): parse to bytes and compare
// bytes, never string prefixes ("10.1.2.3".startsWith("10.1.2") also matches 10.1.20.0).
//  - An IPv4-mapped IPv6 address (::ffff:a.b.c.d) collapses to its four IPv4 bytes.
//  - A /0 prefix is refused everywhere: it would match the whole internet.

function v4(str) {
  const parts = str.split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return null;
    const v = Number(parts[i]);
    if (v > 255) return null;
    out[i] = v;
  }
  return out;
}

function v6(str) {
  const pct = str.indexOf("%");
  if (pct >= 0) str = str.slice(0, pct);
  const lastColon = str.lastIndexOf(":");
  if (lastColon >= 0 && str.slice(lastColon + 1).includes(".")) {
    const b = v4(str.slice(lastColon + 1));
    if (!b) return null;
    str = `${str.slice(0, lastColon + 1)}${((b[0] << 8) | b[1]).toString(16)}:${((b[2] << 8) | b[3]).toString(16)}`;
  }
  const dbl = str.indexOf("::");
  let head, tail;
  if (dbl >= 0) {
    if (str.indexOf("::", dbl + 1) >= 0) return null;
    const h = str.slice(0, dbl), t = str.slice(dbl + 2);
    head = h ? h.split(":") : [];
    tail = t ? t.split(":") : [];
    if (head.length + tail.length > 7) return null;
  } else {
    head = str.split(":");
    tail = [];
    if (head.length !== 8) return null;
  }
  const groups = head.concat(new Array(8 - head.length - tail.length).fill("0"), tail);
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) return null;
    const v = parseInt(groups[i], 16);
    out[i * 2] = v >> 8;
    out[i * 2 + 1] = v & 255;
  }
  return out;
}

export function ipToBytes(ip) {
  if (typeof ip !== "string") return null;
  ip = ip.trim();
  if (!ip) return null;
  return ip.includes(":") ? v6(ip) : v4(ip);
}

export function normalizeIp(ip) {
  const b = ipToBytes(ip);
  if (!b || b.length !== 16) return b;
  for (let i = 0; i < 10; i++) if (b[i] !== 0) return b;
  return b[10] === 255 && b[11] === 255 ? b.slice(12) : b;
}

// A bare IP as `cidr` is an exact match. Mixing families never matches.
export function matchesCidr(ip, cidr) {
  cidr = String(cidr ?? "").trim();
  if (!cidr) return false;
  const slash = cidr.lastIndexOf("/");
  const net = normalizeIp(slash >= 0 ? cidr.slice(0, slash) : cidr);
  const addr = normalizeIp(ip);
  if (!net || !addr || net.length !== addr.length) return false;
  let bits = net.length * 8;
  if (slash >= 0) {
    const b = cidr.slice(slash + 1);
    if (!/^\d{1,3}$/.test(b)) return false;
    bits = Number(b);
    if (bits < 1 || bits > net.length * 8) return false;
  }
  const whole = bits >> 3;
  for (let i = 0; i < whole; i++) if (net[i] !== addr[i]) return false;
  const rem = bits & 7;
  if (rem) {
    const m = (255 << (8 - rem)) & 255;
    if ((net[whole] & m) !== (addr[whole] & m)) return false;
  }
  return true;
}

// Why an address or range typed by staff is refused, or null when it is fine.
export function cidrProblem(input) {
  const s = String(input ?? "").trim();
  if (!s) return "Enter an address or range.";
  if (s.length > 49) return "That is too long to be an address or range.";
  const slash = s.lastIndexOf("/");
  const net = ipToBytes(slash >= 0 ? s.slice(0, slash) : s);
  if (!net) return `"${s}" is not an IPv4 or IPv6 address.`;
  if (slash >= 0) {
    const b = s.slice(slash + 1);
    if (!/^\d{1,3}$/.test(b)) return `"/${b}" is not a prefix length.`;
    const bits = Number(b);
    if (bits === 0) return "A /0 range is the whole internet. Use a narrower range.";
    if (bits > net.length * 8) return `An ${net.length === 4 ? "IPv4" : "IPv6"} prefix is at most /${net.length * 8}.`;
  }
  return null;
}
