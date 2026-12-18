// Turnstile 白名单：配置 IP/CIDR 列表，命中后该请求视为未启用 Turnstile。
// 匹配依据是 Cloudflare 边缘写入的 CF-Connecting-IP，不信任客户端可控头。

function parseIPv4(input) {
  const parts = String(input || '').trim().split('.');
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    bytes.push(value);
  }
  return bytes;
}

function parseIPv6(input) {
  let text = String(input || '').trim().toLowerCase();
  if (!text) return null;
  const zoneIndex = text.indexOf('%');
  if (zoneIndex >= 0) text = text.slice(0, zoneIndex);
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    if (lastColon < 0) return null;
    const v4 = parseIPv4(text.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    text = text.slice(0, lastColon + 1) + hi + ':' + lo;
  }
  const doubleColon = text.split('::');
  if (doubleColon.length > 2) return null;
  const head = doubleColon[0] ? doubleColon[0].split(':') : [];
  const tail = doubleColon.length === 2 && doubleColon[1] ? doubleColon[1].split(':') : [];
  if (doubleColon.length === 1) {
    if (head.length !== 8) return null;
  } else if (head.length + tail.length >= 8) {
    return null;
  }
  const groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  if (groups.length !== 8) return null;
  const bytes = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    const value = parseInt(group, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return bytes;
}

function parseAddress(value) {
  const text = String(value || '').trim();
  if (!text) return null;
  if (text.includes(':')) {
    const bytes = parseIPv6(text);
    return bytes ? { bytes, family: 6 } : null;
  }
  const bytes = parseIPv4(text);
  return bytes ? { bytes, family: 4 } : null;
}

function normalizeEntry(entry) {
  const trimmed = String(entry || '').trim();
  if (!trimmed) return '';
  const slash = trimmed.indexOf('/');
  const base = (slash >= 0 ? trimmed.slice(0, slash) : trimmed).trim();
  const prefixText = slash >= 0 ? trimmed.slice(slash + 1).trim() : '';
  const parsed = parseAddress(base);
  if (!parsed) return '';
  if (slash >= 0) {
    if (!/^\d{1,3}$/.test(prefixText)) return '';
    const prefix = Number(prefixText);
    if (prefix < 0 || prefix > (parsed.family === 4 ? 32 : 128)) return '';
    return `${base}/${prefix}`;
  }
  return base;
}

export function normalizeTurnstileWhitelist(value) {
  const raw = Array.isArray(value) ? value.join(',') : String(value ?? '');
  const seen = new Set();
  const out = [];
  for (const part of raw.split(/[\s,;]+/)) {
    const normalized = normalizeEntry(part);
    if (!normalized || seen.has(normalized)) continue;
    seen.add(normalized);
    out.push(normalized);
  }
  return out.join(', ');
}

function prefixMatch(a, b, prefix) {
  if (a.length !== b.length) return false;
  const fullBytes = Math.floor(prefix / 8);
  for (let i = 0; i < fullBytes; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  const remaining = prefix % 8;
  if (remaining) {
    const mask = (0xff << (8 - remaining)) & 0xff;
    if ((a[fullBytes] & mask) !== (b[fullBytes] & mask)) return false;
  }
  return true;
}

export function isIpInWhitelist(ip, whitelist) {
  const normalized = normalizeTurnstileWhitelist(whitelist);
  if (!normalized) return false;
  const target = parseAddress(ip);
  if (!target) return false;
  for (const entry of normalized.split(', ')) {
    const slash = entry.indexOf('/');
    const base = slash >= 0 ? entry.slice(0, slash) : entry;
    const prefix = slash >= 0 ? Number(entry.slice(slash + 1)) : (target.family === 4 ? 32 : 128);
    const candidate = parseAddress(base);
    if (!candidate || candidate.family !== target.family) continue;
    if (prefixMatch(target.bytes, candidate.bytes, prefix)) return true;
  }
  return false;
}

export function isTurnstileWhitelisted(request, sys) {
  const ip = (request?.headers?.get?.('CF-Connecting-IP') || '').trim();
  if (!ip) return false;
  return isIpInWhitelist(ip, sys?.turnstile_whitelist);
}
