import type { DnsRecordItem } from "../shared/types";

/**
 * Official Cloudflare Anycast IPv4 ranges (https://www.cloudflare.com/ips-v4 + 1.1.1.0/24, 1.0.0.0/24)
 */
const CF_IPV4_CIDRS: [number, number][] = [
  cidr4("173.245.48.0", 20),
  cidr4("103.21.244.0", 22),
  cidr4("103.22.200.0", 22),
  cidr4("103.31.4.0", 22),
  cidr4("141.101.64.0", 18),
  cidr4("108.162.192.0", 18),
  cidr4("190.93.240.0", 20),
  cidr4("188.114.96.0", 20),
  cidr4("197.234.240.0", 22),
  cidr4("198.41.128.0", 17),
  cidr4("162.158.0.0", 15),
  cidr4("104.16.0.0", 13),
  cidr4("104.24.0.0", 14),
  cidr4("172.64.0.0", 13),
  cidr4("131.0.72.0", 22),
  cidr4("1.1.1.0", 24),
  cidr4("1.0.0.0", 24)
];

/**
 * Official Cloudflare Anycast IPv6 prefixes (https://www.cloudflare.com/ips-v6)
 */
const CF_IPV6_PREFIXES: { words: number[]; prefixBits: number }[] = [
  cidr6("2400:cb00::", 32),
  cidr6("2606:4700::", 32),
  cidr6("2803:f800::", 32),
  cidr6("2405:b500::", 32),
  cidr6("2405:8100::", 32),
  cidr6("2a06:98c0::", 29),
  cidr6("2c0f:f248::", 32)
];

const CF_ASNS = new Set([13335, 209242, 132892, 395747, 394536, 14789]);

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

function cidr4(ip: string, bits: number): [number, number] {
  const base = ipv4ToUint32(ip) ?? 0;
  const mask = bits === 0 ? 0 : (~((1 << (32 - bits)) - 1)) >>> 0;
  return [(base & mask) >>> 0, mask];
}

function parseIpv6Words(ip: string): number[] | null {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!clean.includes(":")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fillCount = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (fillCount < 0) return null;
  const groups = [...left, ...Array<string>(fillCount).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const words: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    words.push(parseInt(g, 16));
  }
  return words;
}

function cidr6(prefix: string, prefixBits: number): { words: number[]; prefixBits: number } {
  return {
    words: parseIpv6Words(prefix) || [0, 0, 0, 0, 0, 0, 0, 0],
    prefixBits
  };
}

export function isCloudflareIPv4(ip: string): boolean {
  const num = ipv4ToUint32(ip);
  if (num === null) return false;
  for (const [net, mask] of CF_IPV4_CIDRS) {
    if (((num & mask) >>> 0) === net) return true;
  }
  return false;
}

export function isCloudflareIPv6(ip: string): boolean {
  const words = parseIpv6Words(ip);
  if (!words) return false;
  for (const entry of CF_IPV6_PREFIXES) {
    let rem = entry.prefixBits;
    let match = true;
    for (let i = 0; i < 8 && rem > 0; i++) {
      const take = Math.min(16, rem);
      const mask = take === 16 ? 0xffff : (~((1 << (16 - take)) - 1)) & 0xffff;
      if ((words[i] & mask) !== (entry.words[i] & mask)) {
        match = false;
        break;
      }
      rem -= take;
    }
    if (match) return true;
  }
  return false;
}

export function isCloudflareIp(ip: string): boolean {
  return ip.includes(":") ? isCloudflareIPv6(ip) : isCloudflareIPv4(ip);
}

const CF_HOST_SUFFIXES = [
  ".workers.dev",
  ".pages.dev",
  ".cdn.cloudflare.net",
  ".cloudflare.com",
  ".cloudflare.net",
  ".cloudflarestream.com",
  ".r2.dev",
  ".trycloudflare.com"
];

/**
 * Determines whether the target hostname is genuinely proxied/served by Cloudflare Edge,
 * as opposed to merely having cf-ray / server: cloudflare injected by our own Worker's outbound fetch() proxy.
 */
export function isTargetServedByCloudflare(params: {
  hostname: string;
  aRecords: DnsRecordItem[];
  aaaaRecords: DnsRecordItem[];
  cnames: DnsRecordItem[];
  asn?: number | null;
}): boolean {
  const host = params.hostname.toLowerCase();
  if (
    host === "cloudflare.com" ||
    CF_HOST_SUFFIXES.some((suf) => host.endsWith(suf))
  ) {
    return true;
  }
  if (
    params.cnames.some((c) => {
      const d = c.data.toLowerCase();
      return d === "cloudflare.com" || CF_HOST_SUFFIXES.some((suf) => d.endsWith(suf));
    })
  ) {
    return true;
  }
  if (params.aRecords.some((r) => isCloudflareIPv4(r.data))) {
    return true;
  }
  if (params.aaaaRecords.some((r) => isCloudflareIPv6(r.data))) {
    return true;
  }
  if (params.asn && CF_ASNS.has(params.asn)) {
    return true;
  }
  return false;
}
