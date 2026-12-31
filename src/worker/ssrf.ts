import { parse as parseTld } from "tldts";

export interface NormalizedTargetInput {
  rawInput: string;
  url: URL;
  hadExplicitScheme: boolean;
  hadUserInfoTrick: boolean;
  userInfoValue: string | null;
}

export function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Link-local & Cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & Reserved
  return false;
}

export function isPrivateIPv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!ip) return true;
  if (ip === "::1" || ip === "::" || ip === "0:0:0:0:0:0:0:1" || ip === "0:0:0:0:0:0:0:0") {
    return true;
  }
  if (
    ip.startsWith("fc") ||
    ip.startsWith("fd") ||
    ip.startsWith("fe8") ||
    ip.startsWith("fe9") ||
    ip.startsWith("fea") ||
    ip.startsWith("feb") ||
    ip.startsWith("ff") ||
    ip.startsWith("2001:db8:")
  ) {
    return true;
  }
  if (ip.startsWith("::ffff:")) {
    const tail = ip.slice(7);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(tail)) {
      return isPrivateIPv4(tail);
    }
    return true;
  }
  return false;
}

export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host) return true;
  if (
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host === "metadata.google.internal" ||
    host === "metadata" ||
    host === "instance-data" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".lan")
  ) {
    return true;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return isPrivateIPv4(host);
  }
  if (host.includes(":")) {
    return isPrivateIPv6(host);
  }
  // Reject bare single-label hostnames without public suffix (e.g. intranet hostnames)
  if (!host.includes(".")) {
    return true;
  }
  return false;
}

export function normalizeInputUrl(rawInput: string, selfHost?: string): NormalizedTargetInput {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("조사할 URL 또는 도메인을 입력해주세요.");
  }
  if (trimmed.length > 2048) {
    throw new Error("URL 길이가 너무 깁니다 (최대 2048자).");
  }

  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  const hadExplicitScheme = Boolean(schemeMatch);
  if (schemeMatch) {
    const proto = schemeMatch[1].toLowerCase();
    if (proto !== "http" && proto !== "https") {
      throw new Error(`지원하지 않는 프로토콜입니다 (${proto}://). http:// 또는 https:// URL만 분석할 수 있습니다.`);
    }
  }

  const withScheme = hadExplicitScheme ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error("올바른 URL 또는 도메인 형식이 아닙니다.");
  }

  let hadUserInfoTrick = false;
  let userInfoValue: string | null = null;
  if (parsed.username || parsed.password) {
    hadUserInfoTrick = true;
    userInfoValue = decodeURIComponent(parsed.username);
    parsed.username = "";
    parsed.password = "";
  }

  if (isBlockedHostname(parsed.hostname)) {
    throw new Error("로컬 네트워크, 사설 IP 또는 내부 호스트는 보안상 조사할 수 없습니다.");
  }

  if (
    selfHost &&
    parsed.hostname.toLowerCase() === selfHost.toLowerCase() &&
    parsed.pathname.startsWith("/api/")
  ) {
    throw new Error("inspect.huny.dev 자체 API 엔드포인트는 재귀 호출 방지를 위해 조사할 수 없습니다.");
  }

  const tldInfo = parseTld(parsed.hostname, { allowPrivateDomains: true });
  if (!tldInfo.isIp && !tldInfo.publicSuffix) {
    throw new Error(`유효한 공개 도메인 접미사(TLD)를 확인할 수 없습니다 (${parsed.hostname}).`);
  }

  return {
    rawInput: trimmed,
    url: parsed,
    hadExplicitScheme,
    hadUserInfoTrick,
    userInfoValue
  };
}

export function validateRedirectTargetUrl(targetUrlStr: string, selfHost?: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(targetUrlStr);
  } catch {
    throw new Error("리다이렉트 대상 URL이 유효하지 않습니다.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`허용되지 않은 리다이렉트 프로토콜입니다 (${parsed.protocol}).`);
  }
  parsed.username = "";
  parsed.password = "";
  if (isBlockedHostname(parsed.hostname)) {
    throw new Error(`사설 또는 내부 호스트로의 리다이렉트가 차단되었습니다 (${parsed.hostname}).`);
  }
  if (
    selfHost &&
    parsed.hostname.toLowerCase() === selfHost.toLowerCase() &&
    parsed.pathname.startsWith("/api/")
  ) {
    throw new Error("재귀 API 리다이렉트가 차단되었습니다.");
  }
  return parsed;
}

interface DohQuickResponse {
  Answer?: { name: string; type: number; TTL: number; data: string }[];
}

/**
 * Resolves A & AAAA records over Cloudflare DoH before fetching to block DNS rebinding to private IPs.
 */
export async function assertSafeResolvedDns(hostname: string): Promise<{
  ipv4: string[];
  ipv6: string[];
}> {
  const clean = hostname.replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) {
    if (isPrivateIPv4(clean)) {
      throw new Error("사설 IPv4 주소는 보안상 접근이 차단됩니다.");
    }
    return { ipv4: [clean], ipv6: [] };
  }
  if (clean.includes(":")) {
    if (isPrivateIPv6(clean)) {
      throw new Error("사설 IPv6 주소는 보안상 접근이 차단됩니다.");
    }
    return { ipv4: [], ipv6: [clean] };
  }

  const queryType = async (type: "A" | "AAAA", numType: number): Promise<string[]> => {
    try {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(clean)}&type=${type}`,
        {
          headers: { Accept: "application/dns-json" },
          signal: AbortSignal.timeout(2500)
        }
      );
      if (!res.ok) return [];
      const data = (await res.json()) as DohQuickResponse;
      return (data.Answer || [])
        .filter((a) => a.type === numType)
        .map((a) => a.data.trim());
    } catch {
      return [];
    }
  };

  const [ipv4, ipv6] = await Promise.all([queryType("A", 1), queryType("AAAA", 28)]);

  for (const ip of ipv4) {
    if (isPrivateIPv4(ip)) {
      throw new Error(`도메인(${clean})이 사설/내부 IPv4 주소(${ip})로 해석되어 접근이 차단되었습니다.`);
    }
  }
  for (const ip of ipv6) {
    if (isPrivateIPv6(ip)) {
      throw new Error(`도메인(${clean})이 사설/내부 IPv6 주소(${ip})로 해석되어 접근이 차단되었습니다.`);
    }
  }

  return { ipv4, ipv6 };
}

/**
 * Decodes ASCII Punycode domain labels (xn--...) to Unicode for human inspection.
 */
export function punycodeToUnicodeHostname(hostname: string): {
  unicodeHostname: string;
  isPunycode: boolean;
} {
  const lower = hostname.toLowerCase();
  const isPunycode = lower.split(".").some((label) => label.startsWith("xn--"));
  if (!isPunycode) {
    return { unicodeHostname: hostname, isPunycode: false };
  }
  try {
    const decoded = lower
      .split(".")
      .map((label) => (label.startsWith("xn--") ? decodePunycodeLabel(label.slice(4)) : label))
      .join(".");
    return { unicodeHostname: decoded, isPunycode: true };
  } catch {
    return { unicodeHostname: hostname, isPunycode: true };
  }
}

function decodePunycodeLabel(input: string): string {
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  let bias = 72;
  let n = 128;
  let i = 0;

  const output: number[] = [];
  const basicEnd = input.lastIndexOf("-");
  if (basicEnd > 0) {
    for (let j = 0; j < basicEnd; j++) {
      output.push(input.charCodeAt(j));
    }
  }

  const adapt = (delta: number, numPoints: number, firstTime: boolean): number => {
    let d = firstTime ? Math.floor(delta / damp) : delta >> 1;
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > ((base - tMin) * tMax) >> 1) {
      d = Math.floor(d / (base - tMin));
      k += base;
    }
    return Math.floor(k + (((base - tMin + 1) * d) / (d + skew)));
  };

  const digitToBasic = (code: number): number => {
    if (code - 48 < 10) return code - 22;
    if (code - 65 < 26) return code - 65;
    if (code - 97 < 26) return code - 97;
    return base;
  };

  let index = basicEnd > 0 ? basicEnd + 1 : 0;
  while (index < input.length) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (index >= input.length) throw new Error("Invalid punycode");
      const digit = digitToBasic(input.charCodeAt(index++));
      if (digit >= base) throw new Error("Invalid punycode digit");
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i++, 0, n);
  }

  return String.fromCodePoint(...output);
}
