import type { CtCertificateItem, DnsRecordItem, InspectionReport } from "../shared/types";

interface RipeGeoLiteResponse {
  data?: {
    located_resources?: {
      locations?: {
        country?: string;
        city?: string;
        latitude?: number;
        longitude?: number;
      }[];
    }[];
  };
}

interface DohTxtQuick {
  Answer?: { type: number; data: string }[];
}

function countryCodeToFlag(code: string | null): string | null {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return null;
  const upper = code.toUpperCase();
  return String.fromCodePoint(127397 + upper.charCodeAt(0), 127397 + upper.charCodeAt(1));
}

function countryCodeToKoName(code: string | null): string | null {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return null;
  try {
    const dn = new Intl.DisplayNames(["ko"], { type: "region" });
    return dn.of(code.toUpperCase()) || code.toUpperCase();
  } catch {
    return code.toUpperCase();
  }
}

function expandIpv6NibblesForCymru(ip: string): string | null {
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!clean.includes(":")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (fill < 0) return null;
  const full = [...left, ...Array<string>(fill).fill("0"), ...right];
  if (full.length !== 8) return null;
  return full
    .map((g) => g.padStart(4, "0"))
    .join("")
    .split("")
    .reverse()
    .join(".");
}

async function queryCymruAsnOverDoh(ip: string): Promise<{
  asn: number | null;
  cidr: string | null;
  countryCode: string | null;
  org: string | null;
}> {
  try {
    const isV6 = ip.includes(":");
    const originQuery = isV6
      ? (() => {
          const rev = expandIpv6NibblesForCymru(ip);
          return rev ? `${rev}.origin6.asn.cymru.com` : null;
        })()
      : `${ip.split(".").reverse().join(".")}.origin.asn.cymru.com`;

    if (!originQuery) return { asn: null, cidr: null, countryCode: null, org: null };

    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(originQuery)}&type=TXT`,
      {
        headers: { Accept: "application/dns-json" },
        signal: AbortSignal.timeout(2200)
      }
    );
    if (!res.ok) return { asn: null, cidr: null, countryCode: null, org: null };
    const json = (await res.json()) as DohTxtQuick;
    const rawTxt = json.Answer?.find((a) => a.type === 16)?.data?.replace(/^"|"$/g, "") || "";
    if (!rawTxt) return { asn: null, cidr: null, countryCode: null, org: null };

    // Format: "16625 | 23.56.24.0/22 | US | arin | 2011-05-16"
    const parts = rawTxt.split("|").map((s) => s.trim());
    const firstAsnStr = (parts[0] || "").split(/\s+/)[0];
    const asn = /^\d+$/.test(firstAsnStr) ? Number(firstAsnStr) : null;
    const cidr = parts[1] || null;
    const countryCode = parts[2] && /^[A-Z]{2}$/i.test(parts[2]) ? parts[2].toUpperCase() : null;

    let org: string | null = null;
    if (asn) {
      const asnRes = await fetch(
        `https://cloudflare-dns.com/dns-query?name=AS${asn}.asn.cymru.com&type=TXT`,
        {
          headers: { Accept: "application/dns-json" },
          signal: AbortSignal.timeout(2000)
        }
      );
      if (asnRes.ok) {
        const asnJson = (await asnRes.json()) as DohTxtQuick;
        const asnTxt = asnJson.Answer?.find((a) => a.type === 16)?.data?.replace(/^"|"$/g, "") || "";
        // Format: "16625 | US | arin | 2000-05-19 | AKAMAI-AS, US"
        const asnParts = asnTxt.split("|").map((s) => s.trim());
        if (asnParts[4]) {
          org = asnParts[4];
        }
      }
    }

    return { asn, cidr, countryCode, org };
  } catch {
    return { asn: null, cidr: null, countryCode: null, org: null };
  }
}

async function queryRipeGeoLite(ip: string): Promise<{
  countryCode: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
}> {
  try {
    const res = await fetch(
      `https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=${encodeURIComponent(ip)}`,
      {
        headers: { Accept: "application/json", "User-Agent": "inspect.huny.dev/1.0" },
        signal: AbortSignal.timeout(2500)
      }
    );
    if (!res.ok) return { countryCode: null, city: null, latitude: null, longitude: null };
    const data = (await res.json()) as RipeGeoLiteResponse;
    const loc = data.data?.located_resources?.[0]?.locations?.[0];
    if (!loc) return { countryCode: null, city: null, latitude: null, longitude: null };
    return {
      countryCode:
        loc.country && loc.country !== "?" && /^[A-Z]{2}$/i.test(loc.country)
          ? loc.country.toUpperCase()
          : null,
      city: loc.city || null,
      latitude: typeof loc.latitude === "number" ? loc.latitude : null,
      longitude: typeof loc.longitude === "number" ? loc.longitude : null
    };
  } catch {
    return { countryCode: null, city: null, latitude: null, longitude: null };
  }
}

const POP_LOCATIONS: Record<string, string> = {
  ICN: "서울/인천, 대한민국",
  PUS: "부산, 대한민국",
  NRT: "도쿄(나리타), 일본",
  HND: "도쿄(하네다), 일본",
  KIX: "오사카, 일본",
  FUK: "후쿠오카, 일본",
  HKG: "홍콩",
  TPE: "타이베이, 대만",
  SIN: "싱가포르",
  BKK: "방콕, 태국",
  SGN: "호치민, 베트남",
  HAN: "하노이, 베트남",
  CGK: "자카르타, 인도네시아",
  MNL: "마닐라, 필리핀",
  KUL: "쿠알라룸푸르, 말레이시아",
  BOM: "뭄바이, 인도",
  DEL: "뉴델리, 인도",
  MAA: "첸나이, 인도",
  SYD: "시드니, 호주",
  MEL: "멜버른, 호주",
  AKL: "오클랜드, 뉴질랜드",
  SJC: "산호세(실리콘밸리), 미국",
  SFO: "샌프란시스코, 미국",
  LAX: "로스앤젤레스, 미국",
  SEA: "시애틀, 미국",
  PDX: "포틀랜드, 미국",
  DEN: "덴버, 미국",
  DFW: "댈러스, 미국",
  IAH: "휴스턴, 미국",
  ORD: "시카고, 미국",
  ATL: "애틀랜타, 미국",
  MIA: "마이애미, 미국",
  IAD: "버지니아(애슈번), 미국",
  EWR: "뉴어크/뉴욕, 미국",
  BOS: "보스턴, 미국",
  YYZ: "토론토, 캐나다",
  YVR: "밴쿠버, 캐나다",
  GRU: "상파울루, 브라질",
  EZE: "부에노스아이레스, 아르헨티나",
  SCL: "산티아고, 칠레",
  LHR: "런던, 영국",
  MAN: "맨체스터, 영국",
  DUB: "더블린, 아일랜드",
  CDG: "파리, 프랑스",
  AMS: "암스테르담, 네덜란드",
  FRA: "프랑크푸르트, 독일",
  MUC: "뮌헨, 독일",
  DUS: "뒤셀도르프, 독일",
  ZRH: "취리히, 스위스",
  VIE: "빈, 오스트리아",
  MAD: "마드리드, 스페인",
  MXP: "밀라노, 이탈리아",
  ARN: "스톡홀름, 스웨덴",
  HEL: "헬싱키, 핀란드",
  CPH: "코펜하겐, 덴마크",
  WAW: "바르샤바, 폴란드",
  PRG: "프라하, 체코",
  DXB: "두바이, UAE",
  JNB: "요하네스버그, 남아공"
};

export async function lookupGeoIp(
  ip: string | null
): Promise<InspectionReport["infrastructure"]["geoIp"]> {
  if (!ip) return null;

  const isV6 = ip.includes(":");
  const [cymru, ripe] = await Promise.all([
    queryCymruAsnOverDoh(ip),
    queryRipeGeoLite(ip)
  ]);

  const countryCode = ripe.countryCode || cymru.countryCode;
  if (!cymru.asn && !countryCode && !cymru.org) {
    return null;
  }

  return {
    ip,
    version: isV6 ? "IPv6" : "IPv4",
    country: countryCodeToKoName(countryCode),
    countryCode,
    flagEmoji: countryCodeToFlag(countryCode),
    region: null,
    city: ripe.city,
    latitude: ripe.latitude,
    longitude: ripe.longitude,
    timezone: null,
    asn: cymru.asn,
    org: cymru.org,
    isp: cymru.org,
    domain: null,
    cidr: cymru.cidr
  };
}

export async function inspectCertificateTransparency(
  domain: string,
  hostname: string
): Promise<CtCertificateItem[]> {
  if (!domain || !domain.includes(".") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(domain) || domain.includes(":")) {
    return [];
  }

  interface CertSpotterItem {
    id?: string;
    cert_sha256?: string;
    dns_names?: string[];
    issuer?: { friendly_name?: string; name?: string };
    not_before?: string;
    not_after?: string;
  }

  try {
    const targetQuery = hostname.toLowerCase() !== domain.toLowerCase() ? domain : domain;
    const includeSub = hostname.toLowerCase() !== domain.toLowerCase() ? "true" : "false";
    const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(targetQuery)}&include_subdomains=${includeSub}&expand=dns_names&expand=issuer`;
    const res = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": "inspect.huny.dev/1.0"
      },
      signal: AbortSignal.timeout(3200)
    });
    if (!res.ok) return [];
    const list = (await res.json()) as CertSpotterItem[];
    if (!Array.isArray(list)) return [];

    const now = Date.now();
    const hostLower = hostname.toLowerCase();

    // Sort newest not_before first and prioritize certs matching current hostname or wildcard
    const mapped: CtCertificateItem[] = list
      .filter((item) => item.not_before && item.not_after)
      .map((item) => {
        const notAfterTs = Date.parse(item.not_after || "");
        const daysRemaining = Number.isNaN(notAfterTs)
          ? 0
          : Math.floor((notAfterTs - now) / 86_400_000);
        return {
          id: String(item.id || item.cert_sha256?.slice(0, 12) || ""),
          issuerName: item.issuer?.friendly_name || item.issuer?.name || "Unknown CA",
          issuerRaw: item.issuer?.name || item.issuer?.friendly_name || "",
          dnsNames: (item.dns_names || []).slice(0, 20),
          notBefore: item.not_before || "",
          notAfter: item.not_after || "",
          daysRemaining,
          isExpired: daysRemaining < 0,
          sha256: item.cert_sha256 || ""
        };
      })
      .sort((a, b) => {
        const aMatches = a.dnsNames.some(
          (n) =>
            n.toLowerCase() === hostLower ||
            (n.startsWith("*.") && hostLower.endsWith(n.slice(1).toLowerCase()))
        );
        const bMatches = b.dnsNames.some(
          (n) =>
            n.toLowerCase() === hostLower ||
            (n.startsWith("*.") && hostLower.endsWith(n.slice(1).toLowerCase()))
        );
        if (aMatches !== bMatches) return aMatches ? -1 : 1;
        return Date.parse(b.notBefore) - Date.parse(a.notBefore);
      });

    return mapped.slice(0, 8);
  } catch {
    return [];
  }
}

function decodeEdgePop(headers: Map<string, string>, isOnCloudflare: boolean): string | null {
  if (isOnCloudflare) {
    const cfRay = headers.get("cf-ray");
    if (cfRay && cfRay.includes("-")) {
      const code = cfRay.split("-").pop()?.trim().toUpperCase() || "";
      if (code) {
        return POP_LOCATIONS[code] ? `${code} (${POP_LOCATIONS[code]})` : code;
      }
    }
  }
  const ghRegion = headers.get("x-github-edge-region");
  if (ghRegion) {
    return ghRegion;
  }
  const amzPop = headers.get("x-amz-cf-pop");
  if (amzPop) {
    const code = amzPop.slice(0, 3).toUpperCase();
    return POP_LOCATIONS[code] ? `${amzPop} (${POP_LOCATIONS[code]})` : amzPop;
  }
  const vercelId = headers.get("x-vercel-id");
  if (vercelId) {
    const part = vercelId.split("::")[0]?.trim() || "";
    const code = part.slice(0, 3).toUpperCase();
    if (code && POP_LOCATIONS[code]) {
      return `${part} (${POP_LOCATIONS[code]})`;
    }
    if (part) return part;
  }
  const fastly = headers.get("x-served-by");
  if (fastly) {
    const m = fastly.match(/-([a-z]{3})\d*$/i);
    if (m) {
      const code = m[1].toUpperCase();
      return POP_LOCATIONS[code] ? `${code} (${POP_LOCATIONS[code]})` : code;
    }
  }
  return null;
}

export function buildInfrastructureProfile(params: {
  hostname: string;
  isOnCloudflare: boolean;
  headers: Map<string, string>;
  cnames: DnsRecordItem[];
  aRecords: DnsRecordItem[];
  aaaaRecords: DnsRecordItem[];
  httpsRecords: DnsRecordItem[];
  ptrs: Map<string, string | null>;
  geoIp: InspectionReport["infrastructure"]["geoIp"];
}): InspectionReport["infrastructure"] {
  const {
    hostname,
    isOnCloudflare,
    headers,
    cnames,
    aRecords,
    aaaaRecords,
    httpsRecords,
    ptrs,
    geoIp
  } = params;
  const serverHeader = headers.get("server") || null;
  const viaHeader = headers.get("via") || "";
  const cnameChain = cnames.map((c) => c.data.toLowerCase());
  const hostLower = hostname.toLowerCase();
  const primaryIp = aRecords[0]?.data || aaaaRecords[0]?.data || null;
  const reverseDnsPtr = primaryIp ? ptrs.get(primaryIp) || null : null;
  const orgText = `${geoIp?.org || ""} ${geoIp?.isp || ""} ${reverseDnsPtr || ""}`;

  // 1. Edge / CDN Provider — ONLY attribute Cloudflare when target IP/CNAME is genuinely on Cloudflare!
  let edgeProvider: string | null = null;
  if (isOnCloudflare) {
    edgeProvider = "Cloudflare Edge Network";
  } else if (
    headers.has("x-amz-cf-id") ||
    headers.has("x-amz-cf-pop") ||
    /cloudfront/i.test(viaHeader) ||
    cnameChain.some((c) => c.endsWith(".cloudfront.net"))
  ) {
    edgeProvider = "Amazon CloudFront";
  } else if (headers.has("x-vercel-id") || /vercel/i.test(serverHeader || "")) {
    edgeProvider = "Vercel Edge Network";
  } else if (headers.has("x-nf-request-id") || /netlify/i.test(serverHeader || "")) {
    edgeProvider = "Netlify Edge";
  } else if (
    headers.has("x-fastly-request-id") ||
    (headers.has("x-served-by") && /cache-/i.test(headers.get("x-served-by") || "")) ||
    cnameChain.some((c) => c.includes("fastly.net"))
  ) {
    edgeProvider = "Fastly CDN";
  } else if (
    headers.has("x-akamai-transformed") ||
    headers.has("akamai-grn") ||
    /akamaighost/i.test(serverHeader || "") ||
    /akamai/i.test(orgText) ||
    cnameChain.some(
      (c) =>
        c.includes("akamaiedge.net") ||
        c.includes("akamai.net") ||
        c.includes("edgekey.net") ||
        c.includes("edgesuite.net")
    )
  ) {
    edgeProvider = "Akamai Edge CDN";
  } else if (
    /bunnycdn/i.test(serverHeader || "") ||
    headers.has("cdn-pullzone") ||
    cnameChain.some((c) => c.endsWith(".b-cdn.net"))
  ) {
    edgeProvider = "BunnyCDN";
  } else if (headers.has("x-azure-ref") || cnameChain.some((c) => c.endsWith(".azurefd.net"))) {
    edgeProvider = "Azure Front Door";
  } else if (/google/i.test(viaHeader) || headers.has("x-goog-generation") || /^(gws|sffe|esf)$/i.test(serverHeader || "")) {
    edgeProvider = "Google Global Edge";
  }

  // 2. Origin / App Hosting Platform
  let originPlatform: string | null = null;
  const isGithubMainSite = hostLower === "github.com" || hostLower.endsWith(".github.com");
  const isGithubPagesIp = Boolean(primaryIp && /^185\.199\.(108|109|110|111)\./.test(primaryIp));

  if (isGithubMainSite) {
    originPlatform = "GitHub";
  } else if (
    hostLower.endsWith(".github.io") ||
    cnameChain.some((c) => c.endsWith(".github.io")) ||
    isGithubPagesIp ||
    (serverHeader === "GitHub.com" && !isGithubMainSite)
  ) {
    originPlatform = "GitHub Pages";
  } else if (
    headers.has("x-vercel-id") ||
    hostLower.endsWith(".vercel.app") ||
    cnameChain.some((c) => c.includes("vercel-dns.com") || c.endsWith(".vercel.app"))
  ) {
    originPlatform = "Vercel";
  } else if (
    headers.has("x-nf-request-id") ||
    hostLower.endsWith(".netlify.app") ||
    cnameChain.some((c) => c.endsWith(".netlify.app") || c.includes("netlifyglobalcdn"))
  ) {
    originPlatform = "Netlify";
  } else if (hostLower.endsWith(".pages.dev") || cnameChain.some((c) => c.endsWith(".pages.dev"))) {
    originPlatform = "Cloudflare Pages";
  } else if (hostLower.endsWith(".workers.dev")) {
    originPlatform = "Cloudflare Workers";
  } else if (headers.has("fly-request-id") || /fly\.io/i.test(serverHeader || "")) {
    originPlatform = "Fly.io";
  } else if (headers.has("x-railway-edge") || hostLower.endsWith(".up.railway.app")) {
    originPlatform = "Railway";
  } else if (headers.has("x-render-origin-server") || cnameChain.some((c) => c.endsWith(".onrender.com"))) {
    originPlatform = "Render";
  } else if (
    /^nfront$/i.test(serverHeader || "") ||
    cnameChain.some((c) => c.endsWith(".nheos.com")) ||
    /naver/i.test(orgText)
  ) {
    originPlatform = "NAVER Infrastructure (nfront)";
  } else if (
    headers.has("x-amz-request-id") ||
    /amazons3/i.test(serverHeader || "") ||
    /amazonaws\.com/i.test(reverseDnsPtr || "") ||
    (/\bamazon\b|\baws\b/i.test(orgText) && !headers.has("x-vercel-id") && !headers.has("x-nf-request-id"))
  ) {
    originPlatform = /amazons3/i.test(serverHeader || "") ? "Amazon S3" : "Amazon Web Services (AWS)";
  } else if (/googleusercontent\.com|1e100\.net|google/i.test(orgText)) {
    originPlatform = "Google Cloud / Google Infrastructure";
  } else if (/microsoft|azure/i.test(orgText)) {
    originPlatform = "Microsoft Azure";
  } else if (/oracle/i.test(orgText)) {
    originPlatform = "Oracle Cloud Infrastructure (OCI)";
  } else if (/digitalocean/i.test(orgText)) {
    originPlatform = "DigitalOcean";
  } else if (/hetzner/i.test(orgText)) {
    originPlatform = "Hetzner Cloud";
  } else if (/vultr|choopa/i.test(orgText)) {
    originPlatform = "Vultr";
  } else if (/linode/i.test(orgText)) {
    originPlatform = "Akamai Connected Cloud (Linode)";
  } else if (/kakao/i.test(orgText)) {
    originPlatform = "Kakao Cloud / 카카오 인프라";
  } else if (/cafe24/i.test(orgText)) {
    originPlatform = "카페24 (Cafe24 호스팅)";
  } else if (/gabia/i.test(orgText)) {
    originPlatform = "가비아 (Gabia 호스팅)";
  } else if (/\bkt\b|kornet/i.test(orgText)) {
    originPlatform = "KT 네트워크 / KT Cloud";
  } else if (/sk broadband|sktelecom/i.test(orgText)) {
    originPlatform = "SK브로드밴드 IDC";
  } else if (/lg uplus|dacom/i.test(orgText)) {
    originPlatform = "LG U+ IDC";
  } else if (cnameChain.some((c) => c.endsWith(".exe.xyz"))) {
    originPlatform = "exe.dev VM";
  } else if (isOnCloudflare && cnames.length === 0) {
    originPlatform = "Cloudflare Workers / Proxied Origin";
  } else if (geoIp?.org) {
    originPlatform = geoIp.org;
  }

  const edgePop = decodeEdgePop(headers, isOnCloudflare);
  const altSvc = headers.get("alt-svc") || "";
  const http3Supported =
    /\bh3\b|\bh3-\d+\b/i.test(altSvc) ||
    httpsRecords.some((r) => /alpn=.*h3/i.test(r.data));

  const ipv6Supported = aaaaRecords.length > 0;

  const allIps: InspectionReport["infrastructure"]["allIps"] = [
    ...aRecords.map((r) => ({
      ip: r.data,
      family: "IPv4" as const,
      ptr: ptrs.get(r.data) || null
    })),
    ...aaaaRecords.map((r) => ({
      ip: r.data,
      family: "IPv6" as const,
      ptr: ptrs.get(r.data) || null
    }))
  ];

  // Build concise Korean narrative summary
  const summaryParts: string[] = [];
  if (edgeProvider && originPlatform && !originPlatform.includes(edgeProvider.split(" ")[0])) {
    summaryParts.push(`${edgeProvider}${edgePop ? ` (${edgePop} 엣지 노드)` : ""} 앞단 프록시/CDN을 거쳐 ${originPlatform} 기반으로 서빙됩니다.`);
  } else if (edgeProvider) {
    summaryParts.push(`${edgeProvider}${edgePop ? ` (${edgePop} 엣지 노드)` : ""}에서 직접 트래픽을 처리·서빙하고 있습니다.`);
  } else if (originPlatform) {
    summaryParts.push(`${originPlatform}${geoIp?.country ? ` (${geoIp.country}${geoIp.city ? ` ${geoIp.city}` : ""})` : ""} 인프라에서 직접 서빙됩니다.`);
  } else {
    summaryParts.push("표준 웹 서버 인프라에서 응답하고 있습니다.");
  }
  if (serverHeader) {
    summaryParts.push(`응답 서버 헤더는 '${serverHeader}'입니다.`);
  }

  return {
    webServer: serverHeader,
    edgeProvider,
    edgePop,
    originPlatform,
    hostingSummaryKo: summaryParts.join(" "),
    ipv6Supported,
    http3Supported,
    primaryIp,
    reverseDnsPtr,
    geoIp,
    allIps
  };
}
