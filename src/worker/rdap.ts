import type { InspectionReport } from "../shared/types";

interface RdapEntity {
  roles?: string[];
  handle?: string;
  vcardArray?: [string, [string, Record<string, unknown>, string, unknown][]];
  publicIds?: { type?: string; identifier?: string }[];
  entities?: RdapEntity[];
  links?: { rel?: string; href?: string }[];
}

interface RdapResponse {
  ldhName?: string;
  unicodeName?: string;
  handle?: string;
  status?: string[];
  events?: { eventAction?: string; eventDate?: string }[];
  entities?: RdapEntity[];
  nameservers?: { ldhName?: string }[];
  secureDNS?: { delegationSigned?: boolean };
  port43?: string;
}

const TLD_RDAP_SERVERS: Record<string, string> = {
  com: "https://rdap.verisign.com/com/v1",
  net: "https://rdap.verisign.com/net/v1",
  org: "https://rdap.publicinterestregistry.org/rdap",
  dev: "https://pubapi.registry.google/rdap",
  app: "https://pubapi.registry.google/rdap",
  page: "https://pubapi.registry.google/rdap",
  new: "https://pubapi.registry.google/rdap",
  how: "https://pubapi.registry.google/rdap",
  soy: "https://pubapi.registry.google/rdap",
  io: "https://rdap.identitydigital.services/rdap",
  ai: "https://rdap.identitydigital.services/rdap",
  me: "https://rdap.identitydigital.services/rdap",
  info: "https://rdap.identitydigital.services/rdap",
  pro: "https://rdap.identitydigital.services/rdap",
  live: "https://rdap.identitydigital.services/rdap",
  studio: "https://rdap.identitydigital.services/rdap",
  tools: "https://rdap.identitydigital.services/rdap",
  codes: "https://rdap.identitydigital.services/rdap",
  world: "https://rdap.identitydigital.services/rdap",
  kr: "https://rdap.kr",
  "한국": "https://rdap.kr",
  xyz: "https://rdap.centralnic.com/xyz",
  top: "https://rdap.zdnsgtld.com/top",
  online: "https://rdap.centralnic.com/online",
  site: "https://rdap.centralnic.com/site",
  tech: "https://rdap.centralnic.com/tech",
  store: "https://rdap.centralnic.com/store",
  space: "https://rdap.centralnic.com/space",
  fun: "https://rdap.centralnic.com/fun",
  website: "https://rdap.centralnic.com/website",
  shop: "https://rdap.gmoregistry.net/rdap",
  cloud: "https://rdap.registry.cloud/rdap",
  co: "https://rdap.registry.co/co",
  biz: "https://rdap.nic.biz",
  uk: "https://rdap.nominet.uk/uk",
  ca: "https://rdap.ca.fury.ca/rdap",
  au: "https://rdap.cctld.au/rdap",
  nl: "https://rdap.sidn.nl",
  fr: "https://rdap.nic.fr",
  br: "https://rdap.registro.br"
};

const REGISTRAR_IANA_MAP: Record<string, string> = {
  "1910": "Cloudflare, Inc.",
  "146": "GoDaddy.com, LLC",
  "1068": "Namecheap, Inc.",
  "1861": "Porkbun LLC",
  "895": "Google LLC (Squarespace)",
  "444": "Inames Co., Ltd. (아이네임즈)",
  "244": "Gabia, Inc. (가비아)",
  "1132": "Dotname Korea Corp.",
  "1647": "Hosting.kr (메가존)",
  "69": "Tucows Domains Inc.",
  "81": "Gandi SAS",
  "292": "MarkMonitor Inc.",
  "299": "CSC Corporate Domains, Inc.",
  "468": "Amazon Registrar, Inc. (Route 53)",
  "625": "Name.com, Inc.",
  "472": "Dynadot Inc",
  "1390": "Mesh Digital Limited",
  "2288": "Metaregistrar BV",
  "3855": "Squarespace Domains II LLC"
};

const EPP_STATUS_KO: Record<string, string> = {
  "client transfer prohibited": "기관 이전 잠금 (무단 도메인 탈취 방지)",
  "client update prohibited": "도메인 정보 수정 잠금",
  "client delete prohibited": "도메인 삭제 잠금",
  "server transfer prohibited": "레지스트리 이전 제한",
  "server delete prohibited": "레지스트리 삭제 제한",
  "server update prohibited": "레지스트리 수정 제한",
  "client hold": "등록대행자 보류 (네임서버 중지)",
  "server hold": "레지스트리 보류 (정책/분쟁 정지)",
  active: "정상 활성 상태",
  ok: "정상 (OK)",
  "auto renew period": "자동 갱신 유예 기간",
  "redemption period": "만료 복구 유예 기간",
  "pending delete": "삭제 대기 중"
};

function extractVcardText(entity: RdapEntity | undefined, key: string): string | null {
  const rows = entity?.vcardArray?.[1];
  if (!Array.isArray(rows)) return null;
  for (const row of rows) {
    if (Array.isArray(row) && row[0]?.toLowerCase() === key.toLowerCase()) {
      const val = row[3];
      if (typeof val === "string" && val.trim()) {
        return val.trim();
      }
      if (Array.isArray(val)) {
        const joined = val.filter((x) => typeof x === "string" && x.trim()).join(" ").trim();
        if (joined) return joined;
      }
    }
  }
  return null;
}

function formatAgeKo(days: number): string {
  if (days < 0) return "오늘 등록";
  if (days === 0) return "오늘 신규 등록 (0일)";
  if (days < 30) return `${days}일 전 신규 등록`;
  if (days < 365) {
    const months = Math.floor(days / 30);
    const remDays = days % 30;
    return remDays > 0 ? `${months}개월 ${remDays}일 (${days.toLocaleString()}일)` : `${months}개월 (${days.toLocaleString()}일)`;
  }
  const years = Math.floor(days / 365);
  const months = Math.floor((days % 365) / 30);
  return months > 0
    ? `${years}년 ${months}개월 (${days.toLocaleString()}일)`
    : `${years}년 (${days.toLocaleString()}일)`;
}

export async function inspectRdapDomain(registrableDomain: string): Promise<InspectionReport["domain"]> {
  const empty: InspectionReport["domain"] = {
    queriedDomain: registrableDomain,
    found: false,
    source: null,
    registrar: null,
    registrarIanaId: null,
    registrarUrl: null,
    abuseEmail: null,
    abusePhone: null,
    createdAt: null,
    updatedAt: null,
    expiresAt: null,
    ageDays: null,
    ageHumanKo: null,
    expiresInDays: null,
    statuses: [],
    nameservers: [],
    dnssecSigned: null
  };

  if (
    !registrableDomain ||
    !registrableDomain.includes(".") ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(registrableDomain) ||
    registrableDomain.includes(":")
  ) {
    return empty;
  }

  const parts = registrableDomain.toLowerCase().split(".");
  const topTld = parts[parts.length - 1];
  const primaryBase = TLD_RDAP_SERVERS[topTld];

  const candidateUrls: string[] = [];
  if (primaryBase) {
    candidateUrls.push(`${primaryBase}/domain/${encodeURIComponent(registrableDomain)}`);
  }
  candidateUrls.push(`https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`);

  let data: RdapResponse | null = null;
  let usedSource: string | null = null;

  for (const endpoint of candidateUrls) {
    try {
      const res = await fetch(endpoint, {
        headers: {
          Accept: "application/rdap+json, application/json;q=0.9",
          "User-Agent": "inspect.huny.dev/1.0"
        },
        redirect: "follow",
        signal: AbortSignal.timeout(3800)
      });
      if (res.ok) {
        data = (await res.json()) as RdapResponse;
        usedSource = new URL(res.url || endpoint).hostname;
        break;
      }
    } catch {
      // try fallback
    }
  }

  if (!data) {
    return empty;
  }

  // Extract registrar entity
  const registrarEntity = (data.entities || []).find((e) =>
    (e.roles || []).some((r) => r.toLowerCase() === "registrar")
  );

  let registrarIanaId: string | null = null;
  for (const pid of registrarEntity?.publicIds || []) {
    if (pid.identifier) {
      registrarIanaId = pid.identifier;
      break;
    }
  }
  if (!registrarIanaId && registrarEntity?.handle && /^\d+$/.test(registrarEntity.handle)) {
    registrarIanaId = registrarEntity.handle;
  }

  let registrar =
    extractVcardText(registrarEntity, "fn") ||
    extractVcardText(registrarEntity, "org") ||
    (registrarIanaId && REGISTRAR_IANA_MAP[registrarIanaId]) ||
    registrarEntity?.handle ||
    null;

  if (registrar && /^\d+$/.test(registrar) && REGISTRAR_IANA_MAP[registrar]) {
    registrar = REGISTRAR_IANA_MAP[registrar];
  }

  const registrarUrl =
    registrarEntity?.links?.find((l) => l.href && !l.href.includes("/rdap/"))?.href || null;

  // Abuse contact (often nested under registrarEntity.entities)
  const abuseEntity =
    (registrarEntity?.entities || []).find((e) =>
      (e.roles || []).some((r) => r.toLowerCase() === "abuse")
    ) ||
    (data.entities || []).find((e) =>
      (e.roles || []).some((r) => r.toLowerCase() === "abuse")
    );

  const abuseEmail = extractVcardText(abuseEntity, "email");
  const rawTel = extractVcardText(abuseEntity, "tel");
  const abusePhone = rawTel ? rawTel.replace(/^tel:/i, "") : null;

  // Dates
  let createdAt: string | null = null;
  let updatedAt: string | null = null;
  let expiresAt: string | null = null;

  for (const ev of data.events || []) {
    const action = (ev.eventAction || "").toLowerCase();
    const date = ev.eventDate || null;
    if (!date) continue;
    if (action === "registration") createdAt = date;
    else if (action === "expiration") expiresAt = date;
    else if (action === "last changed" || (!updatedAt && action.includes("update"))) {
      updatedAt = date;
    }
  }

  const now = Date.now();
  let ageDays: number | null = null;
  let ageHumanKo: string | null = null;
  if (createdAt) {
    const ts = Date.parse(createdAt);
    if (!Number.isNaN(ts)) {
      ageDays = Math.max(0, Math.floor((now - ts) / 86_400_000));
      ageHumanKo = formatAgeKo(ageDays);
    }
  }

  let expiresInDays: number | null = null;
  if (expiresAt) {
    const ts = Date.parse(expiresAt);
    if (!Number.isNaN(ts)) {
      expiresInDays = Math.floor((ts - now) / 86_400_000);
    }
  }

  const statuses = (data.status || []).map((raw) => {
    const normalized = raw.toLowerCase().replace(/[_-]+/g, " ").trim();
    return {
      raw,
      labelKo: EPP_STATUS_KO[normalized] || raw
    };
  });

  const nameservers = (data.nameservers || [])
    .map((ns) => (ns.ldhName || "").toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);

  return {
    queriedDomain: registrableDomain,
    found: true,
    source: usedSource,
    registrar,
    registrarIanaId,
    registrarUrl,
    abuseEmail,
    abusePhone,
    createdAt,
    updatedAt,
    expiresAt,
    ageDays,
    ageHumanKo,
    expiresInDays,
    statuses,
    nameservers,
    dnssecSigned:
      typeof data.secureDNS?.delegationSigned === "boolean"
        ? data.secureDNS.delegationSigned
        : null
  };
}
