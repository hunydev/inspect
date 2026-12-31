import type { DnsRecordItem, InspectionReport } from "../shared/types";

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohJson {
  Status: number;
  AD?: boolean;
  Answer?: DohAnswer[];
  Authority?: DohAnswer[];
}

const RECORD_TYPE_NUM: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  HTTPS: 65,
  CAA: 257
};

async function queryDoh(name: string, type: string): Promise<{ answers: DohAnswer[]; ad: boolean }> {
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const res = await fetch(url, {
      headers: { Accept: "application/dns-json" },
      signal: AbortSignal.timeout(3000)
    });
    if (!res.ok) return { answers: [], ad: false };
    const json = (await res.json()) as DohJson;
    return {
      answers: json.Answer || [],
      ad: Boolean(json.AD)
    };
  } catch {
    return { answers: [], ad: false };
  }
}

function cleanTxtData(raw: string): string {
  // DoH returns TXT records quoted, sometimes as multiple quoted segments: "v=spf1 " "include:..."
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/"\s*"/g, "");
  }
  return trimmed;
}

function toRecordItems(answers: DohAnswer[], expectedType: string): DnsRecordItem[] {
  const num = RECORD_TYPE_NUM[expectedType];
  return answers
    .filter((a) => (num ? a.type === num : true))
    .map((a) => {
      let data = a.data.trim();
      let priority: number | undefined;
      if (expectedType === "TXT") {
        data = cleanTxtData(data);
      } else if (expectedType === "MX") {
        const parts = data.split(/\s+/);
        if (parts.length >= 2 && /^\d+$/.test(parts[0])) {
          priority = Number(parts[0]);
          data = parts.slice(1).join(" ").replace(/\.$/, "");
        }
      } else if (expectedType === "NS" || expectedType === "CNAME") {
        data = data.replace(/\.$/, "");
      }
      return {
        name: a.name.replace(/\.$/, ""),
        type: expectedType,
        ttl: a.TTL,
        data,
        ...(priority !== undefined ? { priority } : {})
      };
    });
}

export async function lookupReversePtr(ip: string): Promise<string | null> {
  let arpa: string | null = null;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) {
    arpa = `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  } else if (ip.includes(":")) {
    const expanded = expandIPv6(ip);
    if (expanded) {
      arpa = `${expanded.replace(/:/g, "").split("").reverse().join(".")}.ip6.arpa`;
    }
  }
  if (!arpa) return null;
  const { answers } = await queryDoh(arpa, "PTR");
  const ptr = answers.find((a) => a.type === 12);
  return ptr ? ptr.data.trim().replace(/\.$/, "") : null;
}

function expandIPv6(ip: string): string | null {
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, "");
  if (clean.includes(".")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const full = [...left, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...right];
  if (full.length !== 8) return null;
  return full.map((g) => g.padStart(4, "0")).join(":");
}

const DNS_PROVIDER_PATTERNS: [RegExp, string][] = [
  [/\.ns\.cloudflare\.com$/i, "Cloudflare DNS"],
  [/awsdns-/i, "Amazon Route 53 (AWS)"],
  [/googledomains\.com$|ns-cloud-.*\.googledomains\.com$|google\.com$/i, "Google Cloud DNS / Google Domains"],
  [/azure-dns\.(com|net|org|info)$/i, "Microsoft Azure DNS"],
  [/vercel-dns\.com$/i, "Vercel DNS"],
  [/dns\d*\.p\d+\.nsone\.net$/i, "NS1 (IBM) / Netlify DNS"],
  [/gabia\.(co\.kr|net)$/i, "가비아 (Gabia DNS)"],
  [/cafe24\.(com|co\.kr)$/i, "카페24 (Cafe24 DNS)"],
  [/hosting\.kr$|megazone/i, "호스팅케이알 (Hosting.kr / 메가존)"],
  [/whois\.co\.kr$/i, "후이즈 (Whois DNS)"],
  [/dnsever\.com$/i, "DNSEver"],
  [/ns-ncloud\.com$|naverncp/i, "Naver Cloud Platform DNS"],
  [/\.naver\.(com|net)$/i, "NAVER DNS (자체 네임서버)"],
  [/domaincontrol\.com$/i, "GoDaddy DNS"],
  [/registrar-servers\.com$/i, "Namecheap DNS"],
  [/porkbun\.com$/i, "Porkbun DNS"],
  [/digitalocean\.com$/i, "DigitalOcean DNS"],
  [/hetzner\.(com|de)$/i, "Hetzner DNS"],
  [/linode\.com$|akam\.net$/i, "Akamai / Linode DNS"],
  [/ovh\.net$/i, "OVHcloud DNS"],
  [/gandi\.net$/i, "Gandi.net DNS"],
  [/squarespace-dns\.com$/i, "Squarespace DNS"],
  [/wixdns\.net$/i, "Wix DNS"]
];

const MAIL_PROVIDER_PATTERNS: [RegExp, string][] = [
  [/aspmx\.l\.google\.com$|googlemail\.com$|smtp\.google\.com$/i, "Google Workspace (Gmail)"],
  [/mail\.protection\.outlook\.com$/i, "Microsoft 365 (Exchange Online)"],
  [/zoho\.(com|eu|in)|zohohost\.com$/i, "Zoho Mail"],
  [/protonmail\.ch$|proton\.me$/i, "Proton Mail"],
  [/route\d*\.mx\.cloudflare\.net$/i, "Cloudflare Email Routing"],
  [/amazonses\.com$/i, "Amazon SES"],
  [/messagingengine\.com$/i, "Fastmail"],
  [/icloud\.com$/i, "Apple iCloud Mail"],
  [/worksmobile\.com$|naver\.com$/i, "NAVER Works / 네이버 메일"],
  [/daum\.net$|kakao\.com$/i, "Kakao Work / 다음 스마트워크"],
  [/hiworks\.co\.kr$|gabia\.com$/i, "가비아 하이웍스 (Hiworks)"],
  [/cafe24\.com$/i, "카페24 웹메일"],
  [/mailgun\.org$/i, "Mailgun"],
  [/sendgrid\.net$/i, "SendGrid"],
  [/pphosted\.com$/i, "Proofpoint Email Security"],
  [/mimecast\.com$/i, "Mimecast"]
];

const TXT_VERIFICATION_PATTERNS: [RegExp, string][] = [
  [/^google-site-verification=/i, "Google Search Console"],
  [/^MS=ms/i, "Microsoft 365 / Entra"],
  [/^facebook-domain-verification=/i, "Meta (Facebook Business)"],
  [/^apple-domain-verification=/i, "Apple Domain Verification"],
  [/^openai-domain-verification=/i, "OpenAI Enterprise"],
  [/^anthropic-domain-verification=/i, "Anthropic"],
  [/^atlassian-domain-verification=/i, "Atlassian Cloud"],
  [/^stripe-verification=/i, "Stripe"],
  [/^_github-challenge-|^github-verification=/i, "GitHub Organization"],
  [/^slack-domain-verification=/i, "Slack"],
  [/^notion-domain-verification=/i, "Notion"],
  [/^postman-domain-verification=/i, "Postman"],
  [/^adobe-idp-site-verification=/i, "Adobe"],
  [/^ZOOM_verify_/i, "Zoom"],
  [/^have-i-been-pwned-verification=/i, "Have I Been Pwned"],
  [/^cloudflare-verify=/i, "Cloudflare"],
  [/^naver-site-verification=/i, "네이버 서치어드바이저"]
];

export function detectDnsProvider(nsRecords: DnsRecordItem[]): string | null {
  for (const rec of nsRecords) {
    for (const [regex, label] of DNS_PROVIDER_PATTERNS) {
      if (regex.test(rec.data)) return label;
    }
  }
  if (nsRecords.length > 0) {
    return nsRecords[0].data;
  }
  return null;
}

export function detectMailProvider(mxRecords: DnsRecordItem[]): string | null {
  const sorted = [...mxRecords].sort((a, b) => (a.priority ?? 999) - (b.priority ?? 999));
  for (const rec of sorted) {
    for (const [regex, label] of MAIL_PROVIDER_PATTERNS) {
      if (regex.test(rec.data)) return label;
    }
  }
  return null;
}

export async function inspectDns(
  hostname: string,
  apexDomain: string
): Promise<{
  dns: InspectionReport["dns"];
  ptrs: Map<string, string | null>;
}> {
  const isIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
  if (isIp) {
    const ptr = await lookupReversePtr(hostname);
    const ptrs = new Map<string, string | null>([[hostname, ptr]]);
    return {
      ptrs,
      dns: {
        hostname,
        apexDomain: hostname,
        dnsProvider: null,
        mailProvider: null,
        dnssecValidated: false,
        records: {
          A: hostname.includes(":") ? [] : [{ name: hostname, type: "A", ttl: 0, data: hostname }],
          AAAA: hostname.includes(":") ? [{ name: hostname, type: "AAAA", ttl: 0, data: hostname }] : [],
          CNAME: [],
          NS: [],
          MX: [],
          TXT: [],
          CAA: [],
          HTTPS: [],
          SOA: []
        },
        mailSecurity: {
          hasMx: false,
          spfRaw: null,
          spfPolicy: "missing",
          dmarcRaw: null,
          dmarcPolicy: "missing",
          verifiedServices: []
        }
      }
    };
  }

  const sameAsApex = hostname.toLowerCase() === apexDomain.toLowerCase();

  const [
    aRes,
    aaaaRes,
    cnameRes,
    httpsRes,
    nsApexRes,
    mxApexRes,
    txtApexRes,
    caaApexRes,
    soaApexRes,
    dmarcRes,
    txtHostRes
  ] = await Promise.all([
    queryDoh(hostname, "A"),
    queryDoh(hostname, "AAAA"),
    queryDoh(hostname, "CNAME"),
    queryDoh(hostname, "HTTPS"),
    queryDoh(apexDomain, "NS"),
    queryDoh(apexDomain, "MX"),
    queryDoh(apexDomain, "TXT"),
    queryDoh(apexDomain, "CAA"),
    queryDoh(apexDomain, "SOA"),
    queryDoh(`_dmarc.${apexDomain}`, "TXT"),
    sameAsApex ? Promise.resolve({ answers: [], ad: false }) : queryDoh(hostname, "TXT")
  ]);

  const A = toRecordItems(aRes.answers, "A");
  const AAAA = toRecordItems(aaaaRes.answers, "AAAA");

  // Merge intermediate CNAME chain hops returned in A / AAAA / CNAME DoH answers
  const rawCnames = [
    ...toRecordItems(cnameRes.answers, "CNAME"),
    ...toRecordItems(aRes.answers, "CNAME"),
    ...toRecordItems(aaaaRes.answers, "CNAME")
  ];
  const seenCname = new Set<string>();
  const CNAME: DnsRecordItem[] = [];
  for (const c of rawCnames) {
    const key = `${c.name.toLowerCase()}->${c.data.toLowerCase()}`;
    if (!seenCname.has(key)) {
      seenCname.add(key);
      CNAME.push(c);
    }
  }
  const HTTPS = toRecordItems(httpsRes.answers, "HTTPS");
  const NS = toRecordItems(nsApexRes.answers, "NS");
  const MX = toRecordItems(mxApexRes.answers, "MX").sort(
    (x, y) => (x.priority ?? 999) - (y.priority ?? 999)
  );
  const apexTxt = toRecordItems(txtApexRes.answers, "TXT");
  const hostTxt = toRecordItems(txtHostRes.answers, "TXT");
  const dmarcTxt = toRecordItems(dmarcRes.answers, "TXT");
  const CAA = toRecordItems(caaApexRes.answers, "CAA");
  const SOA = toRecordItems(soaApexRes.answers, "SOA");

  // Deduplicate TXT records across host + apex + _dmarc
  const seenTxt = new Set<string>();
  const TXT: DnsRecordItem[] = [];
  for (const item of [...hostTxt, ...apexTxt, ...dmarcTxt]) {
    const key = `${item.name}|${item.data}`;
    if (!seenTxt.has(key)) {
      seenTxt.add(key);
      TXT.push(item);
    }
  }

  // Reverse PTR lookup for up to 3 resolved IPs
  const candidateIps = [
    ...A.map((r) => r.data),
    ...AAAA.map((r) => r.data)
  ].slice(0, 3);

  const ptrEntries = await Promise.all(
    candidateIps.map(async (ip) => [ip, await lookupReversePtr(ip)] as const)
  );
  const ptrs = new Map<string, string | null>(ptrEntries);

  // Mail & TXT security audit
  const spfRecord = apexTxt.find((t) => /^v=spf1(\s|$)/i.test(t.data));
  const spfRaw = spfRecord?.data ?? null;
  let spfPolicy: InspectionReport["dns"]["mailSecurity"]["spfPolicy"] = "missing";
  if (spfRaw) {
    if (/\s-all(\s|$)/i.test(spfRaw)) spfPolicy = "hardfail";
    else if (/\s~all(\s|$)/i.test(spfRaw)) spfPolicy = "softfail";
    else if (/\s\+all(\s|$)/i.test(spfRaw)) spfPolicy = "allow_all";
    else spfPolicy = "neutral";
  }

  const dmarcRecord = dmarcTxt.find((t) => /^v=DMARC1/i.test(t.data));
  const dmarcRaw = dmarcRecord?.data ?? null;
  let dmarcPolicy: InspectionReport["dns"]["mailSecurity"]["dmarcPolicy"] = "missing";
  if (dmarcRaw) {
    const pMatch = dmarcRaw.match(/(?:^|;\s*)p=([a-zA-Z]+)/i);
    const p = pMatch?.[1]?.toLowerCase();
    if (p === "reject") dmarcPolicy = "reject";
    else if (p === "quarantine") dmarcPolicy = "quarantine";
    else dmarcPolicy = "none";
  }

  const verifiedSet = new Set<string>();
  for (const t of TXT) {
    for (const [regex, service] of TXT_VERIFICATION_PATTERNS) {
      if (regex.test(t.data)) {
        verifiedSet.add(service);
      }
    }
  }

  const dnssecValidated = Boolean(aRes.ad || nsApexRes.ad || soaApexRes.ad);

  return {
    ptrs,
    dns: {
      hostname,
      apexDomain,
      dnsProvider: detectDnsProvider(NS),
      mailProvider: detectMailProvider(MX),
      dnssecValidated,
      records: {
        A,
        AAAA,
        CNAME,
        NS,
        MX,
        TXT,
        CAA,
        HTTPS,
        SOA
      },
      mailSecurity: {
        hasMx: MX.length > 0,
        spfRaw,
        spfPolicy,
        dmarcRaw,
        dmarcPolicy,
        verifiedServices: [...verifiedSet]
      }
    }
  };
}
