import { parse as parseTld } from "tldts";
import type { InspectionReport, RedirectHop } from "../shared/types";
import {
  isCloudflareIPv4,
  isCloudflareIPv6,
  isTargetServedByCloudflare
} from "./cloudflare-ips";
import { inspectDns } from "./dns";
import { analyzeHtmlAndWellKnown } from "./html-inspector";
import {
  evaluateMobileAndTabletOptimization,
  probeMobileUserAgent
} from "./mobile-audit";
import {
  buildInfrastructureProfile,
  inspectCertificateTransparency,
  lookupGeoIp
} from "./network";
import { probeRawOriginHeaders, sanitizeNonCloudflareHeaders } from "./raw-headers";
import { inspectRdapDomain } from "./rdap";
import {
  buildSecurityAudit,
  evaluatePhishingAndTrust,
  evaluateSecurityHeaders,
  parseSetCookies
} from "./security-and-phishing";
import {
  assertSafeResolvedDns,
  normalizeInputUrl,
  punycodeToUnicodeHostname,
  validateRedirectTargetUrl
} from "./ssrf";
import { detectTechStack } from "./tech-detector";

const BROWSER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36";

// Google Registry & browser-enforced HSTS preload TLDs (every modern browser refuses plain HTTP at TLD level)
const HSTS_PRELOAD_TLDS = new Set([
  "dev",
  "app",
  "page",
  "new",
  "how",
  "soy",
  "chrome",
  "gle",
  "google",
  "youtube",
  "bank",
  "insurance"
]);
const MAX_REDIRECT_HOPS = 8;
const MAX_BODY_BYTES = 1_572_864; // 1.5 MB streaming cap to protect 128 MB Worker memory
const HOP_TIMEOUT_MS = 6500;

interface FetchChainResult {
  reachable: boolean;
  error?: string;
  finalUrl: URL;
  status: number;
  statusText: string;
  rawHeaders: Headers;
  headersMap: Map<string, string>;
  headersList: { name: string; value: string }[];
  bodyBytes: Uint8Array;
  bodyTruncated: boolean;
  ttfbMs: number;
  totalFetchMs: number;
  finalHopOnCloudflareIp: boolean;
  redirectChain: RedirectHop[];
}

async function fetchWithRedirectTrace(
  initialUrl: URL,
  selfHost: string | undefined,
  env: Env
): Promise<FetchChainResult> {
  let currentUrl = initialUrl;
  const redirectChain: RedirectHop[] = [];
  const overallStart = Date.now();

  for (let step = 0; step <= MAX_REDIRECT_HOPS; step++) {
    const resolvedHopIps = await assertSafeResolvedDns(currentUrl.hostname);
    const hopOnCfIp =
      resolvedHopIps.ipv4.some(isCloudflareIPv4) ||
      resolvedHopIps.ipv6.some(isCloudflareIPv6) ||
      currentUrl.hostname.toLowerCase().endsWith(".workers.dev") ||
      currentUrl.hostname.toLowerCase().endsWith(".pages.dev");
    const hopStart = Date.now();

    let res: Response;
    try {
      res = await fetch(currentUrl.toString(), {
        method: "GET",
        redirect: "manual",
        signal: AbortSignal.timeout(HOP_TIMEOUT_MS),
        headers: {
          Accept:
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
          "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
          "Sec-Fetch-Dest": "document",
          "Sec-Fetch-Mode": "navigate",
          "Sec-Fetch-Site": "none",
          "Upgrade-Insecure-Requests": "1",
          "User-Agent": BROWSER_UA
        }
      });

      // If inspecting inspect.huny.dev itself on same zone causes 522/loop error, serve from ASSETS binding
      if (
        selfHost &&
        currentUrl.hostname.toLowerCase() === selfHost.toLowerCase() &&
        res.status >= 520
      ) {
        res = await env.ASSETS.fetch(new Request(currentUrl.toString(), { method: "GET" }));
      }
    } catch (err) {
      // Fallback to ASSETS binding if self-fetching own custom domain throws inside Workers runtime
      if (selfHost && currentUrl.hostname.toLowerCase() === selfHost.toLowerCase()) {
        res = await env.ASSETS.fetch(new Request(currentUrl.toString(), { method: "GET" }));
      } else {
        return {
          reachable: false,
          error: err instanceof Error ? err.message : "대상 서버 연결 실패",
          finalUrl: currentUrl,
          status: 0,
          statusText: "Unreachable",
          rawHeaders: new Headers(),
          headersMap: new Map(),
          headersList: [],
          bodyBytes: new Uint8Array(0),
          bodyTruncated: false,
          ttfbMs: Date.now() - hopStart,
          totalFetchMs: Date.now() - overallStart,
          finalHopOnCloudflareIp: hopOnCfIp,
          redirectChain
        };
      }
    }

    const ttfbMs = Date.now() - hopStart;
    const anyH = res.headers as Headers & { getSetCookie?: () => string[] };
    const setCookieCount =
      typeof anyH.getSetCookie === "function"
        ? anyH.getSetCookie().length
        : res.headers.has("set-cookie")
          ? 1
          : 0;

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      await res.body?.cancel().catch(() => undefined);
      const rawHopServer = res.headers.get("server");
      const cleanHopServer =
        !hopOnCfIp && rawHopServer?.trim().toLowerCase() === "cloudflare"
          ? null
          : rawHopServer;
      redirectChain.push({
        step,
        url: currentUrl.toString(),
        hostname: currentUrl.hostname,
        status: res.status,
        location: loc,
        server: cleanHopServer,
        durationMs: ttfbMs,
        setCookieCount
      });

      if (!loc) {
        break;
      }
      if (step === MAX_REDIRECT_HOPS) {
        return {
          reachable: false,
          error: `최대 리다이렉트 허용 횟수(${MAX_REDIRECT_HOPS}회)를 초과했습니다.`,
          finalUrl: currentUrl,
          status: res.status,
          statusText: "Too Many Redirects",
          rawHeaders: res.headers,
          headersMap: new Map(),
          headersList: [],
          bodyBytes: new Uint8Array(0),
          bodyTruncated: false,
          ttfbMs,
          totalFetchMs: Date.now() - overallStart,
          finalHopOnCloudflareIp: hopOnCfIp,
          redirectChain
        };
      }
      const nextResolved = new URL(loc, currentUrl).toString();
      currentUrl = validateRedirectTargetUrl(nextResolved, selfHost);
      continue;
    }

    // Final landing response: read bounded body stream safely
    const rawFinalServer = res.headers.get("server");
    const cleanFinalServer =
      !hopOnCfIp && rawFinalServer?.trim().toLowerCase() === "cloudflare"
        ? null
        : rawFinalServer;
    redirectChain.push({
      step,
      url: currentUrl.toString(),
      hostname: currentUrl.hostname,
      status: res.status,
      location: null,
      server: cleanFinalServer,
      durationMs: ttfbMs,
      setCookieCount
    });

    const chunks: Uint8Array[] = [];
    let totalRead = 0;
    let bodyTruncated = false;

    if (res.body) {
      const reader = res.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (totalRead + value.byteLength > MAX_BODY_BYTES) {
            const remain = MAX_BODY_BYTES - totalRead;
            if (remain > 0) {
              chunks.push(value.subarray(0, remain));
              totalRead += remain;
            }
            bodyTruncated = true;
            break;
          }
          chunks.push(value);
          totalRead += value.byteLength;
        }
      } catch {
        // partial body acceptable
      } finally {
        await reader.cancel().catch(() => undefined);
      }
    }

    const bodyBytes = new Uint8Array(totalRead);
    let offset = 0;
    for (const c of chunks) {
      bodyBytes.set(c, offset);
      offset += c.byteLength;
    }

    const headersMap = new Map<string, string>();
    const headersList: { name: string; value: string }[] = [];
    res.headers.forEach((value, name) => {
      headersMap.set(name.toLowerCase(), value);
      headersList.push({ name, value });
    });

    return {
      reachable: true,
      finalUrl: currentUrl,
      status: res.status,
      statusText: res.statusText || "",
      rawHeaders: res.headers,
      headersMap,
      headersList,
      bodyBytes,
      bodyTruncated,
      ttfbMs,
      totalFetchMs: Date.now() - overallStart,
      finalHopOnCloudflareIp: hopOnCfIp,
      redirectChain
    };
  }

  return {
    reachable: false,
    error: "응답을 확인할 수 없습니다.",
    finalUrl: currentUrl,
    status: 0,
    statusText: "",
    rawHeaders: new Headers(),
    headersMap: new Map(),
    headersList: [],
    bodyBytes: new Uint8Array(0),
    bodyTruncated: false,
    ttfbMs: 0,
    totalFetchMs: Date.now() - overallStart,
    finalHopOnCloudflareIp: false,
    redirectChain
  };
}

async function probePlainHttpUpgrade(
  finalUrl: URL,
  publicSuffix: string | null,
  selfHost?: string
): Promise<InspectionReport["http"]["httpToHttpsRedirect"]> {
  if (finalUrl.protocol !== "https:") return "skipped";
  const topTld = (publicSuffix || "").split(".").pop()?.toLowerCase() || "";
  if (HSTS_PRELOAD_TLDS.has(topTld)) {
    return "hsts_preload_tld";
  }
  // Same-zone Cloudflare Worker subrequests bypass outer Always-Use-HTTPS edge redirect rules
  if (selfHost) {
    const selfApex = parseTld(selfHost, { allowPrivateDomains: false }).domain;
    const targetApex = parseTld(finalUrl.hostname, { allowPrivateDomains: false }).domain;
    if (selfApex && targetApex && selfApex === targetApex) {
      return "upgraded";
    }
  }
  try {
    const httpUrl = `http://${finalUrl.hostname}/`;
    const res = await fetch(httpUrl, {
      method: "HEAD",
      redirect: "manual",
      signal: AbortSignal.timeout(2200),
      headers: { "User-Agent": BROWSER_UA }
    });
    await res.body?.cancel().catch(() => undefined);
    const loc = res.headers.get("location") || "";
    if (res.status >= 300 && res.status < 400 && loc.toLowerCase().startsWith("https://")) {
      return "upgraded";
    }
    if (res.status >= 200 && res.status < 300) {
      return "insecure_200";
    }
    return "unreachable";
  } catch {
    return "unreachable";
  }
}

export async function runFullInspection(params: {
  rawInput: string;
  selfHost?: string;
  workerColo: string | null;
  env: Env;
}): Promise<InspectionReport> {
  const startedAt = Date.now();
  const normalized = normalizeInputUrl(params.rawInput, params.selfHost);
  const initialHostname = normalized.url.hostname.toLowerCase();

  // Step 1: Execute HTTP fetch + redirect chain unwrapping first so we inspect the REAL landing domain!
  const chain = await fetchWithRedirectTrace(normalized.url, params.selfHost, params.env);

  const finalUrlObj = chain.finalUrl;
  const finalHostname = finalUrlObj.hostname.toLowerCase();
  const tld = parseTld(finalHostname, { allowPrivateDomains: true });
  const icannTld = parseTld(finalHostname, { allowPrivateDomains: false });

  // For RDAP & DNS NS/MX/TXT, use ICANN registrable domain (e.g. huny.dev, netlify.app)
  const registrableDomain = icannTld.domain || tld.domain || finalHostname;
  const { unicodeHostname, isPunycode } = punycodeToUnicodeHostname(finalHostname);

  // Step 2: Fan out all forensic collectors on the landing domain in parallel!
  // For non-Cloudflare targets, also probe raw TLS/TCP headers to recover true `Server` header overwritten by Worker fetch()
  const [
    dnsBundle,
    domainInfo,
    htmlBundle,
    ctCertificates,
    httpUpgrade,
    rawOriginProbe,
    mobileUaProbe
  ] = await Promise.all([
    inspectDns(finalHostname, registrableDomain),
    inspectRdapDomain(registrableDomain),
    analyzeHtmlAndWellKnown({
      finalUrl: finalUrlObj.toString(),
      contentType: chain.headersMap.get("content-type") || null,
      bodyBytes: chain.bodyBytes,
      selfHost: params.selfHost,
      assetsFetcher: params.env.ASSETS
    }),
    inspectCertificateTransparency(registrableDomain, finalHostname),
    probePlainHttpUpgrade(
      finalUrlObj,
      icannTld.publicSuffix || tld.publicSuffix || null,
      params.selfHost
    ),
    chain.reachable && !chain.finalHopOnCloudflareIp
      ? probeRawOriginHeaders(finalUrlObj)
      : Promise.resolve({ succeeded: false, headers: [], headersMap: new Map<string, string>() }),
    chain.reachable
      ? probeMobileUserAgent(finalUrlObj, params.selfHost)
      : Promise.resolve({
          tested: false,
          redirectsToMobileUrl: false,
          mobileRedirectTarget: null,
          varyUserAgent: false,
          mobileViewportMeta: null
        })
  ]);

  const primaryIp =
    dnsBundle.dns.records.A[0]?.data ||
    dnsBundle.dns.records.AAAA[0]?.data ||
    (tld.isIp ? finalHostname : null);

  const geoIp = await lookupGeoIp(primaryIp);

  const isOnCloudflare =
    chain.finalHopOnCloudflareIp ||
    isTargetServedByCloudflare({
      hostname: finalHostname,
      aRecords: dnsBundle.dns.records.A,
      aaaaRecords: dnsBundle.dns.records.AAAA,
      cnames: dnsBundle.dns.records.CNAME,
      asn: geoIp?.asn
    });

  // Strip Cloudflare Worker fetch() subrequest proxy headers if target is NOT on Cloudflare
  const effectiveHeaders = isOnCloudflare
    ? { headersList: chain.headersList, headersMap: chain.headersMap }
    : sanitizeNonCloudflareHeaders({
        fetchHeadersList: chain.headersList,
        rawProbe: rawOriginProbe
      });

  // Backfill recovered true server name onto final redirect hop
  if (!isOnCloudflare && chain.redirectChain.length > 0) {
    const lastHop = chain.redirectChain[chain.redirectChain.length - 1];
    const recoveredServer = effectiveHeaders.headersMap.get("server") || null;
    if (!lastHop.server && recoveredServer) {
      lastHop.server = recoveredServer;
    }
  }

  const infrastructure = buildInfrastructureProfile({
    hostname: finalHostname,
    isOnCloudflare,
    headers: effectiveHeaders.headersMap,
    cnames: dnsBundle.dns.records.CNAME,
    aRecords: dnsBundle.dns.records.A,
    aaaaRecords: dnsBundle.dns.records.AAAA,
    httpsRecords: dnsBundle.dns.records.HTTPS,
    ptrs: dnsBundle.ptrs,
    geoIp
  });

  const isHttps = finalUrlObj.protocol === "https:";
  const cookies = parseSetCookies(chain.rawHeaders, isHttps);
  const securityHeaders = evaluateSecurityHeaders({
    headers: effectiveHeaders.headersMap,
    isHttps,
    httpToHttpsRedirect: httpUpgrade,
    publicSuffix: icannTld.publicSuffix || tld.publicSuffix || null,
    allMeta: htmlBundle.page.allMeta,
    httpStatus: chain.status,
    finalUrl: finalUrlObj.toString()
  });

  const techStack = detectTechStack({
    hostname: finalHostname,
    isOnCloudflare,
    geoOrg: geoIp?.org || null,
    headers: effectiveHeaders.headersMap,
    cookies,
    cnames: dnsBundle.dns.records.CNAME,
    page: htmlBundle.page,
    raw: htmlBundle.rawSignals
  });

  const contentType = effectiveHeaders.headersMap.get("content-type") || null;
  const charsetFromHeader = contentType?.match(/charset=([A-Za-z0-9._-]+)/i)?.[1] || null;
  const contentLengthStr = effectiveHeaders.headersMap.get("content-length");
  const contentLengthHeader =
    contentLengthStr && /^\d+$/.test(contentLengthStr) ? Number(contentLengthStr) : null;

  const altSvc = effectiveHeaders.headersMap.get("alt-svc") || "";
  const protocolHint = /\bh3\b/i.test(altSvc)
    ? "HTTP/2 + HTTP/3 (QUIC)"
    : isHttps
      ? "HTTPS (HTTP/2)"
      : "HTTP/1.1";

  const target: InspectionReport["target"] = {
    rawInput: normalized.rawInput,
    normalizedUrl: normalized.url.toString(),
    finalUrl: finalUrlObj.toString(),
    scheme: isHttps ? "https" : "http",
    hostname: finalHostname,
    unicodeHostname,
    isPunycode,
    isIpLiteral: Boolean(tld.isIp),
    port: finalUrlObj.port || null,
    pathname: finalUrlObj.pathname || "/",
    queryParams: [...finalUrlObj.searchParams.entries()].slice(0, 40).map(([key, value]) => ({
      key,
      value
    })),
    registrableDomain,
    subdomain: icannTld.subdomain || null,
    publicSuffix: icannTld.publicSuffix || tld.publicSuffix || null,
    isPrivateSuffix: Boolean(tld.isPrivate),
    initialHostname,
    changedDomainOnRedirect: initialHostname !== finalHostname
  };

  const httpReport: InspectionReport["http"] = {
    reachable: chain.reachable,
    ...(chain.error ? { error: chain.error } : {}),
    status: chain.status,
    statusText: chain.statusText,
    ok: chain.status >= 200 && chain.status < 400,
    protocolHint,
    contentType,
    charset: charsetFromHeader || htmlBundle.page.charset,
    contentEncoding: effectiveHeaders.headersMap.get("content-encoding") || null,
    contentLengthHeader,
    bodyBytesRead: chain.bodyBytes.byteLength,
    bodyTruncated: chain.bodyTruncated,
    ttfbMs: chain.ttfbMs,
    totalFetchMs: chain.totalFetchMs,
    httpToHttpsRedirect: httpUpgrade,
    redirectChain: chain.redirectChain,
    clientSideRedirects: htmlBundle.clientSideRedirects,
    headers: effectiveHeaders.headersList,
    cookies,
    cache: {
      status:
        (isOnCloudflare ? effectiveHeaders.headersMap.get("cf-cache-status") : null) ||
        effectiveHeaders.headersMap.get("x-vercel-cache") ||
        effectiveHeaders.headersMap.get("x-cache") ||
        null,
      cacheControl: effectiveHeaders.headersMap.get("cache-control") || null,
      age: effectiveHeaders.headersMap.get("age") || null,
      etag: effectiveHeaders.headersMap.get("etag") || null,
      lastModified: effectiveHeaders.headersMap.get("last-modified") || null,
      vary: effectiveHeaders.headersMap.get("vary") || null
    }
  };

  const hstsRaw = effectiveHeaders.headersMap.get("strict-transport-security") || "";
  const hstsMaxAgeMatch = hstsRaw.match(/max-age=(\d+)/i);
  const caaIssuers = dnsBundle.dns.records.CAA
    .map((c) => {
      const m = c.data.match(/issue(?:wild)?\s+"?([^"\s;]+)"?/i);
      return m?.[1] || c.data;
    })
    .filter(Boolean);

  const tls: InspectionReport["tls"] = {
    httpsActive: isHttps && chain.reachable,
    hstsEnabled: Boolean(hstsRaw),
    hstsMaxAge: hstsMaxAgeMatch ? Number(hstsMaxAgeMatch[1]) : null,
    hstsPreload: /\bpreload\b/i.test(hstsRaw),
    caaRestricted: caaIssuers.length > 0,
    caaIssuers,
    ctCertificates
  };

  const verdict = evaluatePhishingAndTrust({
    target,
    hadUserInfoTrick: normalized.hadUserInfoTrick,
    userInfoValue: normalized.userInfoValue,
    http: httpReport,
    page: htmlBundle.page,
    domain: domainInfo,
    dns: dnsBundle.dns
  });

  const securityAudit = buildSecurityAudit({
    target,
    http: httpReport,
    securityHeaders,
    headersMap: effectiveHeaders.headersMap,
    page: htmlBundle.page,
    infrastructure,
    domain: domainInfo,
    dns: dnsBundle.dns,
    tls
  });

  const mobileOptimization = evaluateMobileAndTabletOptimization({
    http: httpReport,
    page: htmlBundle.page,
    raw: htmlBundle.rawSignals,
    mobileUaProbe
  });

  return {
    meta: {
      id: crypto.randomUUID(),
      inspectedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      workerColo: params.workerColo,
      version: "1.2.0"
    },
    target,
    verdict,
    http: httpReport,
    securityHeaders,
    page: htmlBundle.page,
    techStack,
    infrastructure,
    domain: domainInfo,
    dns: dnsBundle.dns,
    tls,
    securityAudit,
    mobileOptimization
  };
}
