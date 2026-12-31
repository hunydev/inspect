import { parse as parseTld } from "tldts";
import type {
  InspectionReport,
  ParsedCookie,
  PhishingSignal,
  RiskLevel,
  SecurityAuditRecommendation,
  SecurityAuditSection,
  SecurityGrade,
  SecurityHeaderCheck
} from "../shared/types";

export function parseSetCookies(rawHeaders: Headers, isHttps: boolean): ParsedCookie[] {
  let rawCookies: string[] = [];
  const anyHeaders = rawHeaders as Headers & { getSetCookie?: () => string[] };
  if (typeof anyHeaders.getSetCookie === "function") {
    rawCookies = anyHeaders.getSetCookie();
  } else {
    const single = rawHeaders.get("set-cookie");
    if (single) rawCookies = [single];
  }

  return rawCookies.slice(0, 25).map((line) => {
    const segments = line.split(";").map((s) => s.trim()).filter(Boolean);
    const first = segments[0] || "";
    const eqIdx = first.indexOf("=");
    const name = eqIdx >= 0 ? first.slice(0, eqIdx).trim() : first;
    const rawVal = eqIdx >= 0 ? first.slice(eqIdx + 1).trim() : "";
    const valuePreview =
      rawVal.length > 24 ? `${rawVal.slice(0, 18)}… (${rawVal.length}자)` : rawVal || "(빈 값)";

    let domain: string | null = null;
    let path: string | null = null;
    let expires: string | null = null;
    let maxAge: string | null = null;
    let secure = false;
    let httpOnly = false;
    let sameSite: string | null = null;

    for (const attr of segments.slice(1)) {
      const idx = attr.indexOf("=");
      const k = (idx >= 0 ? attr.slice(0, idx) : attr).trim().toLowerCase();
      const v = idx >= 0 ? attr.slice(idx + 1).trim() : "";
      if (k === "secure") secure = true;
      else if (k === "httponly") httpOnly = true;
      else if (k === "samesite") sameSite = v || null;
      else if (k === "domain") domain = v || null;
      else if (k === "path") path = v || null;
      else if (k === "expires") expires = v || null;
      else if (k === "max-age") maxAge = v || null;
    }

    const issues: string[] = [];
    if (!secure && isHttps) issues.push("Secure 플래그 누락");
    if (!httpOnly && /sess|token|auth|sid|jwt/i.test(name)) {
      issues.push("세션/인증 추정 쿠키에 HttpOnly 누락");
    }
    if (!sameSite) issues.push("SameSite 정책 미지정");
    if (sameSite?.toLowerCase() === "none" && !secure) {
      issues.push("SameSite=None 쿠키는 Secure 필수");
    }

    return {
      name,
      valuePreview,
      domain,
      path,
      expires,
      maxAge,
      secure,
      httpOnly,
      sameSite,
      issues
    };
  });
}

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

export function parseCspDirectives(rawCsp: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!rawCsp) return map;
  for (const part of rawCsp.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0]?.toLowerCase();
    if (name && !map.has(name)) {
      map.set(name, tokens.slice(1).join(" "));
    }
  }
  return map;
}

export function analyzeCspPolicy(params: {
  csp: string | null;
  metaCsp: string | null;
  cspReportOnly: string | null;
}): SecurityAuditSection["cspAnalysis"] {
  const { csp, metaCsp, cspReportOnly } = params;
  const activeRaw = csp || metaCsp || cspReportOnly || null;
  const mode: SecurityAuditSection["cspAnalysis"]["mode"] = csp
    ? "enforced"
    : metaCsp
      ? "meta"
      : cspReportOnly
        ? "report_only"
        : "missing";

  if (!activeRaw) {
    return {
      present: false,
      mode: "missing",
      directivesCount: 0,
      defaultSrc: null,
      scriptSrc: null,
      objectSrc: null,
      baseUri: null,
      frameAncestors: null,
      upgradeInsecureRequests: false,
      usesNonceOrHash: false,
      allowsUnsafeInlineScript: false,
      allowsUnsafeEvalScript: false,
      allowsWildcardScript: false,
      findings: ["CSP 정책이 설정되지 않아 인라인 XSS 및 무단 외부 스크립트 실행 방어막이 없습니다."]
    };
  }

  const dirs = parseCspDirectives(activeRaw);
  const defaultSrc = dirs.get("default-src") ?? null;
  const scriptSrc = dirs.get("script-src") ?? dirs.get("script-src-elem") ?? null;
  const effectiveScript = scriptSrc ?? defaultSrc ?? "";

  const usesNonceOrHash = /'nonce-[^']+'|'strict-dynamic'|'sha(?:256|384|512)-[^']+'/i.test(
    effectiveScript
  );
  // In CSP2/3, 'unsafe-inline' in script-src is ignored when a nonce/hash/strict-dynamic is present.
  // Also 'unsafe-inline' in style-src does NOT weaken script XSS protection.
  const allowsUnsafeInlineScript =
    !usesNonceOrHash && /'unsafe-inline'/i.test(effectiveScript);
  const allowsUnsafeEvalScript = /'unsafe-eval'/i.test(effectiveScript);
  const allowsWildcardScript =
    !/'strict-dynamic'/i.test(effectiveScript) &&
    /(?:^|\s)(?:\*|https?:|data:)(?:\s|$)/i.test(effectiveScript);

  const findings: string[] = [];
  if (mode === "report_only") {
    findings.push("차단이 아닌 위반 모니터링 전용(Content-Security-Policy-Report-Only)으로 동작 중입니다.");
  }
  if (allowsUnsafeInlineScript) {
    findings.push("script-src(또는 default-src)에 'unsafe-inline'이 허용되어 인라인 스크립트 XSS 방어력이 약화됩니다.");
  }
  if (allowsUnsafeEvalScript) {
    findings.push("script-src에 'unsafe-eval'이 포함되어 eval()/new Function() 동적 실행이 허용됩니다.");
  }
  if (allowsWildcardScript) {
    findings.push("script-src에 광범위한 와일드카드(* 또는 https:) 소스가 허용되어 있습니다.");
  }
  if (!allowsUnsafeInlineScript && !allowsUnsafeEvalScript && !allowsWildcardScript && mode === "enforced") {
    findings.push("script-src에 'unsafe-inline' 및 'unsafe-eval' 없이 엄격한 스크립트 실행 제어가 적용되어 있습니다.");
  }

  return {
    present: true,
    mode,
    directivesCount: dirs.size,
    defaultSrc,
    scriptSrc,
    objectSrc: dirs.get("object-src") ?? null,
    baseUri: dirs.get("base-uri") ?? null,
    frameAncestors: dirs.get("frame-ancestors") ?? null,
    upgradeInsecureRequests: dirs.has("upgrade-insecure-requests"),
    usesNonceOrHash,
    allowsUnsafeInlineScript,
    allowsUnsafeEvalScript,
    allowsWildcardScript,
    findings
  };
}

export function evaluateSecurityHeaders(params: {
  headers: Map<string, string>;
  isHttps: boolean;
  httpToHttpsRedirect: InspectionReport["http"]["httpToHttpsRedirect"];
  publicSuffix: string | null;
  allMeta: InspectionReport["page"]["allMeta"];
  httpStatus: number;
  finalUrl: string;
}): InspectionReport["securityHeaders"] {
  const { headers, isHttps, httpToHttpsRedirect, publicSuffix, allMeta, httpStatus, finalUrl } =
    params;
  let score = 0;
  const checks: SecurityHeaderCheck[] = [];
  const topTld = (publicSuffix || "").split(".").pop()?.toLowerCase() || "";
  const isPreloadTld = HSTS_PRELOAD_TLDS.has(topTld);

  // 1. Baseline HTTPS & Transport Upgrade (25 pts)
  if (isHttps) {
    if (httpToHttpsRedirect === "upgraded" || httpToHttpsRedirect === "hsts_preload_tld") {
      score += 25;
      checks.push({
        header: "HTTPS / TLS Transport",
        label: "전송 구간 암호화 및 HTTP→HTTPS 강제 전환",
        status: "pass",
        value:
          httpToHttpsRedirect === "hsts_preload_tld"
            ? `HTTPS 활성 (.${topTld} 브라우저 HSTS Preload 강제 TLD)`
            : "HTTPS 활성 + 평문 HTTP(80) 자동 리다이렉트 확인됨",
        recommendation: "기본 전송 계층 암호화 및 평문 자동 업그레이드가 정상 작동합니다."
      });
    } else if (httpToHttpsRedirect === "insecure_200") {
      score += 17;
      checks.push({
        header: "HTTPS / TLS Transport",
        label: "전송 구간 암호화 (평문 HTTP 병행 허용)",
        status: "warn",
        value: "HTTPS 활성 · 단, http://(80포트) 접속 시 리다이렉트 없이 200 응답",
        recommendation:
          "HTTPS는 정상이나 http:// 접속 시 https://로 301 리다이렉트하지 않고 평문 응답을 허용하고 있습니다 (예: Google 등 레거시 호환 목적)."
      });
    } else {
      score += 22;
      checks.push({
        header: "HTTPS / TLS Transport",
        label: "전송 구간 암호화",
        status: "pass",
        value: "HTTPS 활성 (80포트 비활성 또는 HTTPS 전용)",
        recommendation: "전송 계층이 TLS로 암호화되어 있습니다."
      });
    }
  } else {
    checks.push({
      header: "HTTPS / TLS Transport",
      label: "전송 구간 암호화",
      status: "fail",
      value: "평문 HTTP (암호화 미적용)",
      recommendation: "TLS 인증서를 적용하고 모든 트래픽을 HTTPS로 전환해야 합니다."
    });
  }

  // 2. Strict-Transport-Security (HSTS) (20 pts)
  const hsts = headers.get("strict-transport-security") || null;
  if (!isHttps) {
    checks.push({
      header: "Strict-Transport-Security",
      label: "HSTS (브라우저 HTTPS 고정 정책)",
      status: "fail",
      value: hsts,
      recommendation: "HTTPS 적용 후 Strict-Transport-Security 헤더를 구성하세요."
    });
  } else if (hsts) {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (maxAge >= 15_552_000) {
      score += 20;
      checks.push({
        header: "Strict-Transport-Security",
        label: "HSTS (브라우저 HTTPS 고정 정책)",
        status: "pass",
        value: hsts,
        recommendation: "6개월 이상의 충분한 max-age로 안전하게 설정되어 있습니다."
      });
    } else {
      score += 13;
      checks.push({
        header: "Strict-Transport-Security",
        label: "HSTS (브라우저 HTTPS 고정 정책)",
        status: "warn",
        value: hsts,
        recommendation: "HSTS가 활성화되어 있으나 max-age=31536000(1년) 이상을 권장합니다."
      });
    }
  } else if (isPreloadTld) {
    score += 18;
    checks.push({
      header: "Strict-Transport-Security",
      label: "HSTS (TLD 레벨 브라우저 내장 Preload)",
      status: "pass",
      value: `.${topTld} 도메인 (모든 모던 브라우저 HSTS Preload 내장)`,
      recommendation: `.${topTld} 최상위 도메인은 브라우저 엔진에 HSTS가 기본 내장되어 평문 연결이 원천 차단됩니다.`
    });
  } else {
    checks.push({
      header: "Strict-Transport-Security",
      label: "HSTS (브라우저 HTTPS 고정 정책)",
      status: "fail",
      value: null,
      recommendation:
        "응답 헤더에 HSTS가 없습니다. (일부 대형 도메인은 브라우저 Preload 목록에만 등재하기도 하나, 명시적 헤더 추가를 권장합니다.)"
    });
  }

  // 3. Content-Security-Policy (Header, Report-Only, or <meta http-equiv>) (20 pts)
  const csp = headers.get("content-security-policy") || null;
  const cspReportOnly = headers.get("content-security-policy-report-only") || null;
  const metaCsp =
    allMeta.find(
      (m) => m.attrType === "http-equiv" && m.key.toLowerCase() === "content-security-policy"
    )?.content || null;
  const cspInfo = analyzeCspPolicy({ csp, metaCsp, cspReportOnly });

  if (csp) {
    const hasWeakScript =
      cspInfo.allowsUnsafeInlineScript ||
      cspInfo.allowsUnsafeEvalScript ||
      cspInfo.allowsWildcardScript;
    score += hasWeakScript ? 15 : 20;
    checks.push({
      header: "Content-Security-Policy",
      label: "CSP (스크립트 인젝션·XSS 방어 정책)",
      status: hasWeakScript ? "warn" : "pass",
      value: csp.length > 240 ? `${csp.slice(0, 240)}…` : csp,
      recommendation:
        cspInfo.findings[0] ||
        "엄격한 CSP(script-src 인라인 실행 차단 또는 Nonce/Hash 정책)가 적용되어 있습니다."
    });
  } else if (metaCsp) {
    score += 14;
    checks.push({
      header: "Content-Security-Policy (Meta)",
      label: "CSP (<meta http-equiv> 태그 적용)",
      status: "pass",
      value: metaCsp.length > 240 ? `${metaCsp.slice(0, 240)}…` : metaCsp,
      recommendation: "HTML meta 태그로 CSP가 적용되어 있습니다 (frame-ancestors 등 일부 지시어는 HTTP 헤더 권장)."
    });
  } else if (cspReportOnly) {
    score += 10;
    checks.push({
      header: "Content-Security-Policy-Report-Only",
      label: "CSP (모니터링 전용 Report-Only 정책)",
      status: "warn",
      value: cspReportOnly.length > 240 ? `${cspReportOnly.slice(0, 240)}…` : cspReportOnly,
      recommendation:
        "차단 대신 위반 리포팅(Report-Only) 모드로 운용 중입니다 (Google 등 대형 서비스에서 호환성 모니터링용으로 사용)."
    });
  } else {
    checks.push({
      header: "Content-Security-Policy",
      label: "CSP (스크립트 인젝션·XSS 방어 정책)",
      status: "fail",
      value: null,
      recommendation: "실제 응답에 CSP 헤더가 없습니다. XSS 방어를 위해 Content-Security-Policy 구성을 권장합니다."
    });
  }

  // 4. Clickjacking protection: X-Frame-Options or CSP frame-ancestors (13 pts)
  const xfo = headers.get("x-frame-options") || null;
  const hasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  if (hasFrameAncestors || (xfo && /^(deny|sameorigin)/i.test(xfo.trim()))) {
    score += 13;
    checks.push({
      header: "X-Frame-Options / frame-ancestors",
      label: "클릭재킹(외부 iframe 삽입) 방어",
      status: "pass",
      value: xfo || "CSP frame-ancestors 적용됨",
      recommendation: "무단 외부 iframe 임베딩으로부터 보호되고 있습니다."
    });
  } else {
    checks.push({
      header: "X-Frame-Options",
      label: "클릭재킹(외부 iframe 삽입) 방어",
      status: "fail",
      value: xfo,
      recommendation: "X-Frame-Options: SAMEORIGIN 또는 CSP frame-ancestors 설정이 없습니다."
    });
  }

  // 5. X-Content-Type-Options (10 pts)
  const xcto = headers.get("x-content-type-options") || null;
  if (xcto?.toLowerCase().includes("nosniff")) {
    score += 10;
    checks.push({
      header: "X-Content-Type-Options",
      label: "MIME 타입 스니핑 방지",
      status: "pass",
      value: xcto,
      recommendation: "nosniff가 올바르게 적용되어 있습니다."
    });
  } else {
    checks.push({
      header: "X-Content-Type-Options",
      label: "MIME 타입 스니핑 방지",
      status: "fail",
      value: xcto,
      recommendation: "실제 응답에 X-Content-Type-Options: nosniff 헤더가 없습니다."
    });
  }

  // 6. Modern Isolation & Privacy: Referrer-Policy / COOP / Permissions-Policy (12 pts combined)
  const refPol = headers.get("referrer-policy") || null;
  const coop = headers.get("cross-origin-opener-policy") || null;
  const corp = headers.get("cross-origin-resource-policy") || null;
  const permPol = headers.get("permissions-policy") || null;

  if (refPol) {
    const unsafeRef = /unsafe-url/i.test(refPol);
    score += unsafeRef ? 2 : 5;
    checks.push({
      header: "Referrer-Policy",
      label: "리퍼러 노출 제어",
      status: unsafeRef ? "warn" : "pass",
      value: refPol,
      recommendation: unsafeRef
        ? "unsafe-url로 설정되어 있어 외부 이동 시 전체 URL 경로가 전달됩니다."
        : "리퍼러 정책이 명시되어 있습니다. (미지정 시에도 모던 브라우저는 strict-origin-when-cross-origin을 기본 적용합니다.)"
    });
  } else {
    // Modern browsers default to strict-origin-when-cross-origin
    score += 2;
    checks.push({
      header: "Referrer-Policy",
      label: "리퍼러 노출 제어",
      status: "info",
      value: null,
      recommendation:
        "헤더 미지정 (모던 브라우저는 기본값으로 strict-origin-when-cross-origin을 자동 적용합니다)."
    });
  }

  const isolationParts = [
    coop ? `COOP: ${coop.split(";")[0]}` : null,
    corp ? `CORP: ${corp}` : null,
    permPol ? `Permissions: ${permPol.slice(0, 80)}` : null
  ].filter(Boolean);

  if (isolationParts.length > 0) {
    score += Math.min(7, isolationParts.length * 4);
    checks.push({
      header: "COOP / CORP / Permissions-Policy",
      label: "브라우저 프로세스 격리 및 권한 제한",
      status: "pass",
      value: isolationParts.join(" · "),
      recommendation: "모던 브라우저 창/리소스 격리 또는 민감 API 권한 제어가 적용되어 있습니다."
    });
  } else {
    checks.push({
      header: "COOP / Permissions-Policy",
      label: "브라우저 프로세스 격리 및 권한 제한",
      status: "info",
      value: null,
      recommendation: "선택 항목: Cross-Origin-Opener-Policy 또는 Permissions-Policy 추가 시 점수가 향상됩니다."
    });
  }

  score = Math.min(100, score);

  // Check version / stack disclosure headers & Bot-block / Challenge page warning
  const leakedHeaders: InspectionReport["securityHeaders"]["leakedHeaders"] = [];
  if (httpStatus === 429 || /\/sorry\/index/i.test(finalUrl)) {
    leakedHeaders.push({
      header: `HTTP ${httpStatus || 429} Bot Challenge`,
      value: finalUrl.slice(0, 90),
      note: "대상 서버가 클라우드 데이터센터 IP 요청에 대해 봇 제한(CAPTCHA/429) 페이지를 반환했습니다. 실제 일반 브라우저 접속 시의 헤더와 일부 다를 수 있습니다."
    });
  }
  const xPoweredBy = headers.get("x-powered-by");
  if (xPoweredBy) {
    leakedHeaders.push({
      header: "X-Powered-By",
      value: xPoweredBy,
      note: "백엔드 프레임워크/버전 정보가 노출됩니다. 프로덕션에서는 제거를 권장합니다."
    });
  }
  const serverVal = headers.get("server");
  if (serverVal && /\/[0-9]+\.[0-9]+/.test(serverVal)) {
    leakedHeaders.push({
      header: "Server",
      value: serverVal,
      note: "웹 서버의 세부 버전 번호가 노출되고 있습니다 (server_tokens off 권장)."
    });
  }
  const aspVer = headers.get("x-aspnet-version");
  if (aspVer) {
    leakedHeaders.push({
      header: "X-AspNet-Version",
      value: aspVer,
      note: "ASP.NET 런타임 세부 버전이 노출됩니다."
    });
  }

  let grade: SecurityGrade = "F";
  if (!isHttps) {
    grade = "F";
  } else if (score >= 90) {
    grade = "A+";
  } else if (score >= 78) {
    grade = "A";
  } else if (score >= 60) {
    grade = "B";
  } else if (score >= 42) {
    grade = "C";
  } else if (score >= 20) {
    grade = "D";
  }

  return {
    grade,
    score,
    checks,
    leakedHeaders
  };
}

export function buildSecurityAudit(params: {
  target: InspectionReport["target"];
  http: InspectionReport["http"];
  securityHeaders: InspectionReport["securityHeaders"];
  headersMap: Map<string, string>;
  page: InspectionReport["page"];
  infrastructure: InspectionReport["infrastructure"];
  domain: InspectionReport["domain"];
  dns: InspectionReport["dns"];
  tls: InspectionReport["tls"];
}): SecurityAuditSection {
  const {
    target,
    http,
    securityHeaders,
    headersMap,
    page,
    infrastructure,
    domain,
    dns,
    tls
  } = params;

  const topTld = (target.publicSuffix || "").split(".").pop()?.toLowerCase() || "";
  const isPreloadTld = HSTS_PRELOAD_TLDS.has(topTld);
  const hstsRaw = headersMap.get("strict-transport-security") || "";

  const csp = headersMap.get("content-security-policy") || null;
  const cspReportOnly = headersMap.get("content-security-policy-report-only") || null;
  const metaCsp =
    page.allMeta.find(
      (m) => m.attrType === "http-equiv" && m.key.toLowerCase() === "content-security-policy"
    )?.content || null;
  const cspAnalysis = analyzeCspPolicy({ csp, metaCsp, cspReportOnly });

  const activeCert =
    tls.ctCertificates.find((c) => !c.isExpired) || tls.ctCertificates[0] || null;

  const transferLockEnabled = domain.statuses.some((s) =>
    /transfer\s*prohibited/i.test(s.raw.replace(/[_-]+/g, " "))
  );

  const spfPolicy = dns.mailSecurity.spfPolicy;
  const dmarcPolicy = dns.mailSecurity.dmarcPolicy;
  const spfStrong = spfPolicy === "hardfail" || spfPolicy === "softfail";
  const dmarcStrong = dmarcPolicy === "reject" || dmarcPolicy === "quarantine";
  const emailSpoofingRisk: "low" | "medium" | "high" =
    spfStrong && dmarcStrong
      ? "low"
      : spfStrong || dmarcPolicy === "none"
        ? "medium"
        : "high";

  const baseApex = target.registrableDomain.toLowerCase();
  const thirdPartyScriptDomains = page.assets.scriptDomains
    .map((d) => d.domain)
    .filter((dom) => dom !== baseApex && !dom.endsWith(`.${baseApex}`));

  const externalIframeUrls = page.assets.iframeUrls.filter((u) => {
    try {
      const h = new URL(u).hostname.toLowerCase();
      return h !== baseApex && !h.endsWith(`.${baseApex}`);
    } catch {
      return false;
    }
  });

  const cookieIssues: string[] = [];
  let insecureCookiesCount = 0;
  for (const ck of http.cookies) {
    if (ck.issues.length > 0) {
      insecureCookiesCount++;
      cookieIssues.push(`${ck.name}: ${ck.issues.join(", ")}`);
    }
  }

  // Build prioritized security recommendations
  const recommendations: SecurityAuditRecommendation[] = [];

  if (!tls.httpsActive) {
    recommendations.push({
      priority: "high",
      category: "transport",
      title: "HTTPS(TLS) 암호화 즉시 적용 필요",
      action: "모든 웹 트래픽을 TLS로 암호화하고 80포트(HTTP) 요청을 443포트(HTTPS)로 301 리다이렉트하세요."
    });
  } else if (http.httpToHttpsRedirect === "insecure_200") {
    recommendations.push({
      priority: "medium",
      category: "transport",
      title: "평문 HTTP(80포트) 접속 시 HTTPS 자동 리다이렉트 구성",
      action: "http://로 접속할 때 평문 200 응답 대신 https://로 301 영구 리다이렉트하도록 설정하세요."
    });
  }

  if (tls.httpsActive && !tls.hstsEnabled && !isPreloadTld) {
    recommendations.push({
      priority: "medium",
      category: "headers",
      title: "Strict-Transport-Security (HSTS) 헤더 추가",
      action: "Strict-Transport-Security: max-age=31536000; includeSubDomains 설정으로 SSL Stripping 다운그레이드 공격을 차단하세요."
    });
  }

  if (!cspAnalysis.present) {
    recommendations.push({
      priority: "medium",
      category: "csp",
      title: "Content-Security-Policy (CSP) 도입",
      action: "XSS 및 악성 외부 스크립트 로드를 방어하기 위해 default-src 'self' 및 script-src 허용 목록(또는 Nonce)을 설정하세요."
    });
  } else if (
    cspAnalysis.mode === "report_only" ||
    cspAnalysis.allowsUnsafeInlineScript ||
    cspAnalysis.allowsUnsafeEvalScript
  ) {
    recommendations.push({
      priority: "low",
      category: "csp",
      title: "CSP 스크립트 실행 정책 강화",
      action:
        cspAnalysis.mode === "report_only"
          ? "Report-Only 모니터링 검증 완료 후 강제 적용(Content-Security-Policy) 헤더로 전환을 검토하세요."
          : "script-src에서 'unsafe-inline' / 'unsafe-eval'을 제거하거나 Nonce/Hash 방식으로 전환하면 XSS 방어력이 극대화됩니다."
    });
  }

  const xfoCheck = securityHeaders.checks.find((c) => c.header.startsWith("X-Frame-Options"));
  if (xfoCheck?.status === "fail") {
    recommendations.push({
      priority: "medium",
      category: "headers",
      title: "클릭재킹(Clickjacking) 방어 헤더 설정",
      action: "X-Frame-Options: SAMEORIGIN 또는 CSP frame-ancestors 'self'를 추가해 외부 사이트의 무단 iframe 삽입을 차단하세요."
    });
  }

  const xctoCheck = securityHeaders.checks.find((c) => c.header === "X-Content-Type-Options");
  if (xctoCheck?.status === "fail") {
    recommendations.push({
      priority: "low",
      category: "headers",
      title: "MIME 스니핑 방지 헤더 추가",
      action: "X-Content-Type-Options: nosniff 헤더를 추가해 브라우저의 임의 MIME 실행을 차단하세요."
    });
  }

  if (insecureCookiesCount > 0) {
    recommendations.push({
      priority: "medium",
      category: "cookies",
      title: `보안 플래그가 누락된 쿠키 ${insecureCookiesCount}개 보완`,
      action: "세션 및 주요 쿠키에 Secure, HttpOnly, SameSite=Lax(또는 Strict) 속성을 명시하세요."
    });
  }

  if (emailSpoofingRisk === "high" || emailSpoofingRisk === "medium") {
    recommendations.push({
      priority: emailSpoofingRisk === "high" ? "medium" : "low",
      category: "dns_email",
      title: "도메인 사칭 이메일 방어(SPF / DMARC) 강화",
      action:
        !spfStrong
          ? "DNS TXT에 SPF(v=spf1 ... ~all 또는 -all)와 _dmarc 레코드(v=DMARC1; p=quarantine|reject)를 구성해 도메인 발신 사칭을 차단하세요."
          : "_dmarc TXT 레코드의 정책을 p=quarantine 또는 p=reject로 강화하면 피싱 메일 사칭을 효과적으로 막을 수 있습니다."
    });
  }

  if (securityHeaders.leakedHeaders.length > 0) {
    recommendations.push({
      priority: "low",
      category: "headers",
      title: "서버/프레임워크 버전 노출 헤더 비활성화",
      action: `${securityHeaders.leakedHeaders.map((l) => l.header).join(", ")} 헤더 노출을 제거해 공격자의 버전별 취약점 탐색을 어렵게 하세요.`
    });
  }

  if (page.forms.insecureActionForms > 0 || page.forms.suspiciousExfilEndpoints.length > 0) {
    recommendations.push({
      priority: "high",
      category: "content",
      title: "위험한 폼 전송 경로 즉시 점검",
      action: "평문 HTTP로 제출되는 폼 또는 외부 메신저 웹훅 전송 스크립트가 감지되었습니다. 데이터 유출 여부를 즉시 확인하세요."
    });
  }

  // Composite technical security score (75% HTTP/Transport security headers + 15% DNS/Email/Domain + 10% Cookie/Form hygiene)
  let dnsBonus = 0;
  if (dns.dnssecValidated) dnsBonus += 4;
  if (transferLockEnabled) dnsBonus += 3;
  if (spfStrong) dnsBonus += 4;
  if (dmarcStrong) dnsBonus += 4;
  else if (dmarcPolicy === "none") dnsBonus += 2;

  let hygieneScore = 10;
  if (insecureCookiesCount > 0) hygieneScore -= Math.min(5, insecureCookiesCount * 2);
  if (page.forms.insecureActionForms > 0) hygieneScore -= 5;
  if (securityHeaders.leakedHeaders.length > 0) hygieneScore -= 2;
  hygieneScore = Math.max(0, hygieneScore);

  const overallSecurityScore = !tls.httpsActive
    ? Math.min(19, Math.round(securityHeaders.score * 0.5))
    : Math.min(
        100,
        Math.round(securityHeaders.score * 0.75 + dnsBonus + hygieneScore)
      );

  let overallSecurityGrade: SecurityGrade = "F";
  if (!tls.httpsActive) overallSecurityGrade = "F";
  else if (overallSecurityScore >= 90) overallSecurityGrade = "A+";
  else if (overallSecurityScore >= 78) overallSecurityGrade = "A";
  else if (overallSecurityScore >= 60) overallSecurityGrade = "B";
  else if (overallSecurityScore >= 42) overallSecurityGrade = "C";
  else if (overallSecurityScore >= 20) overallSecurityGrade = "D";

  const postureSummaryKo = !tls.httpsActive
    ? "평문 HTTP로 서비스되고 있어 전송 구간 감청·변조 위험에 노출되어 있습니다. TLS 적용이 시급합니다."
    : overallSecurityGrade.startsWith("A")
      ? `전송 암호화, 핵심 HTTP 보안 헤더(${securityHeaders.grade}), 도메인/이메일 보호 정책이 전반적으로 매우 우수하게 구축되어 있습니다.`
      : overallSecurityGrade === "B"
        ? `HTTPS 암호화 및 주요 방어 헤더가 적용되어 있으며, ${recommendations[0]?.title || "일부 권장 정책"} 보완 시 A 등급 이상 달성이 가능합니다.`
        : `기본 HTTPS 암호화는 활성화되어 있으나 ${recommendations.slice(0, 2).map((r) => r.title).join(", ") || "브라우저 보안 헤더"} 보강이 권장됩니다.`;

  return {
    overallSecurityScore,
    overallSecurityGrade,
    postureSummaryKo,
    transportSecurity: {
      https: tls.httpsActive,
      httpToHttpsRedirect: http.httpToHttpsRedirect,
      http3Supported: infrastructure.http3Supported,
      hsts: {
        enabled: tls.hstsEnabled || isPreloadTld,
        maxAge: tls.hstsMaxAge,
        includeSubDomains: /includesubdomains/i.test(hstsRaw),
        preload: tls.hstsPreload,
        preloadTld: isPreloadTld
      },
      caa: {
        restricted: tls.caaRestricted,
        allowedCas: tls.caaIssuers
      },
      activeCertificate: activeCert
        ? {
            issuer: activeCert.issuerName,
            validFrom: activeCert.notBefore,
            validTo: activeCert.notAfter,
            daysRemaining: activeCert.daysRemaining,
            sanCount: activeCert.dnsNames.length,
            sha256: activeCert.sha256
          }
        : null
    },
    cspAnalysis,
    domainAndDnsSecurity: {
      dnssecValidated: dns.dnssecValidated,
      transferLockEnabled,
      spfConfigured: Boolean(dns.mailSecurity.spfRaw),
      spfPolicy,
      dmarcConfigured: Boolean(dns.mailSecurity.dmarcRaw),
      dmarcPolicy,
      emailSpoofingRisk,
      abuseContact: domain.abuseEmail || domain.abusePhone || null,
      securityTxtFound: page.wellKnown.securityTxt.found,
      securityTxtContacts: page.wellKnown.securityTxt.contact
    },
    surfaceAndSupplyChain: {
      thirdPartyScriptDomainsCount: thirdPartyScriptDomains.length,
      thirdPartyScriptDomains,
      externalIframesCount: externalIframeUrls.length,
      externalIframeUrls,
      insecureHttpLinksCount: page.links.insecureHttp,
      passwordFormsCount: page.forms.passwordInputs,
      externalActionFormsCount: page.forms.externalActionForms,
      insecureActionFormsCount: page.forms.insecureActionForms,
      suspiciousExfilEndpoints: page.forms.suspiciousExfilEndpoints,
      cookiesTotal: http.cookies.length,
      insecureCookiesCount,
      cookieIssues,
      informationDisclosureHeaders: securityHeaders.leakedHeaders
    },
    recommendations
  };
}

// === Phishing & Smishing Threat Forensics ===

const URL_SHORTENERS: Record<string, string> = {
  "bit.ly": "Bitly",
  "tinyurl.com": "TinyURL",
  "t.co": "X (Twitter) t.co",
  "goo.gl": "Google URL Shortener",
  "is.gd": "is.gd",
  "v.gd": "v.gd",
  "cutt.ly": "Cutt.ly",
  "rebrand.ly": "Rebrandly",
  "ow.ly": "Hootsuite Ow.ly",
  "buff.ly": "Buffer",
  "shorturl.at": "ShortURL",
  "tiny.cc": "Tiny.cc",
  "han.gl": "한글 단축URL (han.gl)",
  "vo.la": "보라 (vo.la)",
  "me2.do": "네이버 단축URL (me2.do)",
  "me2.kr": "me2.kr",
  "url.kr": "url.kr",
  "buly.kr": "buly.kr",
  "abit.ly": "abit.ly",
  "tuney.kr": "tuney.kr"
};

const ABUSED_TLDS = new Set([
  "top",
  "xyz",
  "icu",
  "buzz",
  "cfd",
  "sbs",
  "cyou",
  "click",
  "link",
  "rest",
  "fit",
  "gq",
  "tk",
  "ml",
  "ga",
  "cf",
  "loan",
  "work",
  "zip",
  "mov"
]);

const DANGEROUS_EXTENSIONS = /\.(apk|exe|scr|msi|bat|cmd|ps1|vbs|jar|hta|iso|dmg)(\?|$)/i;

interface BrandProfile {
  name: string;
  keywords: RegExp;
  hostKeywords: RegExp;
  officialDomains: string[];
}

const PROTECTED_BRANDS: BrandProfile[] = [
  {
    name: "네이버 (NAVER)",
    keywords: /네이버|naver\s*(?:로그인|아이디|페이|멤버십|보안|인증)/i,
    hostKeywords: /(?:^|[.-])naver(?:[.-]|$)/i,
    officialDomains: ["naver.com", "naver.me", "pstatic.net", "navercorp.com", "navercloudcorp.com", "line.me"]
  },
  {
    name: "카카오 (Kakao)",
    keywords: /카카오(?:톡|페이|뱅크|계정|\s*로그인)|kakaotalk|kakaopay|kakaobank/i,
    hostKeywords: /(?:^|[.-])kakao(?:talk|pay|bank)?(?:[.-]|$)/i,
    officialDomains: ["kakao.com", "kakaocorp.com", "kakaopay.com", "kakaobank.com", "daum.net", "tistory.com", "kakaocdn.net"]
  },
  {
    name: "토스 (Toss)",
    keywords: /토스(?:뱅크|페이|증권|\s*본인인증)|tossbank|tosspayments/i,
    hostKeywords: /(?:^|[.-])toss(?:bank|pay)?(?:[.-]|$)/i,
    officialDomains: ["toss.im", "tossbank.com", "tosspayments.com", "tossplace.com"]
  },
  {
    name: "KB국민은행 / 국민카드",
    keywords: /KB\s*국민(?:은행|카드)|국민은행\s*인터넷뱅킹|kbstar/i,
    hostKeywords: /(?:^|[.-])kbstar(?:[.-]|$)/i,
    officialDomains: ["kbstar.com", "kbcard.com", "kbfg.com", "kbbank.com"]
  },
  {
    name: "신한은행 / 신한카드",
    keywords: /신한(?:은행|카드|쏠|SOL)/i,
    hostKeywords: /(?:^|[.-])shinhan(?:[.-]|$)/i,
    officialDomains: ["shinhan.com", "shinhancard.com", "shinhansec.com"]
  },
  {
    name: "우리은행 / 우리카드",
    keywords: /우리(?:은행|카드|WON뱅킹)/i,
    hostKeywords: /(?:^|[.-])wooribank(?:[.-]|$)/i,
    officialDomains: ["wooribank.com", "wooricard.com", "woorifg.com"]
  },
  {
    name: "하나은행 / 하나카드",
    keywords: /하나(?:은행|카드|원큐)/i,
    hostKeywords: /(?:^|[.-])kebhana|hanabank(?:[.-]|$)/i,
    officialDomains: ["kebhana.com", "hanabank.com", "hanacard.co.kr", "hanafn.com"]
  },
  {
    name: "NH농협은행",
    keywords: /NH\s*농협(?:은행|카드)|농협\s*인터넷뱅킹/i,
    hostKeywords: /(?:^|[.-])nonghyup(?:[.-]|$)/i,
    officialDomains: ["nonghyup.com", "nhbank.com", "nhqv.com"]
  },
  {
    name: "쿠팡 (Coupang)",
    keywords: /쿠팡\s*(?:로그인|배송|주문|로켓)|coupang/i,
    hostKeywords: /(?:^|[.-])coupang(?:[.-]|$)/i,
    officialDomains: ["coupang.com", "coupangcdn.com", "coupangpay.com"]
  },
  {
    name: "CJ대한통운",
    keywords: /CJ\s*대한통운|대한통운\s*택배/i,
    hostKeywords: /cjlogistics/i,
    officialDomains: ["cjlogistics.com", "cj.net"]
  },
  {
    name: "우체국 / 정부·공공기관",
    keywords: /우체국\s*택배|정부24|국세청\s*홈택스|국민건강보험|경찰청\s*교통민원|대검찰청/i,
    hostKeywords: /epost|gov24|hometax|nhis/i,
    officialDomains: ["go.kr", "or.kr", "epost.go.kr", "gov.kr", "hometax.go.kr", "nhis.or.kr"]
  },
  {
    name: "Apple",
    keywords: /Apple\s*ID|iCloud\s*(?:로그인|Sign\s*in)/i,
    hostKeywords: /(?:^|[.-])(?:icloud|appleid)(?:[.-]|$)/i,
    officialDomains: ["apple.com", "icloud.com", "cdn-apple.com"]
  },
  {
    name: "Google",
    keywords: /Google\s*(?:계정\s*로그인|Sign\s*in\s*-\s*Google\s*Accounts)/i,
    hostKeywords: /(?:^|[.-])google-?(?:login|account|verify)(?:[.-]|$)/i,
    officialDomains: ["google.com", "google.co.kr", "googleapis.com", "gstatic.com", "youtube.com", "appspot.com", "withgoogle.com"]
  },
  {
    name: "Microsoft",
    keywords: /Microsoft\s*(?:계정|Sign\s*in\s*to\s*your\s*account)|Office\s*365\s*Login/i,
    hostKeywords: /(?:^|[.-])(?:microsoftonline|live-login|office365-login)(?:[.-]|$)/i,
    officialDomains: ["microsoft.com", "live.com", "microsoftonline.com", "office.com", "azure.com", "github.com"]
  },
  {
    name: "PayPal",
    keywords: /Log\s*in\s*to\s*your\s*PayPal|페이팔\s*로그인/i,
    hostKeywords: /(?:^|[.-])paypal(?:[.-]|$)/i,
    officialDomains: ["paypal.com", "paypalobjects.com"]
  },
  {
    name: "Telegram",
    keywords: /Telegram\s*(?:Web\s*Login|계정\s*인증)/i,
    hostKeywords: /(?:^|[.-])telegram(?:[.-]|$)/i,
    officialDomains: ["telegram.org", "t.me", "telesco.pe"]
  }
];

function hasMixedConfusableScript(unicodeHostname: string): boolean {
  const labels = unicodeHostname.split(".");
  for (const label of labels) {
    const hasLatin = /[a-zA-Z]/.test(label);
    const hasCyrillicOrGreek = /[\u0370-\u03FF\u0400-\u04FF]/.test(label);
    if (hasLatin && hasCyrillicOrGreek) {
      return true;
    }
    // Pure Cyrillic/Greek pretending to be ASCII brand in non-ccTLD
    if (hasCyrillicOrGreek && !/\.(ru|su|рф|ua|bg|gr|rs|by|kz)$/i.test(unicodeHostname)) {
      return true;
    }
  }
  return false;
}

export function evaluatePhishingAndTrust(params: {
  target: InspectionReport["target"];
  hadUserInfoTrick: boolean;
  userInfoValue: string | null;
  http: InspectionReport["http"];
  page: InspectionReport["page"];
  domain: InspectionReport["domain"];
  dns: InspectionReport["dns"];
}): InspectionReport["verdict"] {
  const { target, hadUserInfoTrick, userInfoValue, http, page, domain, dns } = params;
  let score = 100;
  const signals: PhishingSignal[] = [];

  const initialApex =
    parseTld(target.initialHostname, { allowPrivateDomains: true }).domain ||
    target.initialHostname.toLowerCase();
  const shortenerService = URL_SHORTENERS[initialApex] || URL_SHORTENERS[target.initialHostname.toLowerCase()] || null;
  const isShortenerOrigin = Boolean(shortenerService);

  if (isShortenerOrigin) {
    score -= 8;
    signals.push({
      id: "shortener_unwrapped",
      severity: "low",
      category: "redirect",
      title: `단축 URL(${shortenerService}) 경유 감지`,
      detail: "문자(SMS)·메신저 피싱에서 실제 목적지를 숨기기 위해 자주 사용하는 단축 URL입니다. 최종 도착 도메인을 반드시 확인하세요.",
      evidence: `${target.initialHostname} → ${target.hostname}`
    });
  }

  // 1. UserInfo @ credential trick (e.g. https://naver.com@evil.xyz)
  if (hadUserInfoTrick) {
    score -= 55;
    signals.push({
      id: "userinfo_trick",
      severity: "critical",
      category: "domain",
      title: "URL '@' 주소 위장 기법 감지",
      detail: "URL 앞부분에 신뢰할 수 있는 사이트 이름을 넣고 '@' 뒤에 실제 악성 호스트를 숨기는 전형적인 피싱 기법입니다.",
      evidence: `${userInfoValue || "user"}@${target.hostname}`
    });
  }

  // 2. Raw IP address host
  if (target.isIpLiteral) {
    score -= 35;
    signals.push({
      id: "raw_ip_host",
      severity: "high",
      category: "domain",
      title: "정식 도메인 없이 숫자 IP 주소 직접 사용",
      detail: "정상 금융·공공·기업 서비스는 문자 링크에 원시 IP 주소를 사용하지 않습니다. 스미싱 C2 또는 임시 피싱 서버 가능성이 높습니다.",
      evidence: target.hostname
    });
  }

  // 3. Non-standard port
  if (target.port && target.port !== "80" && target.port !== "443") {
    score -= 18;
    signals.push({
      id: "non_standard_port",
      severity: "medium",
      category: "domain",
      title: `비표준 포트 번호(:${target.port}) 사용`,
      detail: "일반적인 웹 서비스 포트(80/443)가 아닌 비표준 포트를 통해 서빙되고 있습니다.",
      evidence: `${target.hostname}:${target.port}`
    });
  }

  // 4. Punycode / IDN Homograph check
  if (target.isPunycode) {
    const confusable = hasMixedConfusableScript(target.unicodeHostname);
    if (confusable) {
      score -= 50;
      signals.push({
        id: "idn_homograph",
        severity: "critical",
        category: "domain",
        title: "동형이의어(Homograph) 위장 도메인 의심",
        detail: "알파벳과 시각적으로 구별하기 어려운 키릴/그리스 문자를 섞어 유명 도메인처럼 보이게 만든 피싱 공격 패턴입니다.",
        evidence: `${target.unicodeHostname} (${target.hostname})`
      });
    } else {
      signals.push({
        id: "idn_punycode_info",
        severity: "info",
        category: "domain",
        title: "다국어 도메인 (Punycode / IDN)",
        detail: `유니코드 도메인(${target.unicodeHostname})이 ASCII 퓨니코드(${target.hostname})로 인코딩되어 있습니다.`,
        evidence: `${target.unicodeHostname} ↔ ${target.hostname}`
      });
    }
  }

  // 5. Dangerous file download (.apk, .exe, .scr ...) — #1 Korean smishing attack vector!
  const contentDisp =
    http.headers.find((h) => h.name.toLowerCase() === "content-disposition")?.value || "";
  const isApkOrExeType =
    /application\/vnd\.android\.package-archive|application\/x-msdownload|application\/x-dosexec/i.test(
      http.contentType || ""
    );
  if (
    DANGEROUS_EXTENSIONS.test(target.finalUrl) ||
    DANGEROUS_EXTENSIONS.test(contentDisp) ||
    isApkOrExeType
  ) {
    score -= 65;
    signals.push({
      id: "dangerous_binary_download",
      severity: "critical",
      category: "download",
      title: "실행 파일 / 악성 앱(.apk·.exe 등) 직접 다운로드 유도",
      detail: "문자 링크 클릭 시 스마트폰 원격제어·금융정보 탈취용 APK 또는 실행 파일을 설치하도록 유도하는 고위험 스미싱 패턴입니다. 절대 설치하지 마세요!",
      evidence: contentDisp || http.contentType || target.pathname
    });
  }

  // 6. Plaintext HTTP
  if (target.scheme === "http") {
    score -= 22;
    signals.push({
      id: "plaintext_http",
      severity: "high",
      category: "tls",
      title: "암호화되지 않은 평문 HTTP 연결",
      detail: "최종 도착 페이지가 TLS(HTTPS) 암호화를 사용하지 않아 입력 정보가 네트워크상에서 평문 노출될 수 있습니다.",
      evidence: target.finalUrl
    });
  } else {
    signals.push({
      id: "https_encrypted",
      severity: "pass",
      category: "tls",
      title: "HTTPS 암호화 전송 적용",
      detail: "최종 페이지가 HTTPS를 통해 전송 구간을 암호화하고 있습니다."
    });
  }

  // 7. Redirect chain anomalies
  if (http.redirectChain.length >= 4) {
    score -= 15;
    signals.push({
      id: "deep_redirect_chain",
      severity: "medium",
      category: "redirect",
      title: `다단계 연속 리다이렉트 (${http.redirectChain.length}회 이동)`,
      detail: "보안 탐지를 우회하기 위해 여러 중간 도메인을 경유하는 리다이렉트 체인이 관찰되었습니다.",
      evidence: http.redirectChain.map((h) => h.hostname).join(" → ")
    });
  } else if (target.changedDomainOnRedirect && !isShortenerOrigin) {
    score -= 6;
    signals.push({
      id: "cross_domain_redirect",
      severity: "info",
      category: "redirect",
      title: "외부 도메인으로 리다이렉트 이동",
      detail: `초기 요청 도메인(${target.initialHostname})에서 다른 도메인(${target.hostname})으로 포워딩되었습니다.`,
      evidence: `${target.initialHostname} → ${target.hostname}`
    });
  }

  if (http.clientSideRedirects.length > 0) {
    score -= 12;
    signals.push({
      id: "client_side_redirect",
      severity: "medium",
      category: "redirect",
      title: "클라이언트 측 자동 이동 (Meta Refresh / JS Location) 감지",
      detail: "HTTP 헤더 리다이렉트 대신 브라우저 렌더링 후 페이지를 강제 이동시키는 스크립트/메타 태그가 포함되어 있습니다.",
      evidence: http.clientSideRedirects.map((c) => `${c.type}: ${c.target}`).join(" | ")
    });
  }

  // 8. Domain Age (RDAP)
  if (domain.ageDays !== null) {
    if (domain.ageDays <= 14) {
      score -= 40;
      signals.push({
        id: "newly_registered_critical",
        severity: "critical",
        category: "domain",
        title: `최근 2주 이내 생성된 초신규 도메인 (${domain.ageDays}일 전 등록)`,
        detail: "피싱·스미싱 캠페인용 일회성 도메인의 대부분은 생성 후 수일 이내에 유포됩니다. 각별한 주의가 필요합니다.",
        evidence: `등록일: ${domain.createdAt}`
      });
    } else if (domain.ageDays <= 30) {
      score -= 26;
      signals.push({
        id: "newly_registered_high",
        severity: "high",
        category: "domain",
        title: `최근 30일 이내 등록된 신규 도메인 (${domain.ageDays}일 전)`,
        detail: "신규 개설된 지 한 달이 되지 않은 도메인입니다. 공식 기관이나 유명 브랜드 사칭 여부를 반드시 대조하세요.",
        evidence: `등록일: ${domain.createdAt}`
      });
    } else if (domain.ageDays <= 90) {
      score -= 12;
      signals.push({
        id: "newly_registered_caution",
        severity: "medium",
        category: "domain",
        title: `등록 90일 미만의 비교적 최근 도메인 (${domain.ageDays}일)`,
        detail: "개설된 지 3개월 미만인 도메인입니다.",
        evidence: `등록일: ${domain.createdAt}`
      });
    } else if (domain.ageDays >= 365 * 2) {
      signals.push({
        id: "established_domain_age",
        severity: "pass",
        category: "domain",
        title: `장기 운영 도메인 (${domain.ageHumanKo})`,
        detail: "2년 이상 유지·운영된 등록 이력이 RDAP 레지스트리에서 확인되었습니다.",
        evidence: `등록기관: ${domain.registrar || "확인됨"}`
      });
    }
  }

  // 9. Subdomain depth & abused TLD & lexical anomalies
  const tldTail = (target.publicSuffix || "").split(".").pop()?.toLowerCase() || "";
  if (ABUSED_TLDS.has(tldTail)) {
    score -= 12;
    signals.push({
      id: "abused_tld",
      severity: "low",
      category: "reputation",
      title: `스팸·피싱 악용 빈도가 높은 최상위 도메인(.${tldTail})`,
      detail: `.${tldTail} 도메인 자체만으로 악성은 아니지만, 저비용 대량 등록이 쉬워 피싱 문자에 빈번히 활용되는 TLD입니다.`,
      evidence: target.registrableDomain
    });
  }

  const subLabels = target.subdomain ? target.subdomain.split(".").filter(Boolean) : [];
  if (subLabels.length >= 3) {
    score -= 15;
    signals.push({
      id: "excessive_subdomains",
      severity: "medium",
      category: "domain",
      title: `과도하게 깊은 서브도메인 구조 (${subLabels.length}단계)`,
      detail: "모바일 주소창에서 실제 루트 도메인을 오른쪽으로 밀어내어 가리기 위해 긴 서브도메인을 사용하는 경우가 많습니다.",
      evidence: target.hostname
    });
  }

  const hyphenCount = (target.hostname.match(/-/g) || []).length;
  if (hyphenCount >= 4) {
    score -= 10;
    signals.push({
      id: "excessive_hyphens",
      severity: "low",
      category: "domain",
      title: `호스트명에 다수의 하이픈(-) 포함 (${hyphenCount}개)`,
      detail: "임시 생성된 피싱·광고 도메인에서 자주 관찰되는 명명 패턴입니다.",
      evidence: target.hostname
    });
  }

  // 10. Brand Impersonation Forensics
  let impersonatedBrand: string | null = null;
  const pageTitleAndOg = `${page.title || ""} ${page.og.title || ""} ${page.og.siteName || ""}`;
  const actualApex = target.registrableDomain.toLowerCase();

  for (const brand of PROTECTED_BRANDS) {
    const isOfficial = brand.officialDomains.some(
      (d) => actualApex === d || actualApex.endsWith(`.${d}`)
    );
    if (isOfficial) continue;

    // Case A: Hostname / subdomain explicitly mimics brand (e.g. nid-naver.login-check.xyz)
    if (brand.hostKeywords.test(target.hostname)) {
      impersonatedBrand = brand.name;
      score -= 48;
      signals.push({
        id: `brand_host_${brand.name}`,
        severity: "critical",
        category: "brand",
        title: `${brand.name} 사칭 의심 도메인 주소`,
        detail: `호스트명에 '${brand.name}' 관련 키워드가 포함되어 있으나 실제 등록 도메인(${actualApex})은 공식 도메인이 아닙니다!`,
        evidence: `실제 도메인: ${actualApex} (공식: ${brand.officialDomains.slice(0, 3).join(", ")})`
      });
      break;
    }

    // Case B: Page title/OG claims brand AND asks for password or is a new/suspicious domain
    if (
      brand.keywords.test(pageTitleAndOg) &&
      (page.forms.passwordInputs > 0 || (domain.ageDays !== null && domain.ageDays < 180) || ABUSED_TLDS.has(tldTail))
    ) {
      impersonatedBrand = brand.name;
      score -= 42;
      signals.push({
        id: `brand_title_${brand.name}`,
        severity: "high",
        category: "brand",
        title: `${brand.name} 브랜드 사칭 의심 콘텐츠`,
        detail: `페이지 제목/OG 메타데이터가 '${brand.name}' 서비스를 표방하고 있으나 공식 도메인(${brand.officialDomains[0]})이 아닙니다.`,
        evidence: `제목: "${(page.title || page.og.title || "").slice(0, 70)}" / 도메인: ${actualApex}`
      });
      break;
    }
  }

  // 11. Credential Harvesting Forms & Telegram/Discord Exfiltration
  if (page.forms.suspiciousExfilEndpoints.length > 0) {
    score -= 60;
    signals.push({
      id: "exfil_webhook_script",
      severity: "critical",
      category: "content",
      title: "외부 메신저 봇/웹훅 데이터 유출 스크립트 감지",
      detail: "페이지 인라인 스크립트 내에 Telegram Bot API 또는 Discord Webhook 호출 코드가 포함되어 있습니다. 피싱 키트에서 탈취한 개인정보를 전송할 때 흔히 쓰는 방식입니다.",
      evidence: page.forms.suspiciousExfilEndpoints.join(", ")
    });
  }

  if (page.forms.passwordInputs > 0) {
    if (target.scheme === "http" || page.forms.insecureActionForms > 0) {
      score -= 40;
      signals.push({
        id: "insecure_password_form",
        severity: "critical",
        category: "content",
        title: "암호화되지 않은 비밀번호 입력 폼 감지",
        detail: "평문 HTTP 페이지 또는 HTTP 전송 폼에서 비밀번호 입력을 요구하고 있어 계정 탈취 위험이 매우 높습니다."
      });
    } else if (page.forms.externalActionForms > 0) {
      score -= 22;
      signals.push({
        id: "external_password_form",
        severity: "high",
        category: "content",
        title: "타 도메인으로 전송되는 로그인/비밀번호 입력 폼",
        detail: "현재 도메인이 아닌 외부 서버 주소로 폼 데이터를 전송하는 비밀번호 입력 양식이 존재합니다."
      });
    } else {
      signals.push({
        id: "password_input_present",
        severity: "info",
        category: "content",
        title: `비밀번호 입력 필드 포함 (${page.forms.passwordInputs}개)`,
        detail: "로그인 또는 인증 입력 필드가 있는 페이지입니다. 주소창의 도메인이 본인이 이용하려는 공식 서비스가 맞는지 확인하세요."
      });
    }
  }

  // 12. DNSSEC / Email Auth positive trust indicators
  if (dns.dnssecValidated) {
    signals.push({
      id: "dnssec_valid",
      severity: "pass",
      category: "domain",
      title: "DNSSEC 전자서명 검증 통과",
      detail: "도메인 네임시스템 응답이 암호학적으로 서명되어 DNS 스푸핑/변조로부터 보호됩니다."
    });
  }

  if (!http.reachable) {
    score = Math.min(score, 48);
    signals.unshift({
      id: "http_unreachable",
      severity: "medium",
      category: "reputation",
      title: "웹 서버 HTTP 응답 수신 실패 (DNS/도메인 정보만 수집됨)",
      detail: http.error || "대상 서버가 연결을 거부했거나 응답 시간이 초과되었습니다."
    });
  }

  const trustScore = Math.max(0, Math.min(100, score));
  let riskLevel: RiskLevel = "safe";
  if (trustScore < 35) riskLevel = "critical";
  else if (trustScore < 58) riskLevel = "high";
  else if (trustScore < 78) riskLevel = "caution";
  else if (trustScore < 90) riskLevel = "low";

  // Sort signals: highest severity first, pass at bottom
  const sevWeight: Record<PhishingSignal["severity"], number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
    pass: 5
  };
  signals.sort((a, b) => sevWeight[a.severity] - sevWeight[b.severity]);

  let headline = "위험 징후가 발견되지 않은 정상 구성 도메인입니다.";
  let summary = `${target.registrableDomain} 도메인의 DNS, 등록 이력, HTTPS 및 페이지 구조를 종합 점검한 결과 특이한 피싱·스미싱 위협 패턴이 감지되지 않았습니다.`;

  if (riskLevel === "critical") {
    headline = "고위험 피싱·스미싱 위협 신호가 다수 감지되었습니다!";
    summary = "개인정보·비밀번호 입력이나 파일(.apk/.exe) 설치를 즉시 중단하세요. 도메인 위장, 악성 다운로드, 초신규 등록 또는 외부 유출 징후가 확인되었습니다.";
  } else if (riskLevel === "high") {
    headline = "주의가 필요한 위험 신호가 감지되었습니다.";
    summary = "신규 도메인, 비암호화 연결, 브랜드 유사 도메인 또는 의심스러운 리다이렉트 징후가 있습니다. 공식 도메인 주소와 정확히 일치하는지 반드시 확인하세요.";
  } else if (riskLevel === "caution") {
    headline = "일부 확인이 필요한 주의 항목이 존재합니다.";
    summary = "단축 URL 경유, 리다이렉트 체인 또는 도메인/보안 구성상 추가 확인이 권장되는 항목을 아래에서 점검하세요.";
  } else if (riskLevel === "low") {
    headline = "전반적으로 양호하나 경미한 참고 사항이 있습니다.";
    summary = "핵심 피싱 징후는 없으며, 일부 리다이렉트 또는 보안 설정 참고 항목만 확인되었습니다.";
  }

  return {
    trustScore,
    riskLevel,
    headline,
    summary,
    isShortenerOrigin,
    shortenerService,
    impersonatedBrand,
    signals
  };
}
