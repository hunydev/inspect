import type { InspectionReport } from "../shared/types";

export function buildMarkdownReport(r: InspectionReport): string {
  const lines: string[] = [];
  const sa = r.securityAudit;

  lines.push(`# 🔍 URL 심층 포렌식 & 보안 감사 리포트 — ${r.target.hostname}`);
  lines.push("");
  lines.push(`- **입력 URL**: \`${r.target.rawInput}\``);
  lines.push(`- **최종 도착 URL**: \`${r.target.finalUrl}\``);
  lines.push(
    `- **등록 루트 도메인(eTLD+1)**: \`${r.target.registrableDomain}\`${r.target.isPunycode ? ` (IDN: \`${r.target.unicodeHostname}\`)` : ""}`
  );
  lines.push(
    `- **HTTP 응답**: \`HTTP ${r.http.status}\` (${r.http.protocolHint || "-"} · TTFB ${r.http.ttfbMs}ms / 총 ${r.http.totalFetchMs}ms)`
  );
  lines.push(
    `- **조사 시각**: ${r.meta.inspectedAt} (${r.meta.durationMs}ms · Edge ${r.meta.workerColo || "Global"})`
  );
  lines.push("");

  // 1. Phishing & Redirect Forensics
  lines.push(`## 1. 피싱 · 스미싱 위협 및 신뢰도 판정`);
  lines.push(
    `- **피싱 신뢰 점수**: **${r.verdict.trustScore} / 100** (\`${r.verdict.riskLevel.toUpperCase()}\`)`
  );
  lines.push(`- **판정 요약**: ${r.verdict.headline}`);
  lines.push(`- **상세 설명**: ${r.verdict.summary}`);
  if (r.verdict.isShortenerOrigin) {
    lines.push(`- **단축 URL 경유**: 감지됨 (${r.verdict.shortenerService})`);
  }
  if (r.verdict.impersonatedBrand) {
    lines.push(`- **사칭 의심 브랜드**: ⚠️ **${r.verdict.impersonatedBrand}**`);
  }
  lines.push("");
  for (const s of r.verdict.signals) {
    lines.push(
      `- **[${s.severity.toUpperCase()}] ${s.title}** — ${s.detail}${s.evidence ? ` (\`${s.evidence}\`)` : ""}`
    );
  }
  if (r.http.redirectChain.length > 1 || r.http.clientSideRedirects.length > 0) {
    lines.push("");
    lines.push(`### 리다이렉트 추적 경로 (${r.http.redirectChain.length}단계)`);
    for (const hop of r.http.redirectChain) {
      lines.push(
        `1. \`HTTP ${hop.status}\` \`${hop.url}\` (${hop.durationMs}ms${hop.server ? ` · Server: ${hop.server}` : ""})${hop.location ? ` → \`${hop.location}\`` : ""}`
      );
    }
    for (const csr of r.http.clientSideRedirects) {
      lines.push(`- **[클라이언트 자동 이동 · ${csr.type}]** → \`${csr.target}\``);
    }
  }
  lines.push("");

  // 2. Comprehensive Technical Security Audit
  lines.push(`## 2. 기술 보안 감사 (HTTP 보안 헤더 · TLS · CSP · 쿠키 · 이메일/DNS 보안)`);
  lines.push(
    `- **종합 보안 태세 등급**: **${sa.overallSecurityGrade}** (${sa.overallSecurityScore} / 100점)`
  );
  lines.push(
    `- **HTTP 보안 헤더 성적**: **${r.securityHeaders.grade}** (${r.securityHeaders.score} / 100점)`
  );
  lines.push(`- **보안 태세 총평**: ${sa.postureSummaryKo}`);
  lines.push("");

  lines.push(`### 2-1. 전송 계층(TLS) & 인증서 보안`);
  lines.push(
    `- **HTTPS 활성**: ${r.tls.httpsActive ? "예 (암호화됨)" : "아니오 (평문 HTTP 취약)"} · **HTTP→HTTPS 전환**: \`${r.http.httpToHttpsRedirect}\``
  );
  lines.push(
    `- **HSTS**: ${sa.transportSecurity.hsts.enabled ? `활성 (max-age=${sa.transportSecurity.hsts.maxAge ?? "TLD Preload"}, includeSubDomains=${sa.transportSecurity.hsts.includeSubDomains}, preload=${sa.transportSecurity.hsts.preload || sa.transportSecurity.hsts.preloadTld})` : "미적용"}`
  );
  lines.push(
    `- **DNS CAA 발급 제한**: ${r.tls.caaRestricted ? `적용됨 (${r.tls.caaIssuers.join(", ")})` : "미설정 (모든 공인 CA 발급 허용)"}`
  );
  if (sa.transportSecurity.activeCertificate) {
    const ac = sa.transportSecurity.activeCertificate;
    lines.push(
      `- **최근 CT 인증서**: ${ac.issuer} (\`${ac.validFrom.slice(0, 10)}\` ~ \`${ac.validTo.slice(0, 10)}\`, 잔여 ${ac.daysRemaining}일, SAN ${ac.sanCount}개)`
    );
  }
  lines.push("");

  lines.push(`### 2-2. HTTP 보안 헤더 상세 채점표`);
  lines.push(`| 점검 항목 | 상태 | 적용된 값 | 진단 및 권고 |`);
  lines.push(`| :--- | :---: | :--- | :--- |`);
  for (const chk of r.securityHeaders.checks) {
    const statusLabel =
      chk.status === "pass"
        ? "✅ 통과"
        : chk.status === "warn"
          ? "⚠️ 개선권장"
          : chk.status === "fail"
            ? "❌ 미적용"
            : "ℹ️ 참고";
    const valCell = (chk.value || "-")
      .replace(/\|/g, "\\|")
      .replace(/\r?\n/g, " ")
      .slice(0, 90);
    const recCell = chk.recommendation.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
    lines.push(`| **${chk.header}** | ${statusLabel} | \`${valCell}\` | ${recCell} |`);
  }
  if (r.securityHeaders.leakedHeaders.length > 0) {
    lines.push("");
    lines.push(`- **버전/스택 정보 노출 헤더**:`);
    for (const lh of r.securityHeaders.leakedHeaders) {
      lines.push(`  - \`${lh.header}: ${lh.value}\` — ${lh.note}`);
    }
  }
  lines.push("");

  lines.push(`### 2-3. CSP(Content-Security-Policy) 디렉티브 분석`);
  lines.push(
    `- **적용 모드**: \`${sa.cspAnalysis.mode}\` (지시어 ${sa.cspAnalysis.directivesCount}개)`
  );
  if (sa.cspAnalysis.present) {
    lines.push(
      `- **핵심 지시어**: \`default-src=${sa.cspAnalysis.defaultSrc || "(미지정)"}\`, \`script-src=${sa.cspAnalysis.scriptSrc || "(default-src 상속)"}\`, \`object-src=${sa.cspAnalysis.objectSrc || "(미지정)"}\`, \`frame-ancestors=${sa.cspAnalysis.frameAncestors || "(미지정)"}\``
    );
    lines.push(
      `- **스크립트 위험 플래그**: Nonce/Hash 사용(\`${sa.cspAnalysis.usesNonceOrHash}\`), 인라인 스크립트 허용(\`${sa.cspAnalysis.allowsUnsafeInlineScript}\`), eval 허용(\`${sa.cspAnalysis.allowsUnsafeEvalScript}\`), 와일드카드 허용(\`${sa.cspAnalysis.allowsWildcardScript}\`)`
    );
  }
  for (const f of sa.cspAnalysis.findings) {
    lines.push(`- ${f}`);
  }
  lines.push("");

  lines.push(`### 2-4. 도메인 탈취 방어 · 이메일 스푸핑(SPF/DMARC) · 쿠키 · 공급망 표면`);
  lines.push(
    `- **도메인 이전 잠금(EPP Transfer Lock)**: ${sa.domainAndDnsSecurity.transferLockEnabled ? "활성 (안전)" : "미확인"} · **DNSSEC 서명**: ${r.dns.dnssecValidated ? "검증됨" : "미서명"}`
  );
  lines.push(
    `- **이메일 사칭(Spoofing) 위험도**: \`${sa.domainAndDnsSecurity.emailSpoofingRisk.toUpperCase()}\` (SPF: \`${r.dns.mailSecurity.spfPolicy}\`${r.dns.mailSecurity.spfRaw ? ` — \`${r.dns.mailSecurity.spfRaw}\`` : ""}, DMARC: \`${r.dns.mailSecurity.dmarcPolicy}\`${r.dns.mailSecurity.dmarcRaw ? ` — \`${r.dns.mailSecurity.dmarcRaw}\`` : ""})`
  );
  lines.push(
    `- **security.txt 보안 연락처**: ${sa.domainAndDnsSecurity.securityTxtFound ? sa.domainAndDnsSecurity.securityTxtContacts.join(", ") || "제공됨" : "미제공"}${sa.domainAndDnsSecurity.abuseContact ? ` · 레지스트라 Abuse: \`${sa.domainAndDnsSecurity.abuseContact}\`` : ""}`
  );
  lines.push(
    `- **쿠키 보안(Set-Cookie)**: 총 ${sa.surfaceAndSupplyChain.cookiesTotal}개 중 보안 속성 미흡 ${sa.surfaceAndSupplyChain.insecureCookiesCount}개${sa.surfaceAndSupplyChain.cookieIssues.length > 0 ? ` (${sa.surfaceAndSupplyChain.cookieIssues.join(" / ")})` : ""}`
  );
  lines.push(
    `- **외부 서드파티 스크립트 호스트(${sa.surfaceAndSupplyChain.thirdPartyScriptDomainsCount}개)**: ${sa.surfaceAndSupplyChain.thirdPartyScriptDomains.length > 0 ? sa.surfaceAndSupplyChain.thirdPartyScriptDomains.map((d) => `\`${d}\``).join(", ") : "없음 (자체 호스팅만 사용)"}`
  );
  lines.push(
    `- **입력 폼 & 외부 iframe 표면**: 비밀번호 입력칸 ${sa.surfaceAndSupplyChain.passwordFormsCount}개, 외부 전송 폼 ${sa.surfaceAndSupplyChain.externalActionFormsCount}개, 평문 HTTP 폼 ${sa.surfaceAndSupplyChain.insecureActionFormsCount}개, 외부 iframe ${sa.surfaceAndSupplyChain.externalIframesCount}개`
  );

  if (sa.recommendations.length > 0) {
    lines.push("");
    lines.push(`### 2-5. 우선순위별 보안 개선 권고사항 (${sa.recommendations.length}건)`);
    for (const rec of sa.recommendations) {
      lines.push(
        `- **[${rec.priority.toUpperCase()} · ${rec.category}] ${rec.title}** — ${rec.action}`
      );
    }
  }
  lines.push("");

  // 3. Mobile & Tablet Optimization
  if (r.mobileOptimization) {
    const mob = r.mobileOptimization;
    lines.push(`## 3. 모바일 · 태블릿 반응형 & UX 최적화 진단`);
    lines.push(
      `- **최적화 성적**: **${mob.grade}** (${mob.score} / 100점) · **아키텍처**: ${mob.architectureLabelKo}`
    );
    lines.push(
      `- **기기별 대응**: 스마트폰(${mob.mobileReady ? "최적화 양호" : "미흡"}) · 태블릿(${mob.tabletReady ? "반응형 대응됨" : "보완 권장"})`
    );
    lines.push(`- **총평**: ${mob.summaryKo}`);
    if (mob.mobileUaProbe.redirectsToMobileUrl && mob.mobileUaProbe.mobileRedirectTarget) {
      lines.push(`- **모바일 UA 전용 리다이렉트**: \`${mob.mobileUaProbe.mobileRedirectTarget}\``);
    }
    lines.push(
      `- **뷰포트 설정**: \`${mob.viewport.raw || "(미설정)"}\` (핀치 줌 확대: ${mob.viewport.blocksPinchZoom ? "제한됨 ⚠️" : "허용됨 ✅"})`
    );
    lines.push(
      `- **감지된 CSS 브레이크포인트**: ${mob.breakpointsAndCss.breakpointsPx.length > 0 ? mob.breakpointsAndCss.breakpointsPx.map((p) => `\`${p}px\``).join(", ") : "명시적 @media 폭 미감지"}`
    );
    lines.push(
      `- **반응형 미디어 & 앱 통합**: 이미지 ${mob.mediaAndPerformance.imagesTotal}개 중 \`srcset\` ${mob.mediaAndPerformance.responsiveImagesCount}개 · \`lazy\` ${mob.mediaAndPerformance.lazyImagesCount}개 / \`apple-touch-icon\`(${mob.touchAndApp.hasAppleTouchIcon ? "있음" : "없음"}) · \`manifest\`(${mob.touchAndApp.hasManifest ? "있음" : "없음"}) · \`theme-color\`(${mob.touchAndApp.hasThemeColor ? "있음" : "없음"})`
    );
    for (const chk of mob.checks) {
      lines.push(`- **[${chk.status.toUpperCase()}] ${chk.label}** — \`${chk.value}\` (${chk.detail})`);
    }
    lines.push("");
  }

  // 4. Infrastructure & Hosting
  lines.push(`## 4. 인프라 · 서버 · 호스팅`);
  lines.push(`- **요약**: ${r.infrastructure.hostingSummaryKo}`);
  lines.push(
    `- **Edge / CDN**: ${r.infrastructure.edgeProvider || "직접 연결 (CDN 프록시 미감지)"} ${r.infrastructure.edgePop ? `(${r.infrastructure.edgePop})` : ""}`
  );
  lines.push(`- **Origin 호스팅**: ${r.infrastructure.originPlatform || "미감지"}`);
  lines.push(`- **웹 서버 헤더**: \`${r.infrastructure.webServer || "-"}\``);
  lines.push(
    `- **대표 IP**: \`${r.infrastructure.primaryIp || "-"}\` (PTR: \`${r.infrastructure.reverseDnsPtr || "-"}\`)`
  );
  if (r.infrastructure.geoIp) {
    const g = r.infrastructure.geoIp;
    lines.push(
      `- **GeoIP / ASN**: ${g.flagEmoji || ""} ${g.country || "-"} ${g.city || ""} · AS${g.asn || "-"} (${g.org || g.isp || "-"}) ${g.cidr ? `· \`${g.cidr}\`` : ""}`
    );
  }
  lines.push(
    `- **프로토콜**: ${r.http.protocolHint || "-"} · IPv6 ${r.infrastructure.ipv6Supported ? "지원" : "미지원"} · HTTP/3 ${r.infrastructure.http3Supported ? "지원" : "미지원"}`
  );
  lines.push("");

  // 5. Tech Stack
  lines.push(`## 5. 탐지된 기술 스택 (${r.techStack.items.length}개)`);
  if (r.techStack.items.length === 0) {
    lines.push(`- 탐지된 특정 프레임워크 시그니처 없음`);
  } else {
    for (const t of r.techStack.items) {
      lines.push(`- **${t.name}** (_${t.category}_) — ${t.evidences.join(", ")}`);
    }
  }
  lines.push("");

  // 6. Domain & DNS
  lines.push(`## 6. 도메인 등록 정보 (RDAP) & DNS`);
  lines.push(
    `- **등록 대행자(Registrar)**: ${r.domain.registrar || "조회 불가"} ${r.domain.registrarIanaId ? `(IANA #${r.domain.registrarIanaId})` : ""}`
  );
  lines.push(
    `- **등록일 / 연령**: ${r.domain.createdAt || "-"} (${r.domain.ageHumanKo || "-"})`
  );
  lines.push(
    `- **만료일**: ${r.domain.expiresAt || "-"} ${r.domain.expiresInDays !== null ? `(D-${r.domain.expiresInDays})` : ""}`
  );
  lines.push(`- **DNS 제공자**: ${r.dns.dnsProvider || "-"}`);
  lines.push(`- **메일 제공자**: ${r.dns.mailProvider || "MX 없음"}`);
  if (r.dns.records.A.length > 0) {
    lines.push(`- **A 레코드**: ${r.dns.records.A.map((x) => `\`${x.data}\``).join(", ")}`);
  }
  if (r.dns.records.AAAA.length > 0) {
    lines.push(
      `- **AAAA 레코드**: ${r.dns.records.AAAA.map((x) => `\`${x.data}\``).join(", ")}`
    );
  }
  if (r.dns.records.CNAME.length > 0) {
    lines.push(
      `- **CNAME 레코드**: ${r.dns.records.CNAME.map((x) => `\`${x.data}\``).join(" → ")}`
    );
  }
  if (r.dns.records.NS.length > 0) {
    lines.push(`- **NS 레코드**: ${r.dns.records.NS.map((x) => `\`${x.data}\``).join(", ")}`);
  }
  lines.push("");

  // 7. OG & Meta
  lines.push(`## 7. Open Graph · 핵심 Meta · 표준 파일`);
  lines.push(`- **Title**: ${r.page.title || "-"}`);
  lines.push(`- **Description**: ${r.page.description || "-"}`);
  lines.push(`- **OG Title**: ${r.page.og.title || "-"}`);
  lines.push(`- **OG Description**: ${r.page.og.description || "-"}`);
  lines.push(`- **OG Image**: ${r.page.og.imageResolved || "-"}`);
  lines.push(`- **Canonical**: ${r.page.canonical || "-"}`);
  lines.push(
    `- **표준 파일**: \`robots.txt\`(${r.page.wellKnown.robotsTxt.found ? "있음" : "없음"}), \`sitemap.xml\`(${r.page.wellKnown.sitemapXml.found ? "있음" : "없음"}), \`llms.txt\`(${r.page.wellKnown.llmsTxt.found ? "있음" : "없음"}), \`security.txt\`(${r.page.wellKnown.securityTxt.found ? "있음" : "없음"})`
  );
  lines.push("");
  lines.push(`---`);
  lines.push(
    `_Generated by [inspect.huny.dev](https://inspect.huny.dev/?url=${encodeURIComponent(r.target.finalUrl)})_`
  );

  return lines.join("\n");
}
