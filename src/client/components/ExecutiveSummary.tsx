import {
  Activity,
  Building2,
  Cpu,
  ExternalLink,
  Globe,
  Lock,
  Network,
  Server,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  TriangleAlert
} from "lucide-react";
import type { InspectionReport, RiskLevel } from "../../shared/types";

const RISK_STYLES: Record<
  RiskLevel,
  {
    badgeBg: string;
    badgeText: string;
    barColor: string;
    label: string;
    mascot: string;
  }
> = {
  safe: {
    badgeBg: "bg-emerald-500/15 border-emerald-600/40",
    badgeText: "text-emerald-700 dark:text-emerald-300",
    barColor: "bg-emerald-500",
    label: "안전 · 정상 구성",
    mascot: "https://mascot.huny.dev/i/shield.webp?w=256"
  },
  low: {
    badgeBg: "bg-teal-500/15 border-teal-600/40",
    badgeText: "text-teal-700 dark:text-teal-300",
    barColor: "bg-[var(--teal)]",
    label: "양호 · 경미한 참고",
    mascot: "https://mascot.huny.dev/i/detective_hat.webp?w=256"
  },
  caution: {
    badgeBg: "bg-amber-500/20 border-amber-600/50",
    badgeText: "text-amber-800 dark:text-amber-300",
    barColor: "bg-amber-500",
    label: "주의 · 확인 권장",
    mascot: "https://mascot.huny.dev/i/magnifier.webp?w=256"
  },
  high: {
    badgeBg: "bg-orange-500/20 border-orange-600/50",
    badgeText: "text-orange-800 dark:text-orange-300",
    barColor: "bg-[var(--orange)]",
    label: "위험 · 의심 징후",
    mascot: "https://mascot.huny.dev/i/stop.webp?w=256"
  },
  critical: {
    badgeBg: "bg-rose-500/20 border-rose-600/60",
    badgeText: "text-rose-800 dark:text-rose-300",
    barColor: "bg-rose-600",
    label: "심각 · 피싱/스미싱 강력 의심",
    mascot: "https://mascot.huny.dev/i/stop.webp?w=256"
  }
};

export function ExecutiveSummary({ report }: { report: InspectionReport }) {
  const { target, verdict, http, infrastructure, domain, dns, techStack, securityHeaders } = report;
  const risk = RISK_STYLES[verdict.riskLevel];
  const warningSignalsCount = verdict.signals.filter(
    (s) => s.severity === "critical" || s.severity === "high" || s.severity === "medium"
  ).length;

  const gradeColor =
    securityHeaders.grade.startsWith("A")
      ? "bg-emerald-500 text-white"
      : securityHeaders.grade === "B"
        ? "bg-[var(--teal)] text-white"
        : securityHeaders.grade === "C"
          ? "bg-amber-500 text-slate-950"
          : "bg-rose-500 text-white";

  return (
    <section className="space-y-4">
      {/* Main Verdict Hero Card */}
      <div className="huny-panel overflow-hidden rounded-2xl p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-5 lg:flex-row lg:items-center">
          <div className="flex items-start gap-4">
            <div className="hidden h-20 w-20 shrink-0 items-center justify-center overflow-hidden rounded-2xl border-2 border-[var(--border-ink)] bg-[var(--bg-surface-soft)] p-1.5 sm:flex">
              <img
                src={risk.mascot}
                alt="Huny Inspector Mascot"
                className="h-full w-full object-contain"
                loading="eager"
                onError={(e) => {
                  (e.currentTarget as HTMLImageElement).style.display = "none";
                }}
              />
            </div>

            <div className="min-w-0 flex-1 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-extrabold ${risk.badgeBg} ${risk.badgeText}`}
                >
                  {verdict.riskLevel === "safe" || verdict.riskLevel === "low" ? (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  ) : verdict.riskLevel === "caution" ? (
                    <TriangleAlert className="h-3.5 w-3.5" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5" />
                  )}
                  {risk.label}
                </span>

                {target.changedDomainOnRedirect && (
                  <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 font-mono-code text-[11px] font-bold text-amber-800 dark:text-amber-300">
                    리다이렉트 이동: {target.initialHostname} → {target.hostname}
                  </span>
                )}

                <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2.5 py-0.5 font-mono-code text-[11px] text-[var(--ink-muted)]">
                  조사 소요 {report.meta.durationMs}ms
                  {report.meta.workerColo ? ` · CF ${report.meta.workerColo}` : ""}
                </span>

                {report.mobileOptimization && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2.5 py-0.5 font-mono-code text-[11px] font-bold">
                    <Smartphone className="h-3 w-3 text-[var(--teal)]" />
                    모바일·태블릿 {report.mobileOptimization.grade} ({report.mobileOptimization.score}점)
                  </span>
                )}
              </div>

              <h2 className="text-lg font-extrabold tracking-tight sm:text-xl">
                {verdict.headline}
              </h2>
              <p className="text-xs leading-relaxed text-[var(--ink-muted)] sm:text-sm">
                {verdict.summary}
              </p>

              <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                <span className="font-semibold text-[var(--ink-muted)]">최종 주소:</span>
                <a
                  href={target.finalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex max-w-full items-center gap-1 truncate rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2.5 py-1 font-mono-code text-xs font-semibold hover:underline"
                >
                  <span className="truncate">{target.finalUrl}</span>
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
              </div>
            </div>
          </div>

          {/* Right Trust Score Meter */}
          <div className="huny-soft flex shrink-0 flex-row items-center justify-between gap-4 rounded-2xl p-4 lg:w-64 lg:flex-col lg:items-stretch">
            <div className="flex items-baseline justify-between gap-3">
              <span className="text-xs font-bold text-[var(--ink-muted)]">피싱·신뢰도 점수</span>
              <div className="font-display text-3xl font-extrabold">
                {verdict.trustScore}
                <span className="text-sm font-semibold text-[var(--ink-muted)]"> / 100</span>
              </div>
            </div>
            <div className="w-36 lg:w-full">
              <div className="h-3 w-full overflow-hidden rounded-full border border-[var(--border-ink)] bg-[var(--bg-surface)]">
                <div
                  className={`h-full transition-all duration-500 ${risk.barColor}`}
                  style={{ width: `${verdict.trustScore}%` }}
                />
              </div>
              <div className="mt-1.5 flex justify-between text-[11px] font-semibold text-[var(--ink-muted)]">
                <span>주의/위험 신호 {warningSignalsCount}건</span>
                <span>루트: {target.registrableDomain}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 6-Pillar Snapshot Grid */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
        {/* 1. HTTP & Latency */}
        <div className="huny-card rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-bold text-[var(--ink-muted)]">
              <Activity className="h-3.5 w-3.5 text-[var(--teal)]" /> HTTP 응답 & 속도
            </span>
            <span
              className={`rounded-md px-2 py-0.5 font-mono-code text-xs font-bold ${
                http.status >= 200 && http.status < 300
                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                  : http.status >= 300 && http.status < 500
                    ? "bg-amber-500/20 text-amber-700 dark:text-amber-300"
                    : "bg-rose-500/20 text-rose-700 dark:text-rose-300"
              }`}
            >
              {http.reachable ? `HTTP ${http.status}` : "연결 실패"}
            </span>
          </div>
          <p className="mt-2 truncate font-display text-base font-bold">
            {http.protocolHint || "HTTP"} · {http.ttfbMs}ms TTFB
          </p>
          <p className="mt-1 truncate text-xs text-[var(--ink-muted)]">
            총 {http.totalFetchMs}ms · {(http.bodyBytesRead / 1024).toFixed(1)}KB 수신 · 리다이렉트{" "}
            {Math.max(0, http.redirectChain.length - 1)}회
          </p>
        </div>

        {/* 2. Server & Hosting */}
        <div className="huny-card rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-bold text-[var(--ink-muted)]">
              <Server className="h-3.5 w-3.5 text-[var(--orange)]" /> 서빙 인프라 & 호스팅
            </span>
            {infrastructure.geoIp?.flagEmoji && (
              <span className="text-sm" title={infrastructure.geoIp.country || ""}>
                {infrastructure.geoIp.flagEmoji} {infrastructure.geoIp.countryCode}
              </span>
            )}
          </div>
          <p className="mt-2 truncate font-display text-base font-bold">
            {infrastructure.originPlatform ||
              infrastructure.edgeProvider ||
              infrastructure.webServer ||
              "미확인 호스팅"}
          </p>
          <p className="mt-1 truncate text-xs text-[var(--ink-muted)]">
            {infrastructure.edgeProvider
              ? `CDN: ${infrastructure.edgeProvider}${infrastructure.edgePop ? ` (${infrastructure.edgePop.split(" ")[0]})` : ""}`
              : `Server: ${infrastructure.webServer || "비공개"}`}{" "}
            · IP {infrastructure.primaryIp || "-"}
          </p>
        </div>

        {/* 3. Domain Registrar & Age */}
        <div className="huny-card rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-bold text-[var(--ink-muted)]">
              <Building2 className="h-3.5 w-3.5 text-indigo-500" /> 도메인 등록기관 (RDAP)
            </span>
            {domain.expiresInDays !== null && (
              <span className="rounded-md bg-[var(--bg-surface-soft)] px-2 py-0.5 font-mono-code text-[11px] font-bold">
                만료 D-{domain.expiresInDays}
              </span>
            )}
          </div>
          <p className="mt-2 truncate font-display text-base font-bold">
            {domain.registrar || (domain.found ? "등록기관 비공개" : "RDAP 미제공 TLD")}
          </p>
          <p className="mt-1 truncate text-xs text-[var(--ink-muted)]">
            {domain.ageHumanKo
              ? `도메인 연령: ${domain.ageHumanKo}`
              : `대상 루트: ${target.registrableDomain}`}
          </p>
        </div>

        {/* 4. DNS & Email */}
        <div className="huny-card rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-bold text-[var(--ink-muted)]">
              <Network className="h-3.5 w-3.5 text-sky-500" /> DNS & 메일 제공자
            </span>
            <span
              className={`rounded-md px-2 py-0.5 font-mono-code text-[11px] font-bold ${
                dns.dnssecValidated
                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                  : "bg-[var(--bg-surface-soft)] text-[var(--ink-muted)]"
              }`}
            >
              {dns.dnssecValidated ? "DNSSEC 활성" : "DNSSEC 미서명"}
            </span>
          </div>
          <p className="mt-2 truncate font-display text-base font-bold">
            {dns.dnsProvider || "자체/기타 네임서버"}
          </p>
          <p className="mt-1 truncate text-xs text-[var(--ink-muted)]">
            메일: {dns.mailProvider || (dns.mailSecurity.hasMx ? "자체 MX" : "MX 없음")} · SPF(
            {dns.mailSecurity.spfPolicy})
          </p>
        </div>

        {/* 5. Tech Stack */}
        <div className="huny-card rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-bold text-[var(--ink-muted)]">
              <Cpu className="h-3.5 w-3.5 text-purple-500" /> 탐지된 기술 스택
            </span>
            <span className="rounded-md bg-[var(--teal-soft)] px-2 py-0.5 font-mono-code text-[11px] font-bold text-[var(--teal-dark)]">
              {techStack.items.length}개 식별
            </span>
          </div>
          <p className="mt-2 truncate font-display text-base font-bold">
            {techStack.items.length > 0
              ? techStack.items
                  .slice(0, 3)
                  .map((t) => t.name)
                  .join(" · ")
              : "표준 정적/서버 렌더링"}
          </p>
          <p className="mt-1 truncate text-xs text-[var(--ink-muted)]">
            {Object.keys(techStack.summaryByCategory).slice(0, 3).join(", ") ||
              "외부 노출 시그니처 최소"}
          </p>
        </div>

        {/* 6. Security Headers & TLS */}
        <div className="huny-card rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-bold text-[var(--ink-muted)]">
              <Lock className="h-3.5 w-3.5 text-emerald-500" /> 보안 헤더 & TLS
            </span>
            <span className={`rounded-md px-2 py-0.5 font-display text-xs font-extrabold ${gradeColor}`}>
              등급 {securityHeaders.grade} ({securityHeaders.score}점)
            </span>
          </div>
          <p className="mt-2 truncate font-display text-base font-bold">
            {report.tls.httpsActive ? "HTTPS 활성" : "비암호화 HTTP"} ·{" "}
            {report.tls.hstsEnabled ? "HSTS 적용됨" : "HSTS 미적용"}
          </p>
          <p className="mt-1 truncate text-xs text-[var(--ink-muted)]">
            <Globe className="mr-1 inline h-3 w-3" />
            CT 인증서 이력 {report.tls.ctCertificates.length}건 · 쿠키 {http.cookies.length}개
          </p>
        </div>
      </div>
    </section>
  );
}
