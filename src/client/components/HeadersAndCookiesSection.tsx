import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Cookie,
  Copy,
  FileSearch,
  Search,
  Shield,
  XCircle
} from "lucide-react";
import { useMemo, useState } from "react";
import type { InspectionReport } from "../../shared/types";

export function HeadersAndCookiesSection({ report }: { report: InspectionReport }) {
  const { securityHeaders, http } = report;
  const [headerFilter, setHeaderFilter] = useState("");
  const [copiedAll, setCopiedAll] = useState(false);

  const filteredHeaders = useMemo(() => {
    const q = headerFilter.trim().toLowerCase();
    if (!q) return http.headers;
    return http.headers.filter(
      (h) => h.name.toLowerCase().includes(q) || h.value.toLowerCase().includes(q)
    );
  }, [http.headers, headerFilter]);

  const copyAllHeaders = async () => {
    const raw = http.headers.map((h) => `${h.name}: ${h.value}`).join("\n");
    await navigator.clipboard.writeText(raw);
    setCopiedAll(true);
    window.setTimeout(() => setCopiedAll(false), 1600);
  };

  return (
    <section className="space-y-5">
      {/* Security Headers Audit */}
      <div className="huny-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div
              className={`flex h-12 w-12 items-center justify-center rounded-2xl border-2 border-[var(--border-ink)] font-display text-xl font-extrabold ${
                securityHeaders.grade.startsWith("A")
                  ? "bg-emerald-500 text-white"
                  : securityHeaders.grade === "B"
                    ? "bg-[var(--teal)] text-white"
                    : securityHeaders.grade === "C"
                      ? "bg-amber-400 text-slate-950"
                      : "bg-rose-500 text-white"
              }`}
            >
              {securityHeaders.grade}
            </div>
            <div>
              <h3 className="flex items-center gap-1.5 font-display text-base font-bold">
                <Shield className="h-4 w-4 text-emerald-500" />
                HTTP 보안 헤더 성적표 ({securityHeaders.score} / 100점)
              </h3>
              <p className="text-xs text-[var(--ink-muted)]">
                평문 HTTP→HTTPS 자동 업그레이드:{" "}
                <strong className="text-[var(--ink)]">
                  {http.httpToHttpsRedirect === "upgraded"
                    ? "자동 리다이렉트 적용됨 (안전)"
                    : http.httpToHttpsRedirect === "hsts_preload_tld"
                      ? "브라우저 TLD HSTS Preload 강제 적용 (안전)"
                      : http.httpToHttpsRedirect === "insecure_200"
                        ? "평문 HTTP(80) 200 병행 허용됨"
                        : "HTTPS 전용 또는 포트 미응답"}
                </strong>
              </p>
            </div>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          {securityHeaders.checks.map((chk) => (
            <div key={chk.header} className="huny-soft rounded-xl p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-code font-bold">{chk.header}</span>
                {chk.status === "pass" ? (
                  <span className="inline-flex items-center gap-1 rounded bg-emerald-500/20 px-2 py-0.5 text-[11px] font-bold text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="h-3 w-3" /> 통과
                  </span>
                ) : chk.status === "warn" ? (
                  <span className="inline-flex items-center gap-1 rounded bg-amber-500/20 px-2 py-0.5 text-[11px] font-bold text-amber-800 dark:text-amber-300">
                    <AlertTriangle className="h-3 w-3" /> 개선 권장
                  </span>
                ) : chk.status === "fail" ? (
                  <span className="inline-flex items-center gap-1 rounded bg-rose-500/20 px-2 py-0.5 text-[11px] font-bold text-rose-700 dark:text-rose-300">
                    <XCircle className="h-3 w-3" /> 미적용
                  </span>
                ) : (
                  <span className="rounded bg-slate-500/20 px-2 py-0.5 text-[11px] font-bold">
                    선택
                  </span>
                )}
              </div>
              <div className="mt-0.5 text-[11px] font-semibold text-[var(--ink-muted)]">
                {chk.label}
              </div>
              {chk.value && (
                <div className="mt-1.5 break-all rounded bg-[var(--bg-surface)] px-2 py-1 font-mono-code text-[11px]">
                  {chk.value}
                </div>
              )}
              <p className="mt-1.5 text-[11px] text-[var(--ink-muted)]">{chk.recommendation}</p>
            </div>
          ))}
        </div>

        {securityHeaders.leakedHeaders.length > 0 && (
          <div className="mt-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
            <div className="font-bold text-amber-800 dark:text-amber-300">
              서버/런타임 세부 정보 노출 헤더 ({securityHeaders.leakedHeaders.length}건)
            </div>
            <ul className="mt-1 space-y-1">
              {securityHeaders.leakedHeaders.map((lh, idx) => (
                <li key={idx}>
                  <code className="font-mono-code font-bold">
                    {lh.header}: {lh.value}
                  </code>{" "}
                  — <span className="text-[var(--ink-muted)]">{lh.note}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Expanded Security Posture & Recommendations Summary */}
        {report.securityAudit && (
          <div className="mt-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-bold">
                종합 기술 보안 태세:{" "}
                <span className="font-display text-sm font-extrabold text-[var(--teal-dark)]">
                  {report.securityAudit.overallSecurityGrade} ({report.securityAudit.overallSecurityScore}
                  /100점)
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5 font-mono-code text-[11px]">
                <span className="rounded bg-[var(--bg-surface)] px-2 py-0.5">
                  이메일 사칭 위험: {report.securityAudit.domainAndDnsSecurity.emailSpoofingRisk.toUpperCase()}
                </span>
                <span className="rounded bg-[var(--bg-surface)] px-2 py-0.5">
                  도메인 이전 잠금:{" "}
                  {report.securityAudit.domainAndDnsSecurity.transferLockEnabled ? "활성" : "미확인"}
                </span>
                <span className="rounded bg-[var(--bg-surface)] px-2 py-0.5">
                  외부 JS 호스트: {report.securityAudit.surfaceAndSupplyChain.thirdPartyScriptDomainsCount}개
                </span>
              </div>
            </div>
            <p className="mt-1.5 text-[var(--ink-muted)]">{report.securityAudit.postureSummaryKo}</p>

            {report.securityAudit.recommendations.length > 0 && (
              <div className="mt-3 space-y-1.5 border-t border-[var(--border-subtle)] pt-2.5">
                <div className="text-[11px] font-bold text-[var(--ink-muted)]">
                  보안 개선 권고 체크리스트 ({report.securityAudit.recommendations.length}건)
                </div>
                {report.securityAudit.recommendations.map((rec, idx) => (
                  <div key={idx} className="flex items-start gap-2">
                    <span
                      className={`mt-0.5 shrink-0 rounded px-1.5 py-0.2 font-mono-code text-[10px] font-bold ${
                        rec.priority === "high"
                          ? "bg-rose-500/20 text-rose-700 dark:text-rose-300"
                          : rec.priority === "medium"
                            ? "bg-amber-500/20 text-amber-800 dark:text-amber-300"
                            : "bg-slate-500/15 text-[var(--ink-muted)]"
                      }`}
                    >
                      {rec.priority.toUpperCase()}
                    </span>
                    <div>
                      <strong>{rec.title}</strong> —{" "}
                      <span className="text-[var(--ink-muted)]">{rec.action}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Cookies & Raw HTTP Response Headers */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Set-Cookie Inspector */}
        <div className="huny-panel rounded-2xl p-5 lg:col-span-5">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Cookie className="h-4 w-4 text-amber-500" />
            Set-Cookie 보안 속성 분석 ({http.cookies.length}개)
          </h3>

          {http.cookies.length === 0 ? (
            <p className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-5 text-center text-xs text-[var(--ink-muted)]">
              초기 응답에서 발급된 쿠키(Set-Cookie)가 없습니다. (쿠키리스 응답)
            </p>
          ) : (
            <div className="mt-3.5 space-y-2.5 text-xs">
              {http.cookies.map((ck, idx) => (
                <div key={idx} className="huny-soft rounded-xl p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono-code font-bold text-[var(--teal-dark)]">
                      {ck.name}
                    </span>
                    <div className="flex gap-1 font-mono-code text-[10px] font-bold">
                      <span
                        className={`rounded px-1.5 py-0.5 ${
                          ck.secure
                            ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                            : "bg-rose-500/15 text-rose-600"
                        }`}
                      >
                        Secure:{ck.secure ? "Y" : "N"}
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 ${
                          ck.httpOnly
                            ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                            : "bg-slate-500/15 text-[var(--ink-muted)]"
                        }`}
                      >
                        HttpOnly:{ck.httpOnly ? "Y" : "N"}
                      </span>
                      <span className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5">
                        SameSite:{ck.sameSite || "-"}
                      </span>
                    </div>
                  </div>
                  <div className="mt-1 truncate font-mono-code text-[11px] text-[var(--ink-muted)]">
                    값: {ck.valuePreview} {ck.domain ? `· Domain=${ck.domain}` : ""}
                  </div>
                  {ck.issues.length > 0 && (
                    <div className="mt-1.5 text-[11px] font-semibold text-amber-700 dark:text-amber-300">
                      ⚠ {ck.issues.join(" / ")}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Raw HTTP Response Headers */}
        <div className="huny-panel rounded-2xl p-5 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 font-display text-base font-bold">
              <FileSearch className="h-4 w-4 text-[var(--teal)]" />
              원시 HTTP 응답 헤더 ({http.headers.length}개)
            </h3>
            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[var(--ink-muted)]" />
                <input
                  type="text"
                  value={headerFilter}
                  onChange={(e) => setHeaderFilter(e.target.value)}
                  placeholder="헤더 필터..."
                  className="w-40 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] py-1 pr-2.5 pl-8 text-xs outline-none focus:border-[var(--teal)]"
                />
              </div>
              <button
                type="button"
                onClick={copyAllHeaders}
                className="huny-btn flex cursor-pointer items-center gap-1 rounded-lg bg-[var(--bg-surface-soft)] px-2.5 py-1 text-xs font-bold"
              >
                {copiedAll ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-500" /> 복사됨
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" /> 전체 복사
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Cache quick strip */}
          <div className="mt-3 flex flex-wrap gap-2 text-[11px]">
            {http.cache.status && (
              <span className="rounded-md bg-[var(--teal-soft)] px-2 py-0.5 font-mono-code font-bold text-[var(--teal-dark)]">
                Cache: {http.cache.status}
              </span>
            )}
            {http.contentEncoding && (
              <span className="rounded-md bg-[var(--bg-surface-soft)] px-2 py-0.5 font-mono-code">
                압축: {http.contentEncoding}
              </span>
            )}
            {http.cache.cacheControl && (
              <span className="truncate rounded-md bg-[var(--bg-surface-soft)] px-2 py-0.5 font-mono-code">
                Cache-Control: {http.cache.cacheControl}
              </span>
            )}
          </div>

          <div className="mt-3 max-h-80 overflow-y-auto rounded-xl border border-[var(--border-subtle)]">
            <table className="w-full border-collapse text-left font-mono-code text-xs">
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredHeaders.map((h, idx) => (
                  <tr key={idx} className="hover:bg-[var(--bg-surface-soft)]/60">
                    <td className="w-48 px-3 py-2 align-top font-bold text-[var(--teal-dark)]">
                      {h.name}
                    </td>
                    <td className="break-all px-3 py-2">{h.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
