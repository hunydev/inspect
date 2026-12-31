import {
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileWarning,
  Info,
  Link2,
  Route,
  ShieldAlert
} from "lucide-react";
import type { InspectionReport, SignalSeverity } from "../../shared/types";

const SEV_CONFIG: Record<
  SignalSeverity,
  { badge: string; border: string; label: string; Icon: typeof CheckCircle2 }
> = {
  critical: {
    badge: "bg-rose-600 text-white",
    border: "border-rose-500/50 bg-rose-500/10",
    label: "심각",
    Icon: AlertOctagon
  },
  high: {
    badge: "bg-[var(--orange)] text-white",
    border: "border-orange-500/40 bg-orange-500/10",
    label: "위험",
    Icon: ShieldAlert
  },
  medium: {
    badge: "bg-amber-500 text-slate-950",
    border: "border-amber-500/40 bg-amber-500/10",
    label: "주의",
    Icon: AlertTriangle
  },
  low: {
    badge: "bg-sky-500/20 text-sky-700 dark:text-sky-300",
    border: "border-[var(--border-subtle)] bg-[var(--bg-surface-soft)]",
    label: "낮음",
    Icon: Info
  },
  info: {
    badge: "bg-slate-500/20 text-[var(--ink)]",
    border: "border-[var(--border-subtle)] bg-[var(--bg-surface-soft)]",
    label: "참고",
    Icon: Info
  },
  pass: {
    badge: "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300",
    border: "border-emerald-500/30 bg-emerald-500/5",
    label: "통과",
    Icon: CheckCircle2
  }
};

export function PhishingAndRedirectSection({ report }: { report: InspectionReport }) {
  const { target, verdict, http, page } = report;

  return (
    <section className="space-y-5">
      {/* URL Anatomy Dissector */}
      <div className="huny-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Link2 className="h-4 w-4 text-[var(--teal)]" />
            URL 구조 정밀 해부 (피싱 주소 위장 판별)
          </h3>
          {target.isPunycode && (
            <span className="rounded-full bg-amber-500/20 px-2.5 py-0.5 font-mono-code text-xs font-bold text-amber-800 dark:text-amber-300">
              IDN Punycode 변환 도메인: {target.unicodeHostname}
            </span>
          )}
        </div>
        <p className="mt-1 text-xs text-[var(--ink-muted)]">
          피싱 문자는 서브도메인에 유명 기관명을 넣고 실제 루트 도메인(eTLD+1)을 교묘히 숨깁니다. 항상{" "}
          <strong className="text-[var(--ink)]">실제 등록 루트 도메인</strong>을 확인하세요.
        </p>

        <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
          <div className="huny-soft rounded-xl p-3">
            <div className="text-[11px] font-bold text-[var(--ink-muted)]">프로토콜</div>
            <div
              className={`mt-1 font-mono-code text-sm font-bold ${
                target.scheme === "https" ? "text-emerald-600 dark:text-emerald-400" : "text-rose-600"
              }`}
            >
              {target.scheme}://
            </div>
          </div>

          <div className="huny-soft rounded-xl p-3">
            <div className="text-[11px] font-bold text-[var(--ink-muted)]">서브도메인</div>
            <div className="mt-1 truncate font-mono-code text-sm font-semibold">
              {target.subdomain || "(없음 · Apex)"}
            </div>
          </div>

          <div className="rounded-xl border-2 border-[var(--teal)] bg-[var(--teal-soft)] p-3 sm:col-span-2">
            <div className="text-[11px] font-extrabold text-[var(--teal-dark)]">
              ★ 실제 등록 루트 도메인 (eTLD+1)
            </div>
            <div className="mt-1 truncate font-mono-code text-base font-extrabold text-[var(--ink)]">
              {target.registrableDomain}
              {target.isPunycode && target.unicodeHostname !== target.hostname
                ? ` (${target.unicodeHostname})`
                : ""}
            </div>
          </div>

          <div className="huny-soft rounded-xl p-3">
            <div className="text-[11px] font-bold text-[var(--ink-muted)]">공개 접미사 (TLD)</div>
            <div className="mt-1 font-mono-code text-sm font-semibold">
              .{target.publicSuffix || "-"}
              {target.isPrivateSuffix ? " (PaaS 공유)" : ""}
            </div>
          </div>

          <div className="huny-soft rounded-xl p-3">
            <div className="text-[11px] font-bold text-[var(--ink-muted)]">경로 & 쿼리</div>
            <div className="mt-1 truncate font-mono-code text-xs font-semibold" title={target.pathname}>
              {target.pathname}
              {target.queryParams.length > 0 ? ` (?${target.queryParams.length}개)` : ""}
            </div>
          </div>
        </div>

        {target.queryParams.length > 0 && (
          <div className="mt-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] p-3">
            <div className="mb-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
              URL 쿼리 파라미터 ({target.queryParams.length}개)
            </div>
            <div className="flex flex-wrap gap-1.5">
              {target.queryParams.map((qp, idx) => (
                <span
                  key={`${qp.key}-${idx}`}
                  className="inline-flex max-w-full items-center gap-1 truncate rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono-code text-xs"
                >
                  <span className="font-bold text-[var(--teal-dark)]">{qp.key}</span>
                  <span>=</span>
                  <span className="max-w-56 truncate">{qp.value}</span>
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Phishing & Threat Signals List */}
      <div className="huny-panel rounded-2xl p-5">
        <h3 className="flex items-center gap-2 font-display text-base font-bold">
          <ShieldAlert className="h-4 w-4 text-[var(--orange)]" />
          피싱 · 스미싱 및 신뢰도 정밀 점검 항목 ({verdict.signals.length}건)
        </h3>
        <div className="mt-3.5 space-y-2.5">
          {verdict.signals.map((sig) => {
            const cfg = SEV_CONFIG[sig.severity];
            const Icon = cfg.Icon;
            return (
              <div
                key={sig.id}
                className={`flex items-start gap-3 rounded-xl border p-3.5 ${cfg.border}`}
              >
                <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded-md px-2 py-0.5 text-[11px] font-extrabold ${cfg.badge}`}>
                      {cfg.label}
                    </span>
                    <span className="text-sm font-bold">{sig.title}</span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[var(--ink-muted)]">
                    {sig.detail}
                  </p>
                  {sig.evidence && (
                    <div className="mt-1.5 inline-block max-w-full truncate rounded-md bg-[var(--bg-surface)] px-2 py-0.5 font-mono-code text-[11px] font-semibold">
                      근거: {sig.evidence}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Redirect Chain & Form Audit */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Redirect Timeline */}
        <div className="huny-panel rounded-2xl p-5">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Route className="h-4 w-4 text-[var(--teal)]" />
            리다이렉트 추적 경로 ({http.redirectChain.length}단계)
          </h3>
          <div className="mt-3.5 space-y-2.5">
            {http.redirectChain.map((hop, idx) => {
              const isLast = idx === http.redirectChain.length - 1;
              return (
                <div key={hop.step} className="huny-soft rounded-xl p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="rounded-md bg-[var(--border-ink)] px-2 py-0.5 font-mono-code text-[11px] font-bold text-[var(--bg-surface)]">
                        #{hop.step + 1}
                      </span>
                      <span
                        className={`rounded-md px-2 py-0.5 font-mono-code text-xs font-bold ${
                          hop.status >= 200 && hop.status < 300
                            ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                            : hop.status >= 300 && hop.status < 400
                              ? "bg-amber-500/20 text-amber-800 dark:text-amber-300"
                              : "bg-rose-500/20 text-rose-700 dark:text-rose-300"
                        }`}
                      >
                        HTTP {hop.status}
                      </span>
                      <span className="font-mono-code text-xs font-semibold">{hop.hostname}</span>
                    </div>
                    <span className="font-mono-code text-[11px] text-[var(--ink-muted)]">
                      {hop.durationMs}ms{hop.server ? ` · ${hop.server}` : ""}
                    </span>
                  </div>
                  <div className="mt-1.5 break-all font-mono-code text-xs text-[var(--ink-muted)]">
                    {hop.url}
                  </div>
                  {!isLast && hop.location && (
                    <div className="mt-1.5 flex items-center gap-1 text-[11px] font-semibold text-[var(--teal-dark)]">
                      <ArrowRight className="h-3 w-3 shrink-0" />
                      <span className="truncate">Location: {hop.location}</span>
                    </div>
                  )}
                </div>
              );
            })}

            {http.clientSideRedirects.map((csr, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-amber-500/50 bg-amber-500/10 p-3 text-xs"
              >
                <div className="font-bold text-amber-800 dark:text-amber-300">
                  클라이언트 자동 이동 ({csr.type === "meta_refresh" ? "Meta Refresh" : "JS Location"})
                </div>
                <div className="mt-1 break-all font-mono-code">{csr.target}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Form & Input Security Audit */}
        <div className="huny-panel rounded-2xl p-5">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <FileWarning className="h-4 w-4 text-purple-500" />
            페이지 내 입력 폼(Form) & 인증 필드 감사
          </h3>
          <div className="mt-3.5 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <div className="huny-soft rounded-xl p-3 text-center">
              <div className="text-[11px] text-[var(--ink-muted)]">전체 Form</div>
              <div className="mt-0.5 font-display text-xl font-bold">{page.forms.total}</div>
            </div>
            <div className="huny-soft rounded-xl p-3 text-center">
              <div className="text-[11px] text-[var(--ink-muted)]">비밀번호 입력칸</div>
              <div
                className={`mt-0.5 font-display text-xl font-bold ${
                  page.forms.passwordInputs > 0 ? "text-[var(--orange)]" : ""
                }`}
              >
                {page.forms.passwordInputs}
              </div>
            </div>
            <div className="huny-soft rounded-xl p-3 text-center">
              <div className="text-[11px] text-[var(--ink-muted)]">외부 도메인 전송</div>
              <div
                className={`mt-0.5 font-display text-xl font-bold ${
                  page.forms.externalActionForms > 0 ? "text-amber-600" : ""
                }`}
              >
                {page.forms.externalActionForms}
              </div>
            </div>
            <div className="huny-soft rounded-xl p-3 text-center">
              <div className="text-[11px] text-[var(--ink-muted)]">평문 HTTP Action</div>
              <div
                className={`mt-0.5 font-display text-xl font-bold ${
                  page.forms.insecureActionForms > 0 ? "text-rose-600" : ""
                }`}
              >
                {page.forms.insecureActionForms}
              </div>
            </div>
          </div>

          {page.forms.items.length === 0 ? (
            <p className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-4 text-center text-xs text-[var(--ink-muted)]">
              정적 HTML 내에 감지된 &lt;form&gt; 제출 태그가 없습니다.
            </p>
          ) : (
            <div className="mt-3.5 space-y-2">
              {page.forms.items.map((f, i) => (
                <div key={i} className="huny-soft rounded-xl p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="rounded bg-[var(--border-ink)] px-1.5 py-0.5 font-mono-code text-[10px] font-bold text-[var(--bg-surface)]">
                      {f.method}
                    </span>
                    <div className="flex items-center gap-1.5">
                      {f.hasPassword && (
                        <span className="rounded bg-rose-500/20 px-2 py-0.5 font-bold text-rose-700 dark:text-rose-300">
                          비밀번호 포함
                        </span>
                      )}
                      {f.isExternal && (
                        <span className="rounded bg-amber-500/20 px-2 py-0.5 font-bold text-amber-800 dark:text-amber-300">
                          외부 전송 ({f.actionHost})
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="mt-1 truncate font-mono-code text-[11px] text-[var(--ink-muted)]">
                    Action: {f.action || "(현재 URL)"}
                  </div>
                  {f.inputTypes.length > 0 && (
                    <div className="mt-1 text-[11px] text-[var(--ink-muted)]">
                      Inputs: {f.inputTypes.join(", ")}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
