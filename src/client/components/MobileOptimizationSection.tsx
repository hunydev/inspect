import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Image as ImageIcon,
  Monitor,
  Smartphone,
  Sparkles,
  Tablet,
  XCircle,
  ZoomIn
} from "lucide-react";
import type { InspectionReport } from "../../shared/types";

export function MobileOptimizationSection({ report }: { report: InspectionReport }) {
  const mob = report.mobileOptimization;
  if (!mob) return null;

  const gradeBadge =
    mob.grade.startsWith("A")
      ? "bg-emerald-500 text-white"
      : mob.grade === "B"
        ? "bg-[var(--teal)] text-white"
        : mob.grade === "C"
          ? "bg-amber-400 text-slate-950"
          : "bg-rose-500 text-white";

  const mobileBps = mob.breakpointsAndCss.breakpointsPx.filter((p) => p <= 640);
  const tabletBps = mob.breakpointsAndCss.breakpointsPx.filter((p) => p >= 641 && p <= 1100);
  const desktopBps = mob.breakpointsAndCss.breakpointsPx.filter((p) => p > 1100);

  return (
    <section className="space-y-5">
      {/* Main Mobile & Tablet Readiness Overview Card */}
      <div className="huny-panel rounded-2xl p-5">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div className="flex items-start gap-3.5">
            <div
              className={`flex h-13 w-13 shrink-0 items-center justify-center rounded-2xl border-2 border-[var(--border-ink)] font-display text-xl font-extrabold ${gradeBadge}`}
            >
              {mob.grade}
            </div>
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-display text-base font-extrabold sm:text-lg">
                  모바일 · 태블릿 반응형 & UX 최적화 ({mob.score} / 100점)
                </h3>
                <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2.5 py-0.5 text-[11px] font-bold">
                  {mob.architectureLabelKo}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-[var(--ink-muted)]">{mob.summaryKo}</p>
            </div>
          </div>

          {/* Smartphone vs Tablet Readiness Pills */}
          <div className="flex flex-wrap gap-2">
            <div
              className={`flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-extrabold ${
                mob.mobileReady
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"
              }`}
            >
              <Smartphone className="h-4 w-4" />
              <div>
                <div className="text-[10px] opacity-80">스마트폰 (Mobile)</div>
                <div>{mob.mobileReady ? "최적화 양호" : "미최적화 · 축소 표시"}</div>
              </div>
            </div>

            <div
              className={`flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-extrabold ${
                mob.tabletReady
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300"
              }`}
            >
              <Tablet className="h-4 w-4" />
              <div>
                <div className="text-[10px] opacity-80">태블릿 (iPad / Tablet)</div>
                <div>{mob.tabletReady ? "반응형 대응됨" : "데스크톱 폴백 / 보완 권장"}</div>
              </div>
            </div>
          </div>
        </div>

        {/* Mobile UA Redirect Notice if detected (e.g. www.naver.com -> m.naver.com) */}
        {mob.mobileUaProbe.redirectsToMobileUrl && mob.mobileUaProbe.mobileRedirectTarget && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--teal)] bg-[var(--teal-soft)] px-3.5 py-2.5 text-xs">
            <div>
              <strong className="text-[var(--teal-dark)]">📱 모바일 User-Agent 전용 리다이렉트 감지:</strong>{" "}
              스마트폰 브라우저 접속 시{" "}
              <code className="font-mono-code font-bold">
                {mob.mobileUaProbe.mobileRedirectTarget}
              </code>{" "}
              주소로 자동 분기됩니다.
            </div>
            <a
              href={`/?url=${encodeURIComponent(mob.mobileUaProbe.mobileRedirectTarget)}`}
              className="inline-flex items-center gap-1 font-bold text-[var(--teal-dark)] underline"
            >
              모바일 URL 바로 해부하기 <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        )}

        {/* Visual 3-Zone Responsive Breakpoint Ruler */}
        <div className="mt-5">
          <div className="mb-2 flex items-center justify-between text-xs">
            <span className="font-bold text-[var(--ink-muted)]">
              CSS @media 해상도 브레이크포인트 분포 ({mob.breakpointsAndCss.breakpointsPx.length}개 지점 감지)
            </span>
            <span className="font-mono-code text-[11px] text-[var(--ink-muted)]">
              {mob.breakpointsAndCss.usesFlexOrGrid ? "Flexbox / CSS Grid 활성" : "고정 블록 레이아웃"}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            {/* Zone 1: Mobile */}
            <div
              className={`rounded-xl border p-3 text-xs ${
                mobileBps.length > 0
                  ? "border-[var(--teal)] bg-[var(--teal-soft)]/50"
                  : "border-[var(--border-subtle)] bg-[var(--bg-surface-soft)]"
              }`}
            >
              <div className="flex items-center justify-between font-bold">
                <span className="flex items-center gap-1.5">
                  <Smartphone className="h-3.5 w-3.5 text-[var(--teal)]" /> 소형·모바일 구간
                </span>
                <span className="font-mono-code text-[11px] text-[var(--ink-muted)]">≤ 640px</span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1">
                {mobileBps.length > 0 ? (
                  mobileBps.map((px) => (
                    <span
                      key={px}
                      className="rounded-md bg-[var(--bg-surface)] px-2 py-0.5 font-mono-code text-[11px] font-bold"
                    >
                      {px}px
                    </span>
                  ))
                ) : (
                  <span className="text-[11px] text-[var(--ink-muted)]">
                    {mob.viewport.hasDeviceWidth
                      ? "모바일 퍼스트 기본(Base) 폭 적용"
                      : "모바일 분기 미감지"}
                  </span>
                )}
              </div>
            </div>

            {/* Zone 2: Tablet */}
            <div
              className={`rounded-xl border p-3 text-xs ${
                tabletBps.length > 0
                  ? "border-[var(--teal)] bg-[var(--teal-soft)]/50"
                  : "border-[var(--border-subtle)] bg-[var(--bg-surface-soft)]"
              }`}
            >
              <div className="flex items-center justify-between font-bold">
                <span className="flex items-center gap-1.5">
                  <Tablet className="h-3.5 w-3.5 text-[var(--orange)]" /> 태블릿 세로·가로 구간
                </span>
                <span className="font-mono-code text-[11px] text-[var(--ink-muted)]">
                  641 ~ 1100px
                </span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1">
                {tabletBps.length > 0 ? (
                  tabletBps.map((px) => (
                    <span
                      key={px}
                      className="rounded-md bg-[var(--bg-surface)] px-2 py-0.5 font-mono-code text-[11px] font-bold"
                    >
                      {px}px
                    </span>
                  ))
                ) : (
                  <span className="text-[11px] text-[var(--ink-muted)]">
                    태블릿 중간 브레이크포인트 미감지
                  </span>
                )}
              </div>
            </div>

            {/* Zone 3: Desktop */}
            <div
              className={`rounded-xl border p-3 text-xs ${
                desktopBps.length > 0
                  ? "border-[var(--teal)] bg-[var(--teal-soft)]/50"
                  : "border-[var(--border-subtle)] bg-[var(--bg-surface-soft)]"
              }`}
            >
              <div className="flex items-center justify-between font-bold">
                <span className="flex items-center gap-1.5">
                  <Monitor className="h-3.5 w-3.5 text-indigo-500" /> 와이드 데스크톱 구간
                </span>
                <span className="font-mono-code text-[11px] text-[var(--ink-muted)]">&gt; 1100px</span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1">
                {desktopBps.length > 0 ? (
                  desktopBps.map((px) => (
                    <span
                      key={px}
                      className="rounded-md bg-[var(--bg-surface)] px-2 py-0.5 font-mono-code text-[11px] font-bold"
                    >
                      {px}px
                    </span>
                  ))
                ) : (
                  <span className="text-[11px] text-[var(--ink-muted)]">기본 데스크톱 폭</span>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* 4-Card Quick Technical Matrix */}
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="huny-soft rounded-xl p-3 text-xs">
            <div className="flex items-center gap-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
              <ZoomIn className="h-3.5 w-3.5 text-[var(--teal)]" /> 뷰포트 & 핀치 줌
            </div>
            <div className="mt-1 truncate font-mono-code font-bold">
              {mob.viewport.hasDeviceWidth
                ? "device-width 적용"
                : mob.viewport.fixedWidthPx
                  ? `고정 ${mob.viewport.fixedWidthPx}px`
                  : "viewport 미지정"}
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
              확대: {mob.viewport.blocksPinchZoom ? "⚠ 차단됨 (접근성 주의)" : "✓ 허용됨"} · 노치:{" "}
              {mob.viewport.viewportFitCover || mob.breakpointsAndCss.usesSafeAreaInsets
                ? "대응"
                : "기본"}
            </div>
          </div>

          <div className="huny-soft rounded-xl p-3 text-xs">
            <div className="flex items-center gap-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
              <Sparkles className="h-3.5 w-3.5 text-purple-500" /> 모던 터치 · 유동 CSS
            </div>
            <div className="mt-1 font-mono-code font-bold">
              {mob.breakpointsAndCss.touchHoverSeparated ? "터치/마우스 Hover 분리됨" : "기본 Hover"}
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
              dvh:{mob.breakpointsAndCss.usesDynamicViewportUnits ? "✓" : "-"} · clamp:
              {mob.breakpointsAndCss.usesFluidClamp ? "✓" : "-"} · @container:
              {mob.breakpointsAndCss.usesContainerQueries ? "✓" : "-"}
            </div>
          </div>

          <div className="huny-soft rounded-xl p-3 text-xs">
            <div className="flex items-center gap-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
              <ImageIcon className="h-3.5 w-3.5 text-[var(--orange)]" /> 반응형 미디어 & 전송량
            </div>
            <div className="mt-1 font-mono-code font-bold">
              srcset {mob.mediaAndPerformance.responsiveImagesCount} / IMG{" "}
              {mob.mediaAndPerformance.imagesTotal}
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
              lazy {mob.mediaAndPerformance.lazyImagesCount}개 · HTML{" "}
              {mob.mediaAndPerformance.htmlSizeKb}KB (
              {mob.mediaAndPerformance.compressedTransfer ? "압축됨" : "비압축"})
            </div>
          </div>

          <div className="huny-soft rounded-xl p-3 text-xs">
            <div className="flex items-center gap-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
              <Smartphone className="h-3.5 w-3.5 text-emerald-500" /> 앱 아이콘 · PWA · 키보드
            </div>
            <div className="mt-1 font-mono-code font-bold">
              TouchIcon:{mob.touchAndApp.hasAppleTouchIcon ? "✓" : "-"} · PWA:
              {mob.touchAndApp.hasManifest ? "✓" : "-"}
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">
              테마컬러:{mob.touchAndApp.hasThemeColor ? "✓" : "-"} · 모바일 입력칸{" "}
              {mob.touchAndApp.mobileFriendlyInputsCount}/{mob.touchAndApp.textInputsTotal}
            </div>
          </div>
        </div>

        {/* Detailed Checks Grid */}
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          {mob.checks.map((chk) => (
            <div key={chk.id} className="huny-soft rounded-xl p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold">{chk.label}</span>
                {chk.status === "pass" ? (
                  <span className="inline-flex shrink-0 items-center gap-1 rounded bg-emerald-500/20 px-2 py-0.5 text-[11px] font-bold text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="h-3 w-3" /> 통과
                  </span>
                ) : chk.status === "warn" ? (
                  <span className="inline-flex shrink-0 items-center gap-1 rounded bg-amber-500/20 px-2 py-0.5 text-[11px] font-bold text-amber-800 dark:text-amber-300">
                    <AlertTriangle className="h-3 w-3" /> 보완 권장
                  </span>
                ) : chk.status === "fail" ? (
                  <span className="inline-flex shrink-0 items-center gap-1 rounded bg-rose-500/20 px-2 py-0.5 text-[11px] font-bold text-rose-700 dark:text-rose-300">
                    <XCircle className="h-3 w-3" /> 미적용
                  </span>
                ) : (
                  <span className="shrink-0 rounded bg-slate-500/20 px-2 py-0.5 text-[11px] font-bold">
                    참고
                  </span>
                )}
              </div>
              <div className="mt-1.5 break-all rounded bg-[var(--bg-surface)] px-2 py-1 font-mono-code text-[11px]">
                {chk.value}
              </div>
              <p className="mt-1.5 text-[11px] text-[var(--ink-muted)]">{chk.detail}</p>
            </div>
          ))}
        </div>

        {/* Recommendations */}
        {mob.recommendations.length > 0 && (
          <div className="mt-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] p-3.5 text-xs">
            <div className="mb-2 text-[11px] font-bold text-[var(--ink-muted)]">
              모바일 · 태블릿 사용성 개선 권고 ({mob.recommendations.length}건)
            </div>
            <div className="space-y-1.5">
              {mob.recommendations.map((rec, idx) => (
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
          </div>
        )}
      </div>
    </section>
  );
}
