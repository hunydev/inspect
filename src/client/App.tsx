import {
  BookOpen,
  Check,
  Clock,
  Cpu,
  Download,
  FileSpreadsheet,
  Globe,
  Layers,
  Moon,
  RefreshCw,
  Search,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  Trash2
} from "lucide-react";
import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import type { InspectApiResponse, InspectionReport, RiskLevel } from "../shared/types";
import { ApiDocsModal } from "./components/ApiDocsModal";
import { DomainDnsTlsSection } from "./components/DomainDnsTlsSection";
import { ExecutiveSummary } from "./components/ExecutiveSummary";
import { HeadersAndCookiesSection } from "./components/HeadersAndCookiesSection";
import { MobileOptimizationSection } from "./components/MobileOptimizationSection";
import { OgAndMetaSection } from "./components/OgAndMetaSection";
import { PhishingAndRedirectSection } from "./components/PhishingAndRedirectSection";
import { TechAndInfraSection } from "./components/TechAndInfraSection";
import { buildMarkdownReport } from "./report-markdown";

type ViewTab = "all" | "phishing" | "og" | "mobile" | "tech" | "dns" | "headers";

interface HistoryEntry {
  url: string;
  hostname: string;
  trustScore: number;
  riskLevel: RiskLevel;
  timestamp: number;
}

const THEME_KEY = "huny_inspect_theme_v1";
const HISTORY_KEY = "huny_inspect_history_v1";

const PRESET_EXAMPLES = [
  { label: "huny.dev", url: "https://huny.dev", tag: "포트폴리오" },
  { label: "mascot.huny.dev", url: "https://mascot.huny.dev", tag: "Cloudflare Edge" },
  { label: "cloudflare.com", url: "https://www.cloudflare.com", tag: "글로벌 CDN" },
  { label: "nextjs.org", url: "https://nextjs.org", tag: "Next.js · Vercel" },
  { label: "naver.com", url: "https://www.naver.com", tag: "국내 포털" },
  { label: "github.com", url: "https://github.com", tag: "보안 헤더 A+" }
];

const SCAN_STEPS = [
  "SSRF 보안 검증 및 HTTP 리다이렉트 체인 추적 중...",
  "HTMLRewriter 스트리밍으로 OG·메타·JSON-LD·폼 추출 중...",
  "Cloudflare DoH로 DNS 10종 레코드 및 역방향 PTR 질의 중...",
  "RDAP 레지스트리 도메인 등록기관·연령 및 CT 인증서 조회 중...",
  "기술 스택 핑거프린팅 및 피싱·스미싱 위험 신호 종합 판독 중..."
];

export function App() {
  const [dark, setDark] = useState<boolean>(() => {
    return localStorage.getItem(THEME_KEY) === "dark";
  });
  const [inputUrl, setInputUrl] = useState<string>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get("url") || params.get("q") || "";
  });
  const [loading, setLoading] = useState<boolean>(false);
  const [scanStepIdx, setScanStepIdx] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<InspectionReport | null>(null);
  const [activeTab, setActiveTab] = useState<ViewTab>("all");
  const [showApiModal, setShowApiModal] = useState<boolean>(false);
  const [toast, setToast] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(() => {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      return raw ? (JSON.parse(raw) as HistoryEntry[]) : [];
    } catch {
      return [];
    }
  });

  const inputRef = useRef<HTMLInputElement>(null);
  const toastTimer = useRef<number | null>(null);
  const initialRan = useRef<boolean>(false);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem(THEME_KEY, dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        (e.key === "/" || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k")) &&
        document.activeElement !== inputRef.current &&
        !showApiModal
      ) {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showApiModal]);

  useEffect(() => {
    if (!loading) {
      setScanStepIdx(0);
      return;
    }
    const timer = window.setInterval(() => {
      setScanStepIdx((prev) => (prev + 1) % SCAN_STEPS.length);
    }, 650);
    return () => window.clearInterval(timer);
  }, [loading]);

  const showToastMsg = (msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 2300);
  };

  const saveHistory = useCallback((rep: InspectionReport) => {
    setHistory((prev) => {
      const next: HistoryEntry[] = [
        {
          url: rep.target.finalUrl,
          hostname: rep.target.hostname,
          trustScore: rep.verdict.trustScore,
          riskLevel: rep.verdict.riskLevel,
          timestamp: Date.now()
        },
        ...prev.filter((x) => x.hostname !== rep.target.hostname)
      ].slice(0, 8);
      localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      return next;
    });
  }, []);

  const executeInspect = useCallback(
    async (rawTarget: string, fresh = false) => {
      const trimmed = rawTarget.trim();
      if (!trimmed) {
        setError("조사할 URL이나 도메인을 입력해주세요.");
        inputRef.current?.focus();
        return;
      }

      setLoading(true);
      setError(null);
      setInputUrl(trimmed);

      const nextUrl = new URL(window.location.href);
      nextUrl.searchParams.set("url", trimmed);
      window.history.replaceState({}, "", nextUrl.toString());

      try {
        const qs = new URLSearchParams({ url: trimmed });
        if (fresh) qs.set("fresh", "1");
        const res = await fetch(`/api/inspect?${qs.toString()}`);
        const data = (await res.json()) as InspectApiResponse;

        if (!res.ok || !data.ok || !data.report) {
          throw new Error(data.error || `조사 요청에 실패했습니다 (HTTP ${res.status})`);
        }

        setReport(data.report);
        saveHistory(data.report);
      } catch (err) {
        setError(err instanceof Error ? err.message : "URL 조사 중 오류가 발생했습니다.");
      } finally {
        setLoading(false);
      }
    },
    [saveHistory]
  );

  useEffect(() => {
    if (initialRan.current) return;
    initialRan.current = true;
    const params = new URLSearchParams(window.location.search);
    const initialTarget = params.get("url") || params.get("q");
    if (initialTarget) {
      void executeInspect(initialTarget);
    } else {
      window.requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
    }
  }, [executeInspect]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    void executeInspect(inputUrl, false);
  };

  const copyShareUrl = async () => {
    if (!report) return;
    const shareUrl = `${window.location.origin}/?url=${encodeURIComponent(report.target.rawInput)}`;
    await navigator.clipboard.writeText(shareUrl);
    showToastMsg("리포트 공유 링크가 클립보드에 복사되었습니다!");
  };

  const copyMarkdown = async () => {
    if (!report) return;
    await navigator.clipboard.writeText(buildMarkdownReport(report));
    showToastMsg("구조화된 Markdown 리포트가 복사되었습니다!");
  };

  const downloadJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `inspect-${report.target.hostname}-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToastMsg("전체 원본 JSON 리포트를 다운로드했습니다.");
  };

  const clearHistory = () => {
    setHistory([]);
    localStorage.removeItem(HISTORY_KEY);
  };

  const tabs: { id: ViewTab; label: string; badge?: string | number }[] = report
    ? [
        { id: "all", label: "전체 리포트" },
        {
          id: "phishing",
          label: "피싱·리다이렉트",
          badge: `${report.verdict.trustScore}점`
        },
        {
          id: "og",
          label: "OG·메타·SEO",
          badge: report.page.allMeta.length
        },
        {
          id: "mobile",
          label: "모바일·태블릿",
          badge: report.mobileOptimization?.grade || "-"
        },
        {
          id: "tech",
          label: "기술스택·호스팅",
          badge: report.techStack.items.length
        },
        {
          id: "dns",
          label: "도메인(RDAP)·DNS·TLS",
          badge:
            report.dns.records.A.length +
            report.dns.records.AAAA.length +
            report.dns.records.CNAME.length +
            report.dns.records.NS.length +
            report.dns.records.MX.length +
            report.dns.records.TXT.length
        },
        {
          id: "headers",
          label: "보안 헤더·쿠키",
          badge: report.securityHeaders.grade
        }
      ]
    : [];

  return (
    <div className="huny-dot-bg flex min-h-screen flex-col">
      {/* Sticky Header */}
      <header className="sticky top-0 z-30 border-b-2 border-[var(--border-ink)] bg-[var(--bg-surface)]/92 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <a
            href="/"
            onClick={(e) => {
              if (!e.metaKey && !e.ctrlKey) {
                e.preventDefault();
                setReport(null);
                setError(null);
                setInputUrl("");
                window.history.replaceState({}, "", "/");
                window.requestAnimationFrame(() => {
                  inputRef.current?.focus();
                });
              }
            }}
            className="flex items-center gap-2.5"
          >
            <img src="/favicon.svg" alt="inspect.huny.dev" className="h-9 w-9 shrink-0" />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-display text-lg font-extrabold tracking-tight">
                  inspect<span className="text-[var(--teal)]">.huny.dev</span>
                </span>
                <span className="hidden rounded-full border border-[var(--border-ink)] bg-[var(--yellow)] px-2 py-0.5 font-mono-code text-[10px] font-extrabold text-slate-900 sm:inline-block">
                  EDGE FORENSICS
                </span>
              </div>
              <p className="hidden text-[11px] text-[var(--ink-muted)] sm:block">
                URL 심층 조사 · OG/Meta · 기술 스택 · 호스팅 · RDAP · DNS · 피싱 판독기
              </p>
            </div>
          </a>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowApiModal(true)}
              className="huny-btn flex cursor-pointer items-center gap-1.5 rounded-xl bg-[var(--bg-surface-soft)] px-3 py-1.5 text-xs font-bold"
            >
              <BookOpen className="h-3.5 w-3.5 text-[var(--teal)]" />
              <span>API</span>
            </button>

            <a
              href="https://apps.huny.dev"
              target="_blank"
              rel="noopener noreferrer"
              className="huny-btn hidden items-center gap-1 rounded-xl bg-[var(--bg-surface-soft)] px-3 py-1.5 text-xs font-bold sm:flex"
            >
              <Layers className="h-3.5 w-3.5 text-[var(--orange)]" />
              <span>Huny Apps</span>
            </a>

            <button
              type="button"
              onClick={() => setDark((d) => !d)}
              aria-label="테마 전환"
              className="huny-btn cursor-pointer rounded-xl bg-[var(--bg-surface-soft)] p-2"
            >
              {dark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 sm:py-8">
        {/* Search & URL Bar Card */}
        <div className="huny-panel rounded-2xl p-4 sm:p-6">
          <form onSubmit={onSubmit} className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3.5 h-5 w-5 -translate-y-1/2 text-[var(--ink-muted)]" />
              <input
                ref={inputRef}
                type="text"
                inputMode="url"
                autoFocus
                autoCapitalize="off"
                autoCorrect="off"
                spellCheck={false}
                value={inputUrl}
                onChange={(e) => setInputUrl(e.target.value)}
                placeholder="조사할 URL 또는 도메인 입력 (예: https://huny.dev, 의심 문자 링크, 단축 URL...)"
                className="w-full rounded-xl border-2 border-[var(--border-ink)] bg-[var(--bg-surface-soft)] py-3.5 pr-12 pl-11 font-mono-code text-sm font-semibold outline-none transition focus:border-[var(--teal)] focus:bg-[var(--bg-surface)]"
              />
              <kbd className="pointer-events-none absolute top-1/2 right-3 hidden -translate-y-1/2 rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono-code text-[10px] font-bold text-[var(--ink-muted)] sm:inline-block">
                /
              </kbd>
            </div>

            <div className="flex gap-2">
              <button
                type="submit"
                disabled={loading}
                className="huny-btn flex flex-1 cursor-pointer items-center justify-center gap-2 rounded-xl bg-[var(--teal)] px-6 py-3.5 text-sm font-extrabold text-white disabled:opacity-60 sm:flex-none"
              >
                <Sparkles className="h-4 w-4" />
                <span>{loading ? "정밀 조사 중..." : "심층 조사"}</span>
              </button>

              {report && !loading && (
                <button
                  type="button"
                  onClick={() => void executeInspect(inputUrl, true)}
                  title="캐시 우회 실시간 재수집"
                  className="huny-btn flex cursor-pointer items-center justify-center rounded-xl bg-[var(--bg-surface-soft)] px-3.5 py-3.5"
                >
                  <RefreshCw className="h-4 w-4" />
                </button>
              )}
            </div>
          </form>

          {/* Quick Presets & Recent History */}
          <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-bold text-[var(--ink-muted)]">샘플 바로 조사:</span>
              {PRESET_EXAMPLES.map((ex) => (
                <button
                  key={ex.label}
                  type="button"
                  disabled={loading}
                  onClick={() => void executeInspect(ex.url)}
                  className="cursor-pointer rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2.5 py-1 font-mono-code text-[11px] font-semibold transition hover:border-[var(--teal)] hover:text-[var(--teal-dark)]"
                >
                  {ex.label}
                </button>
              ))}
            </div>
          </div>

          {history.length > 0 && !report && !loading && (
            <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-[var(--border-subtle)] pt-3 text-xs">
              <span className="flex items-center gap-1 font-bold text-[var(--ink-muted)]">
                <Clock className="h-3.5 w-3.5" /> 최근 조사:
              </span>
              {history.map((h) => (
                <button
                  key={h.hostname}
                  type="button"
                  onClick={() => void executeInspect(h.url)}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 font-mono-code text-[11px] font-semibold hover:border-[var(--teal)]"
                >
                  <span>{h.hostname}</span>
                  <span
                    className={`rounded px-1 text-[10px] font-bold ${
                      h.trustScore >= 80
                        ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                        : h.trustScore >= 58
                          ? "bg-amber-500/20 text-amber-800 dark:text-amber-300"
                          : "bg-rose-500/20 text-rose-700"
                    }`}
                  >
                    {h.trustScore}
                  </span>
                </button>
              ))}
              <button
                type="button"
                onClick={clearHistory}
                title="최근 기록 지우기"
                className="ml-1 cursor-pointer rounded p-1 text-[var(--ink-muted)] hover:text-rose-500"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>

        {/* Error Alert */}
        {error && (
          <div className="mt-5 flex items-start gap-3 rounded-2xl border-2 border-rose-600 bg-rose-500/10 p-4 text-sm">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
            <div>
              <div className="font-bold text-rose-700 dark:text-rose-300">조사 요청 오류</div>
              <p className="mt-0.5 text-xs text-[var(--ink-muted)]">{error}</p>
            </div>
          </div>
        )}

        {/* Live Scanning Progress View */}
        {loading && (
          <div className="huny-panel mt-6 flex flex-col items-center justify-center rounded-2xl px-6 py-14 text-center">
            <div className="flex h-28 w-28 items-center justify-center overflow-hidden rounded-2xl border-2 border-[var(--border-ink)] bg-[var(--bg-surface-soft)] p-2">
              <img
                src="https://mascot.huny.dev/gif/anim_debug_scan.gif"
                alt="Scanning URL"
                className="h-full w-full object-contain"
                onError={(e) => {
                  (e.currentTarget as HTMLImageElement).src = "/favicon.svg";
                }}
              />
            </div>
            <h2 className="mt-4 font-display text-lg font-extrabold">
              Cloudflare Edge에서 대상 URL을 해부하고 있습니다
            </h2>
            <p className="mt-1.5 font-mono-code text-xs font-semibold text-[var(--teal-dark)]">
              {SCAN_STEPS[scanStepIdx]}
            </p>
            <div className="mt-4 flex gap-1.5">
              {SCAN_STEPS.map((_, idx) => (
                <span
                  key={idx}
                  className={`h-2 w-8 rounded-full transition-all ${
                    idx <= scanStepIdx ? "bg-[var(--teal)]" : "bg-[var(--border-subtle)]"
                  }`}
                />
              ))}
            </div>
          </div>
        )}

        {/* Empty Landing Showcase */}
        {!report && !loading && !error && (
          <section className="mt-7 space-y-6">
            <div className="huny-panel rounded-2xl p-6 sm:p-8">
              <div className="flex flex-col items-center gap-6 md:flex-row">
                <div className="flex h-32 w-32 shrink-0 items-center justify-center rounded-2xl border-2 border-[var(--border-ink)] bg-[var(--teal-soft)] p-3">
                  <img
                    src="https://mascot.huny.dev/i/detective_hat.webp?w=256"
                    alt="Detective Huny"
                    className="h-full w-full object-contain"
                    onError={(e) => {
                      (e.currentTarget as HTMLImageElement).src = "/favicon.svg";
                    }}
                  />
                </div>
                <div className="space-y-2.5 text-center md:text-left">
                  <span className="inline-block rounded-full border border-[var(--border-ink)] bg-[var(--yellow)] px-3 py-0.5 text-xs font-extrabold text-slate-900">
                    브라우저 직접 접속 없이 안전한 엣지 비접촉 조사
                  </span>
                  <h2 className="font-display text-2xl font-extrabold tracking-tight sm:text-3xl">
                    URL 하나만 넣으면 사이트의 뼈대부터 피싱 여부까지 전부 해부합니다
                  </h2>
                  <p className="text-sm leading-relaxed text-[var(--ink-muted)]">
                    수상한 문자(SMS) 링크를 직접 눌러 내 스마트폰을 위험에 노출하지 마세요. 또한 궁금한
                    웹사이트가 어떤 기술 스택으로 제작되었는지, 어느 클라우드/CDN에서 서빙되는지, 도메인은
                    어디서 등록했고 DNS와 Open Graph는 어떻게 구성되었는지 2초 만에 구조화된 리포트로
                    보여줍니다.
                  </p>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {[
                {
                  Icon: ShieldCheck,
                  color: "text-rose-500",
                  title: "피싱 · 스미싱 URL 정밀 점검",
                  desc: "단축 URL 최종 목적지 추적, 유명 브랜드 사칭, 퓨니코드 동형이의어, APK 악성앱 유도, 신규 생성 도메인 연령 및 외부 유출 폼 탐지"
                },
                {
                  Icon: Share2,
                  color: "text-[var(--teal)]",
                  title: "OG · 소셜 카드 & 전체 Meta",
                  desc: "카카오톡·Slack·X·문자 링크 미리보기 시뮬레이션, 전체 meta 태그 원문, 파비콘, PWA 매니페스트, JSON-LD, robots.txt & llms.txt 분석"
                },
                {
                  Icon: Cpu,
                  color: "text-purple-500",
                  title: "기술 스택 & 서빙 인프라",
                  desc: "프론트엔드 프레임워크, UI/CSS, CMS, 분석/결제 SDK 식별 및 앞단 Edge CDN POP, 오리진 호스팅, 웹 서버, GeoIP/ASN/PTR 추적"
                },
                {
                  Icon: Globe,
                  color: "text-sky-500",
                  title: "도메인(RDAP) · DNS · TLS",
                  desc: "도메인 등록대행자(Registrar), 등록일/만료일, EPP 상태, A/AAAA/CNAME/NS/MX/TXT/CAA/HTTPS/SOA 전체 레코드, SPF/DMARC, CT 인증서 로그"
                }
              ].map((feat) => {
                const Icon = feat.Icon;
                return (
                  <div key={feat.title} className="huny-card rounded-2xl p-5">
                    <Icon className={`h-6 w-6 ${feat.color}`} />
                    <h3 className="mt-3 font-display text-base font-extrabold">{feat.title}</h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-[var(--ink-muted)]">
                      {feat.desc}
                    </p>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* Full Inspection Report */}
        {report && !loading && (
          <div className="mt-6 space-y-6">
            {/* Action & Section Navigation Bar */}
            <div className="huny-panel sticky top-[66px] z-20 flex flex-wrap items-center justify-between gap-3 rounded-2xl p-2.5 sm:px-4">
              <div className="flex flex-wrap items-center gap-1">
                {tabs.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setActiveTab(t.id)}
                    className={`flex cursor-pointer items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-extrabold transition ${
                      activeTab === t.id
                        ? "bg-[var(--border-ink)] text-[var(--bg-surface)]"
                        : "text-[var(--ink-muted)] hover:bg-[var(--bg-surface-soft)] hover:text-[var(--ink)]"
                    }`}
                  >
                    <span>{t.label}</span>
                    {t.badge !== undefined && (
                      <span
                        className={`rounded-md px-1.5 py-0.2 font-mono-code text-[10px] ${
                          activeTab === t.id
                            ? "bg-[var(--teal)] text-white"
                            : "bg-[var(--bg-surface-soft)] text-[var(--ink)]"
                        }`}
                      >
                        {t.badge}
                      </span>
                    )}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={copyShareUrl}
                  className="huny-btn flex cursor-pointer items-center gap-1 rounded-xl bg-[var(--bg-surface-soft)] px-2.5 py-1.5 text-xs font-bold"
                >
                  <Share2 className="h-3.5 w-3.5 text-[var(--teal)]" />
                  <span className="hidden sm:inline">링크 공유</span>
                </button>
                <button
                  type="button"
                  onClick={copyMarkdown}
                  className="huny-btn flex cursor-pointer items-center gap-1 rounded-xl bg-[var(--bg-surface-soft)] px-2.5 py-1.5 text-xs font-bold"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 text-[var(--orange)]" />
                  <span className="hidden sm:inline">MD 복사</span>
                </button>
                <button
                  type="button"
                  onClick={downloadJson}
                  className="huny-btn flex cursor-pointer items-center gap-1 rounded-xl bg-[var(--bg-surface-soft)] px-2.5 py-1.5 text-xs font-bold"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">JSON</span>
                </button>
              </div>
            </div>

            {/* Executive Summary always shown at top */}
            <ExecutiveSummary report={report} />

            {/* Sections */}
            {(activeTab === "all" || activeTab === "phishing") && (
              <PhishingAndRedirectSection report={report} />
            )}
            {(activeTab === "all" || activeTab === "og") && <OgAndMetaSection report={report} />}
            {(activeTab === "all" || activeTab === "mobile") && (
              <MobileOptimizationSection report={report} />
            )}
            {(activeTab === "all" || activeTab === "tech") && (
              <TechAndInfraSection report={report} />
            )}
            {(activeTab === "all" || activeTab === "dns") && (
              <DomainDnsTlsSection report={report} />
            )}
            {(activeTab === "all" || activeTab === "headers") && (
              <HeadersAndCookiesSection report={report} />
            )}
          </div>
        )}
      </main>

      {/* Footer */}
      <footer className="mt-12 border-t-2 border-[var(--border-ink)] bg-[var(--bg-surface)] py-5 text-xs text-[var(--ink-muted)]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 sm:px-6">
          <div>
            <strong className="font-display text-[var(--ink)]">inspect.huny.dev</strong> — Cloudflare
            Workers Edge URL Intelligence & Phishing Inspector
          </div>
          <div className="flex items-center gap-4 font-semibold">
            <a href="https://huny.dev" target="_blank" rel="noopener noreferrer" className="hover:underline">
              huny.dev
            </a>
            <a
              href="https://mascot.huny.dev"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:underline"
            >
              mascot.huny.dev
            </a>
            <button
              type="button"
              onClick={() => setShowApiModal(true)}
              className="cursor-pointer hover:underline"
            >
              REST API
            </button>
          </div>
        </div>
      </footer>

      {/* Toast */}
      {toast && (
        <div className="huny-panel fixed right-5 bottom-5 z-50 flex items-center gap-2 rounded-xl bg-[var(--border-ink)] px-4 py-2.5 text-xs font-bold text-[var(--bg-surface)]">
          <Check className="h-4 w-4 text-emerald-400" />
          <span>{toast}</span>
        </div>
      )}

      <ApiDocsModal
        open={showApiModal}
        onClose={() => setShowApiModal(false)}
        sampleUrl={report?.target.finalUrl || inputUrl || "https://huny.dev"}
      />
    </div>
  );
}
