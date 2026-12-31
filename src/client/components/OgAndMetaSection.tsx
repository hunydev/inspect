import {
  Bot,
  Code2,
  ExternalLink,
  FileCode2,
  FileText,
  Heading,
  Image as ImageIcon,
  Link as LinkIcon,
  Search,
  Share2
} from "lucide-react";
import { useMemo, useState } from "react";
import type { InspectionReport } from "../../shared/types";

type SocialPlatform = "kakao" | "slack" | "x" | "sms";

export function OgAndMetaSection({ report }: { report: InspectionReport }) {
  const { page, target } = report;
  const [socialTab, setSocialTab] = useState<SocialPlatform>("kakao");
  const [metaFilter, setMetaFilter] = useState("");
  const [imgBroken, setImgBroken] = useState(false);

  const previewImage =
    (!imgBroken && (page.og.imageResolved || page.twitter.imageResolved)) || null;
  const previewTitle =
    (socialTab === "x" && page.twitter.title) ||
    page.og.title ||
    page.title ||
    target.hostname;
  const previewDesc =
    (socialTab === "x" && page.twitter.description) ||
    page.og.description ||
    page.description ||
    "설명이 제공되지 않은 페이지입니다.";

  const filteredMeta = useMemo(() => {
    const q = metaFilter.trim().toLowerCase();
    if (!q) return page.allMeta;
    return page.allMeta.filter(
      (m) =>
        m.key.toLowerCase().includes(q) ||
        m.content.toLowerCase().includes(q) ||
        m.attrType.toLowerCase().includes(q)
    );
  }, [page.allMeta, metaFilter]);

  return (
    <section className="space-y-5">
      {/* Row 1: Social Share Card Simulator + Core Document Meta */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Social Card Simulator */}
        <div className="huny-panel rounded-2xl p-5 lg:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 font-display text-base font-bold">
              <Share2 className="h-4 w-4 text-[var(--teal)]" />
              Open Graph · 소셜 카드 미리보기
            </h3>
            <div className="flex rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] p-0.5 text-xs font-bold">
              {(
                [
                  ["kakao", "카카오톡"],
                  ["slack", "Slack/Discord"],
                  ["x", "X Card"],
                  ["sms", "문자(SMS)"]
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setSocialTab(id)}
                  className={`cursor-pointer rounded-lg px-2.5 py-1 transition ${
                    socialTab === id
                      ? "bg-[var(--teal)] text-white"
                      : "text-[var(--ink-muted)] hover:text-[var(--ink)]"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Preview Stage */}
          <div className="mt-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] p-4">
            {socialTab === "slack" ? (
              <div className="rounded-lg border-l-4 border-[var(--teal)] bg-[var(--bg-surface)] p-3.5 shadow-xs">
                <div className="flex items-center gap-2 text-xs font-bold text-[var(--ink-muted)]">
                  {page.icons[0] && (
                    <img
                      src={page.icons[0].href}
                      alt=""
                      className="h-4 w-4 rounded-xs object-contain"
                      onError={(e) => ((e.currentTarget as HTMLImageElement).style.display = "none")}
                    />
                  )}
                  <span>{page.og.siteName || target.hostname}</span>
                </div>
                <div className="mt-1 font-bold text-sky-600 dark:text-sky-400">{previewTitle}</div>
                <p className="mt-1 line-clamp-2 text-xs text-[var(--ink-muted)]">{previewDesc}</p>
                {previewImage && (
                  <img
                    src={previewImage}
                    alt="OG Preview"
                    onError={() => setImgBroken(true)}
                    className="mt-2.5 max-h-52 w-full rounded-lg border border-[var(--border-subtle)] object-cover"
                  />
                )}
              </div>
            ) : socialTab === "sms" ? (
              <div className="mx-auto max-w-sm space-y-2">
                <div className="rounded-2xl rounded-tl-xs bg-[var(--bg-surface)] p-3 text-xs shadow-xs">
                  <span className="text-[var(--ink-muted)]">[웹발신] 링크 미리보기 점검:</span>{" "}
                  <span className="break-all text-sky-600 underline">{target.rawInput}</span>
                </div>
                <div className="overflow-hidden rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-xs">
                  {previewImage && (
                    <img
                      src={previewImage}
                      alt="SMS OG"
                      onError={() => setImgBroken(true)}
                      className="h-40 w-full object-cover"
                    />
                  )}
                  <div className="p-3">
                    <div className="line-clamp-1 text-xs font-bold">{previewTitle}</div>
                    <div className="mt-0.5 font-mono-code text-[11px] text-[var(--ink-muted)]">
                      {target.hostname}
                    </div>
                  </div>
                </div>
              </div>
            ) : (
              <div className="overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-xs">
                {previewImage ? (
                  <img
                    src={previewImage}
                    alt="OG Preview"
                    onError={() => setImgBroken(true)}
                    className="h-52 w-full object-cover"
                  />
                ) : (
                  <div className="flex h-40 flex-col items-center justify-center gap-1 bg-[var(--bg-surface-soft)] text-xs text-[var(--ink-muted)]">
                    <ImageIcon className="h-6 w-6 opacity-50" />
                    <span>og:image 메타 이미지가 설정되지 않았습니다</span>
                  </div>
                )}
                <div className="p-3.5">
                  {socialTab === "x" && (
                    <div className="mb-0.5 font-mono-code text-[11px] text-[var(--ink-muted)]">
                      {target.hostname} · {page.twitter.card || "summary_large_image"}
                    </div>
                  )}
                  <div className="line-clamp-1 text-sm font-bold">{previewTitle}</div>
                  <p className="mt-1 line-clamp-2 text-xs text-[var(--ink-muted)]">{previewDesc}</p>
                  {socialTab === "kakao" && (
                    <div className="mt-2 font-mono-code text-[11px] text-[var(--ink-muted)]">
                      {target.hostname}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* OG Image Diagnostics */}
          {page.og.imageResolved && (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-3 py-2 text-xs">
              <div className="min-w-0 flex-1 truncate font-mono-code text-[11px]">
                og:image → {page.og.imageResolved}
              </div>
              <div className="flex items-center gap-1.5">
                {page.og.imageMeta && (
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono-code text-[10px] font-bold ${
                      page.og.imageMeta.ok
                        ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                        : "bg-rose-500/20 text-rose-700"
                    }`}
                  >
                    {page.og.imageMeta.status ? `HTTP ${page.og.imageMeta.status}` : "확인불가"}
                    {page.og.imageMeta.contentType ? ` · ${page.og.imageMeta.contentType.split(";")[0]}` : ""}
                    {page.og.imageMeta.byteLength
                      ? ` · ${(page.og.imageMeta.byteLength / 1024).toFixed(1)}KB`
                      : ""}
                  </span>
                )}
                <a
                  href={page.og.imageResolved}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-[var(--teal-dark)] hover:underline"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
            </div>
          )}
        </div>

        {/* Core Document & SEO Attributes */}
        <div className="huny-panel rounded-2xl p-5 lg:col-span-6">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <FileText className="h-4 w-4 text-[var(--orange)]" />
            문서 기본 메타 · SEO · 파비콘 진단
          </h3>

          <div className="mt-3.5 space-y-2.5 text-xs">
            <div className="huny-soft rounded-xl p-3">
              <div className="flex items-center justify-between text-[11px] font-bold text-[var(--ink-muted)]">
                <span>&lt;title&gt; 태그</span>
                <span>{page.titleLength}자 (권장 15~60자)</span>
              </div>
              <div className="mt-1 text-sm font-bold">{page.title || "(제목 없음)"}</div>
            </div>

            <div className="huny-soft rounded-xl p-3">
              <div className="flex items-center justify-between text-[11px] font-bold text-[var(--ink-muted)]">
                <span>meta description</span>
                <span>{page.descriptionLength}자 (권장 50~160자)</span>
              </div>
              <div className="mt-1 leading-relaxed">
                {page.description || "(meta description 미설정)"}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              <div className="huny-soft rounded-xl p-2.5">
                <div className="text-[10px] font-bold text-[var(--ink-muted)]">HTML lang / charset</div>
                <div className="mt-0.5 font-mono-code font-bold">
                  {page.htmlLang || "-"} / {page.charset || "-"}
                </div>
              </div>
              <div className="huny-soft rounded-xl p-2.5">
                <div className="text-[10px] font-bold text-[var(--ink-muted)]">Meta Robots</div>
                <div className="mt-0.5 truncate font-mono-code font-bold">
                  {page.robotsMeta || "index, follow (기본)"}
                </div>
              </div>
              <div className="huny-soft rounded-xl p-2.5">
                <div className="text-[10px] font-bold text-[var(--ink-muted)]">Theme Color</div>
                <div className="mt-0.5 flex items-center gap-1.5 font-mono-code font-bold">
                  {page.themeColor && (
                    <span
                      className="inline-block h-3.5 w-3.5 rounded-full border border-[var(--border-ink)]"
                      style={{ backgroundColor: page.themeColor }}
                    />
                  )}
                  <span className="truncate">{page.themeColor || "-"}</span>
                </div>
              </div>
            </div>

            <div className="huny-soft rounded-xl p-2.5">
              <div className="flex items-center justify-between text-[10px] font-bold text-[var(--ink-muted)]">
                <span>Canonical URL</span>
                {page.canonicalMatchesFinal !== null && (
                  <span
                    className={
                      page.canonicalMatchesFinal
                        ? "text-emerald-600 dark:text-emerald-400"
                        : "text-amber-600"
                    }
                  >
                    {page.canonicalMatchesFinal ? "최종 URL과 일치" : "최종 URL과 상이"}
                  </span>
                )}
              </div>
              <div className="mt-0.5 truncate font-mono-code">{page.canonical || "(미지정)"}</div>
            </div>

            {/* Favicons & Manifest */}
            <div className="huny-soft rounded-xl p-3">
              <div className="text-[11px] font-bold text-[var(--ink-muted)]">
                파비콘 & 앱 아이콘 ({page.icons.length}개)
                {page.manifest?.found ? ` · PWA 매니페스트(${page.manifest.name || page.manifest.shortName || "감지됨"})` : ""}
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                {page.icons.map((ic, idx) => (
                  <a
                    key={idx}
                    href={ic.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    title={`${ic.rel} (${ic.sizes || "auto"})`}
                    className="stage-checker flex items-center gap-2 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 hover:border-[var(--teal)]"
                  >
                    <img
                      src={ic.href}
                      alt={ic.rel}
                      className="h-5 w-5 object-contain"
                      onError={(e) => ((e.currentTarget as HTMLImageElement).style.opacity = "0.2")}
                    />
                    <span className="font-mono-code text-[11px]">
                      {ic.rel.split(" ")[0]}
                      {ic.sizes ? ` (${ic.sizes})` : ""}
                    </span>
                  </a>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Row 2: Searchable Raw Meta Table */}
      <div className="huny-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Code2 className="h-4 w-4 text-indigo-500" />
            수집된 전체 &lt;meta&gt; 태그 원문 ({page.allMeta.length}개)
          </h3>
          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-[var(--ink-muted)]" />
            <input
              type="text"
              value={metaFilter}
              onChange={(e) => setMetaFilter(e.target.value)}
              placeholder="og:, twitter:, name 검색..."
              className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] py-1.5 pr-3 pl-8 text-xs outline-none focus:border-[var(--teal)]"
            />
          </div>
        </div>

        {filteredMeta.length === 0 ? (
          <p className="mt-3 text-xs text-[var(--ink-muted)]">일치하는 메타 태그가 없습니다.</p>
        ) : (
          <div className="mt-3 max-h-72 overflow-y-auto rounded-xl border border-[var(--border-subtle)]">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 bg-[var(--bg-surface-soft)] text-[11px] font-bold text-[var(--ink-muted)]">
                <tr>
                  <th className="w-24 px-3 py-2">속성 구분</th>
                  <th className="w-52 px-3 py-2">키 (name / property)</th>
                  <th className="px-3 py-2">값 (content)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredMeta.map((m, idx) => (
                  <tr key={idx} className="hover:bg-[var(--bg-surface-soft)]/60">
                    <td className="px-3 py-2 font-mono-code text-[11px] text-[var(--ink-muted)]">
                      {m.attrType}
                    </td>
                    <td className="px-3 py-2 font-mono-code font-bold text-[var(--teal-dark)]">
                      {m.key}
                    </td>
                    <td className="break-all px-3 py-2 font-mono-code">{m.content || "(빈 값)"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Row 3: Document Structure (Headings + Links/Assets + JSON-LD + Well-Known) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        {/* Headings & Assets Summary */}
        <div className="huny-panel rounded-2xl p-5">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Heading className="h-4 w-4 text-[var(--teal)]" />
            문서 헤딩(H1~H6) & 에셋 구조
          </h3>
          <div className="mt-3 grid grid-cols-6 gap-1.5 text-center font-mono-code text-xs">
            {(["h1", "h2", "h3", "h4", "h5", "h6"] as const).map((h) => (
              <div key={h} className="huny-soft rounded-lg py-1.5">
                <div className="text-[10px] uppercase text-[var(--ink-muted)]">{h}</div>
                <div className="font-bold">{page.headings.counts[h]}</div>
              </div>
            ))}
          </div>

          {page.headings.items.length > 0 && (
            <div className="mt-3 max-h-44 space-y-1 overflow-y-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] p-2.5 text-xs">
              {page.headings.items.slice(0, 18).map((item, idx) => (
                <div
                  key={idx}
                  className="truncate"
                  style={{ paddingLeft: `${(item.level - 1) * 10}px` }}
                >
                  <span className="mr-1.5 rounded bg-[var(--bg-surface)] px-1 py-0.5 font-mono-code text-[10px] font-bold">
                    H{item.level}
                  </span>
                  <span>{item.text}</span>
                </div>
              ))}
            </div>
          )}

          <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
            <div className="huny-soft rounded-lg p-2.5">
              <span className="text-[var(--ink-muted)]">스크립트</span>
              <div className="font-bold">
                총 {page.assets.scriptsTotal} (외부 {page.assets.externalScripts} / 인라인{" "}
                {page.assets.inlineScripts})
              </div>
            </div>
            <div className="huny-soft rounded-lg p-2.5">
              <span className="text-[var(--ink-muted)]">스타일 / 이미지</span>
              <div className="font-bold">
                CSS {page.assets.stylesheetsTotal} · IMG {page.assets.imagesTotal}
                {page.assets.imagesMissingAlt > 0 ? ` (alt누락 ${page.assets.imagesMissingAlt})` : ""}
              </div>
            </div>
          </div>
        </div>

        {/* Links & JSON-LD */}
        <div className="huny-panel rounded-2xl p-5">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <LinkIcon className="h-4 w-4 text-[var(--orange)]" />
            하이퍼링크 분포 & JSON-LD 스키마
          </h3>
          <div className="mt-3 grid grid-cols-3 gap-2 text-center text-xs">
            <div className="huny-soft rounded-lg p-2">
              <div className="text-[11px] text-[var(--ink-muted)]">전체 링크</div>
              <div className="font-display text-lg font-bold">{page.links.total}</div>
            </div>
            <div className="huny-soft rounded-lg p-2">
              <div className="text-[11px] text-[var(--ink-muted)]">내부 링크</div>
              <div className="font-display text-lg font-bold">{page.links.internal}</div>
            </div>
            <div className="huny-soft rounded-lg p-2">
              <div className="text-[11px] text-[var(--ink-muted)]">외부 링크</div>
              <div className="font-display text-lg font-bold">{page.links.external}</div>
            </div>
          </div>

          {page.links.topExternalDomains.length > 0 && (
            <div className="mt-3">
              <div className="mb-1 text-[11px] font-bold text-[var(--ink-muted)]">
                주요 연결 외부 도메인
              </div>
              <div className="flex flex-wrap gap-1.5">
                {page.links.topExternalDomains.slice(0, 8).map((d) => (
                  <span
                    key={d.domain}
                    className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2 py-0.5 font-mono-code text-[11px]"
                  >
                    {d.domain} ({d.count})
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="mt-4">
            <div className="mb-1.5 flex items-center gap-1 text-[11px] font-bold text-[var(--ink-muted)]">
              <FileCode2 className="h-3.5 w-3.5" /> JSON-LD 구조화 데이터 ({page.jsonLd.length}개)
            </div>
            {page.jsonLd.length === 0 ? (
              <div className="huny-soft rounded-lg p-2.5 text-xs text-[var(--ink-muted)]">
                감지된 Schema.org JSON-LD 블록 없음
              </div>
            ) : (
              <div className="space-y-1.5">
                {page.jsonLd.map((ld, i) => (
                  <details key={i} className="huny-soft rounded-lg p-2 text-xs">
                    <summary className="cursor-pointer font-mono-code font-bold">
                      {ld.type} — <span className="font-normal">{ld.summary}</span>
                    </summary>
                    <pre className="mt-2 max-h-40 overflow-auto rounded bg-[var(--bg-code)] p-2 font-mono-code text-[11px] text-slate-100">
                      {JSON.stringify(ld.raw, null, 2)}
                    </pre>
                  </details>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Well-Known Files & AI Crawlers */}
        <div className="huny-panel rounded-2xl p-5">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Bot className="h-4 w-4 text-emerald-500" />
            표준 메타 파일 & AI 크롤러 정책
          </h3>
          <div className="mt-3 space-y-2 text-xs">
            {[
              {
                name: "/robots.txt",
                found: page.wellKnown.robotsTxt.found,
                note:
                  page.wellKnown.robotsTxt.aiBotsBlocked.length > 0
                    ? `AI 봇 차단: ${page.wellKnown.robotsTxt.aiBotsBlocked.join(", ")}`
                    : page.wellKnown.robotsTxt.found
                      ? `Sitemap ${page.wellKnown.robotsTxt.sitemapUrls.length}개 명시`
                      : "미제공",
                preview: page.wellKnown.robotsTxt.preview
              },
              {
                name: "/sitemap.xml",
                found: page.wellKnown.sitemapXml.found,
                note: page.wellKnown.sitemapXml.found ? "사이트맵 확인됨" : "미감지",
                preview: null
              },
              {
                name: "/llms.txt",
                found: page.wellKnown.llmsTxt.found,
                note: page.wellKnown.llmsTxt.found ? "LLM 전용 문서 인덱스 제공" : "미제공",
                preview: page.wellKnown.llmsTxt.preview
              },
              {
                name: "/.well-known/security.txt",
                found: page.wellKnown.securityTxt.found,
                note: page.wellKnown.securityTxt.found
                  ? `보안 연락처 ${page.wellKnown.securityTxt.contact[0] || "제공"}`
                  : "미제공",
                preview: page.wellKnown.securityTxt.preview
              }
            ].map((wk) => (
              <div key={wk.name} className="huny-soft rounded-xl p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono-code font-bold">{wk.name}</span>
                  <span
                    className={`rounded px-2 py-0.5 text-[10px] font-extrabold ${
                      wk.found
                        ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                        : "bg-slate-500/15 text-[var(--ink-muted)]"
                    }`}
                  >
                    {wk.found ? "발견됨" : "없음"}
                  </span>
                </div>
                <div className="mt-1 text-[11px] text-[var(--ink-muted)]">{wk.note}</div>
                {wk.preview && (
                  <details className="mt-1.5">
                    <summary className="cursor-pointer text-[11px] font-semibold text-[var(--teal-dark)]">
                      원문 미리보기
                    </summary>
                    <pre className="mt-1 max-h-32 overflow-auto rounded bg-[var(--bg-code)] p-2 font-mono-code text-[10px] text-slate-200">
                      {wk.preview}
                    </pre>
                  </details>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
