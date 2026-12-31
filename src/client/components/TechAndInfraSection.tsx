import {
  ArrowRight,
  Cloud,
  Cpu,
  ExternalLink,
  Globe2,
  Layers,
  MapPin,
  Server
} from "lucide-react";
import type { DetectedTech, InspectionReport } from "../../shared/types";

export function TechAndInfraSection({ report }: { report: InspectionReport }) {
  const { techStack, infrastructure, page } = report;

  // Group tech items by category
  const grouped = new Map<string, DetectedTech[]>();
  for (const item of techStack.items) {
    const list = grouped.get(item.category) || [];
    list.push(item);
    grouped.set(item.category, list);
  }

  return (
    <section className="space-y-5">
      {/* Infrastructure Topology & GeoIP */}
      <div className="huny-panel rounded-2xl p-5">
        <h3 className="flex items-center gap-2 font-display text-base font-bold">
          <Server className="h-4 w-4 text-[var(--orange)]" />
          서빙 인프라 · 웹 서버 · 네트워크 GeoIP 토폴로지
        </h3>
        <p className="mt-1 text-xs leading-relaxed text-[var(--ink-muted)]">
          {infrastructure.hostingSummaryKo}
        </p>

        {/* Visual Flow Chain */}
        <div className="mt-4 grid grid-cols-1 items-center gap-2.5 md:grid-cols-7">
          <div className="huny-soft rounded-xl p-3 md:col-span-2">
            <div className="flex items-center gap-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
              <Cloud className="h-3.5 w-3.5 text-[var(--teal)]" /> 앞단 Edge / CDN 프록시
            </div>
            <div className="mt-1 font-display text-sm font-extrabold">
              {infrastructure.edgeProvider || "직접 연결 (CDN 프록시 미감지)"}
            </div>
            {infrastructure.edgePop && (
              <div className="mt-0.5 font-mono-code text-[11px] text-[var(--teal-dark)]">
                POP: {infrastructure.edgePop}
              </div>
            )}
          </div>

          <div className="hidden justify-center md:flex">
            <ArrowRight className="h-5 w-5 text-[var(--ink-muted)]" />
          </div>

          <div className="huny-soft rounded-xl p-3 md:col-span-2">
            <div className="flex items-center gap-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
              <Server className="h-3.5 w-3.5 text-[var(--orange)]" /> 오리진 호스팅 & 웹 서버
            </div>
            <div className="mt-1 font-display text-sm font-extrabold">
              {infrastructure.originPlatform || "표준 호스팅 서버"}
            </div>
            <div className="mt-0.5 font-mono-code text-[11px] text-[var(--ink-muted)]">
              Server: {infrastructure.webServer || "(헤더 비노출)"}
            </div>
          </div>

          <div className="hidden justify-center md:flex">
            <ArrowRight className="h-5 w-5 text-[var(--ink-muted)]" />
          </div>

          <div className="huny-soft rounded-xl p-3 md:col-span-1">
            <div className="text-[11px] font-bold text-[var(--ink-muted)]">모던 프로토콜</div>
            <div className="mt-1 flex flex-wrap gap-1 font-mono-code text-[11px] font-bold">
              <span
                className={`rounded px-1.5 py-0.5 ${
                  infrastructure.http3Supported
                    ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                    : "bg-slate-500/15 text-[var(--ink-muted)]"
                }`}
              >
                {infrastructure.http3Supported ? "HTTP/3" : "HTTP/2"}
              </span>
              <span
                className={`rounded px-1.5 py-0.5 ${
                  infrastructure.ipv6Supported
                    ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                    : "bg-slate-500/15 text-[var(--ink-muted)]"
                }`}
              >
                {infrastructure.ipv6Supported ? "IPv6" : "IPv4"}
              </span>
            </div>
          </div>
        </div>

        {/* IP / ASN / GeoIP Details */}
        <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-2">
          <div className="huny-soft rounded-xl p-3.5 text-xs">
            <div className="mb-2 flex items-center gap-1.5 font-bold text-[var(--ink-muted)]">
              <MapPin className="h-3.5 w-3.5 text-rose-500" /> 네트워크 ASN & 지리적 위치 (GeoIP)
            </div>
            {infrastructure.geoIp ? (
              <dl className="grid grid-cols-2 gap-x-3 gap-y-2">
                <div>
                  <dt className="text-[10px] text-[var(--ink-muted)]">대표 IP</dt>
                  <dd className="font-mono-code font-bold">{infrastructure.geoIp.ip}</dd>
                </div>
                <div>
                  <dt className="text-[10px] text-[var(--ink-muted)]">국가 / 지역</dt>
                  <dd className="font-semibold">
                    {infrastructure.geoIp.flagEmoji || ""}{" "}
                    {infrastructure.geoIp.country || "-"}
                    {infrastructure.geoIp.city ? ` · ${infrastructure.geoIp.city}` : ""}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] text-[var(--ink-muted)]">ASN / 네트워크 조직</dt>
                  <dd className="truncate font-mono-code font-semibold">
                    {infrastructure.geoIp.asn ? `AS${infrastructure.geoIp.asn} ` : ""}
                    {infrastructure.geoIp.org || infrastructure.geoIp.isp || "-"}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] text-[var(--ink-muted)]">타임존 / 대역</dt>
                  <dd className="font-mono-code">
                    {infrastructure.geoIp.timezone || infrastructure.geoIp.cidr || "-"}
                  </dd>
                </div>
              </dl>
            ) : (
              <p className="text-[var(--ink-muted)]">해석된 공인 IP GeoIP 정보가 없습니다.</p>
            )}
          </div>

          <div className="huny-soft rounded-xl p-3.5 text-xs">
            <div className="mb-2 flex items-center gap-1.5 font-bold text-[var(--ink-muted)]">
              <Globe2 className="h-3.5 w-3.5 text-sky-500" /> 해석된 전체 IP 및 역방향 DNS (PTR)
            </div>
            {infrastructure.allIps.length === 0 ? (
              <p className="text-[var(--ink-muted)]">해석된 A / AAAA 레코드가 없습니다.</p>
            ) : (
              <div className="max-h-28 space-y-1.5 overflow-y-auto">
                {infrastructure.allIps.map((item) => (
                  <div
                    key={item.ip}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono-code text-[11px]"
                  >
                    <div className="flex items-center gap-1.5">
                      <span className="rounded bg-[var(--teal-soft)] px-1.5 py-0.5 text-[10px] font-bold text-[var(--teal-dark)]">
                        {item.family}
                      </span>
                      <span className="font-bold">{item.ip}</span>
                    </div>
                    <span className="truncate text-[var(--ink-muted)]">
                      {item.ptr ? `PTR: ${item.ptr}` : "PTR 없음"}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Detected Tech Stack Catalog */}
      <div className="huny-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Cpu className="h-4 w-4 text-purple-500" />
            사이트 제작 기술 스택 핑거프린팅 ({techStack.items.length}개 식별)
          </h3>
          <span className="text-xs text-[var(--ink-muted)]">
            HTTP 헤더 · 쿠키 · DOM 속성 · 번들 경로 · DNS CNAME 다중 시그니처 기반
          </span>
        </div>

        {techStack.items.length === 0 ? (
          <div className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-6 text-center text-xs text-[var(--ink-muted)]">
            프레임워크 고유 흔적이 노출되지 않은 순수 정적 HTML 또는 커스텀 서버 페이지입니다.
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            {[...grouped.entries()].map(([category, items]) => (
              <div key={category}>
                <div className="mb-2 flex items-center gap-1.5 text-xs font-extrabold text-[var(--ink-muted)]">
                  <Layers className="h-3.5 w-3.5 text-[var(--teal)]" />
                  {category} ({items.length})
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  {items.map((tech) => (
                    <div key={tech.id} className="huny-card rounded-xl p-3.5">
                      <div className="flex items-start justify-between gap-2">
                        <a
                          href={tech.website}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-display text-sm font-extrabold hover:text-[var(--teal-dark)]"
                        >
                          {tech.name}
                          <ExternalLink className="h-3 w-3 opacity-60" />
                        </a>
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono-code text-[10px] font-bold ${
                            tech.confidence === "high"
                              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                              : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                          }`}
                        >
                          {tech.confidence === "high" ? "확실" : "추정"}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-[var(--ink-muted)]">{tech.descriptionKo}</p>
                      <div className="mt-2.5 flex flex-wrap gap-1">
                        {tech.evidences.map((ev, i) => (
                          <span
                            key={i}
                            className="max-w-full truncate rounded-md bg-[var(--bg-surface-soft)] px-2 py-0.5 font-mono-code text-[10px] text-[var(--ink-muted)]"
                            title={ev}
                          >
                            {ev}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Third-Party Script Domains */}
        {page.assets.scriptDomains.length > 0 && (
          <div className="mt-5 border-t border-[var(--border-subtle)] pt-4">
            <div className="mb-2 text-xs font-bold text-[var(--ink-muted)]">
              로드된 외부/자체 스크립트 호스트 ({page.assets.scriptDomains.length}개 도메인)
            </div>
            <div className="flex flex-wrap gap-1.5">
              {page.assets.scriptDomains.map((sd) => (
                <span
                  key={sd.domain}
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2.5 py-1 font-mono-code text-xs"
                >
                  {sd.domain}{" "}
                  <strong className="text-[var(--teal-dark)]">×{sd.count}</strong>
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
