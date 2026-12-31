import {
  Building2,
  CalendarClock,
  Check,
  Copy,
  KeyRound,
  Mail,
  Network,
  ShieldCheck
} from "lucide-react";
import { useState } from "react";
import type { DnsRecordItem, InspectionReport } from "../../shared/types";

type DnsTab = "ALL" | "A" | "AAAA" | "CNAME" | "NS" | "MX" | "TXT" | "CAA" | "HTTPS" | "SOA";

export function DomainDnsTlsSection({ report }: { report: InspectionReport }) {
  const { domain, dns, tls } = report;
  const [dnsTab, setDnsTab] = useState<DnsTab>("ALL");
  const [copiedText, setCopiedText] = useState<string | null>(null);

  const allRecords: DnsRecordItem[] = [
    ...dns.records.A,
    ...dns.records.AAAA,
    ...dns.records.CNAME,
    ...dns.records.NS,
    ...dns.records.MX,
    ...dns.records.TXT,
    ...dns.records.CAA,
    ...dns.records.HTTPS,
    ...dns.records.SOA
  ];

  const displayedRecords =
    dnsTab === "ALL" ? allRecords : dns.records[dnsTab] || [];

  const copyValue = async (val: string) => {
    await navigator.clipboard.writeText(val);
    setCopiedText(val);
    window.setTimeout(() => setCopiedText(null), 1500);
  };

  const formatDate = (iso: string | null) => {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().slice(0, 10);
  };

  return (
    <section className="space-y-5">
      {/* Row 1: RDAP Domain Registration + Mail & Domain Ownership Verification */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* RDAP Card */}
        <div className="huny-panel rounded-2xl p-5 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 font-display text-base font-bold">
              <Building2 className="h-4 w-4 text-indigo-500" />
              도메인 등록기관 & 생명주기 (RDAP / WHOIS)
            </h3>
            {domain.source && (
              <span className="rounded-md bg-[var(--bg-surface-soft)] px-2 py-0.5 font-mono-code text-[11px] text-[var(--ink-muted)]">
                출처: {domain.source}
              </span>
            )}
          </div>

          {!domain.found ? (
            <div className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-5 text-xs text-[var(--ink-muted)]">
              <strong className="text-[var(--ink)]">{domain.queriedDomain}</strong> 도메인의 공개
              RDAP 레지스트리 응답이 없거나 국가별 ccTLD 비공개 정책이 적용되어 있습니다. 아래 권한
              네임서버(NS) 및 SOA 레코드를 통해 DNS 제공기관을 확인할 수 있습니다.
            </div>
          ) : (
            <div className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="huny-soft rounded-xl p-3">
                  <div className="text-[11px] font-bold text-[var(--ink-muted)]">
                    도메인 등록대행자 (Registrar)
                  </div>
                  <div className="mt-1 font-display text-base font-extrabold">
                    {domain.registrar || "비공개"}
                  </div>
                  {domain.registrarIanaId && (
                    <div className="mt-0.5 font-mono-code text-[11px] text-[var(--ink-muted)]">
                      IANA ID: #{domain.registrarIanaId}
                    </div>
                  )}
                </div>

                <div className="huny-soft rounded-xl p-3">
                  <div className="text-[11px] font-bold text-[var(--ink-muted)]">
                    도메인 연령 & 만료 잔여일
                  </div>
                  <div className="mt-1 font-display text-base font-extrabold">
                    {domain.ageHumanKo || "-"}
                  </div>
                  <div className="mt-0.5 font-mono-code text-[11px] text-[var(--ink-muted)]">
                    {domain.expiresInDays !== null
                      ? `만료까지 ${domain.expiresInDays.toLocaleString()}일 남음`
                      : "만료일 비공개"}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2.5">
                <div className="huny-soft rounded-xl p-2.5">
                  <div className="flex items-center gap-1 text-[10px] font-bold text-[var(--ink-muted)]">
                    <CalendarClock className="h-3 w-3" /> 최초 등록일
                  </div>
                  <div className="mt-0.5 font-mono-code font-bold">
                    {formatDate(domain.createdAt)}
                  </div>
                </div>
                <div className="huny-soft rounded-xl p-2.5">
                  <div className="text-[10px] font-bold text-[var(--ink-muted)]">최근 정보 변경일</div>
                  <div className="mt-0.5 font-mono-code font-bold">
                    {formatDate(domain.updatedAt)}
                  </div>
                </div>
                <div className="huny-soft rounded-xl p-2.5">
                  <div className="text-[10px] font-bold text-[var(--ink-muted)]">등록 만료일</div>
                  <div className="mt-0.5 font-mono-code font-bold">
                    {formatDate(domain.expiresAt)}
                  </div>
                </div>
              </div>

              {domain.statuses.length > 0 && (
                <div className="huny-soft rounded-xl p-3">
                  <div className="mb-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
                    EPP 도메인 보호 상태
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {domain.statuses.map((st, idx) => (
                      <span
                        key={idx}
                        title={st.raw}
                        className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-semibold"
                      >
                        {st.labelKo}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {(domain.abuseEmail || domain.abusePhone) && (
                <div className="text-[11px] text-[var(--ink-muted)]">
                  악용/피싱 신고 연락처(Abuse):{" "}
                  <span className="font-mono-code font-semibold text-[var(--ink)]">
                    {[domain.abuseEmail, domain.abusePhone].filter(Boolean).join(" · ")}
                  </span>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Mail Infrastructure, SPF, DMARC & Domain Verification Badges */}
        <div className="huny-panel rounded-2xl p-5 lg:col-span-5">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Mail className="h-4 w-4 text-[var(--teal)]" />
            메일 서버 · 이메일 위변조 방어 · 소유권 검증
          </h3>

          <div className="mt-4 space-y-2.5 text-xs">
            <div className="huny-soft rounded-xl p-3">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-bold text-[var(--ink-muted)]">DNS 네임서버 제공자</span>
                <span className="font-mono-code text-[11px] font-bold text-[var(--teal-dark)]">
                  {dns.dnssecValidated ? "DNSSEC 서명됨" : "DNSSEC 미사용"}
                </span>
              </div>
              <div className="mt-1 font-display text-sm font-extrabold">
                {dns.dnsProvider || "자체 네임서버"}
              </div>
            </div>

            <div className="huny-soft rounded-xl p-3">
              <div className="text-[11px] font-bold text-[var(--ink-muted)]">이메일(MX) 호스팅</div>
              <div className="mt-1 font-display text-sm font-extrabold">
                {dns.mailProvider || (dns.mailSecurity.hasMx ? "커스텀 메일 서버" : "수신 메일(MX) 미구성")}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="huny-soft rounded-xl p-3">
                <div className="text-[11px] font-bold text-[var(--ink-muted)]">SPF 발신 인증</div>
                <div
                  className={`mt-1 font-mono-code text-xs font-extrabold ${
                    dns.mailSecurity.spfPolicy === "hardfail" ||
                    dns.mailSecurity.spfPolicy === "softfail"
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-amber-600"
                  }`}
                >
                  {dns.mailSecurity.spfPolicy === "hardfail"
                    ? "엄격 차단 (-all)"
                    : dns.mailSecurity.spfPolicy === "softfail"
                      ? "소프트 차단 (~all)"
                      : dns.mailSecurity.spfPolicy === "missing"
                        ? "미설정"
                        : dns.mailSecurity.spfPolicy}
                </div>
              </div>

              <div className="huny-soft rounded-xl p-3">
                <div className="text-[11px] font-bold text-[var(--ink-muted)]">DMARC 사칭 방어</div>
                <div
                  className={`mt-1 font-mono-code text-xs font-extrabold ${
                    dns.mailSecurity.dmarcPolicy === "reject" ||
                    dns.mailSecurity.dmarcPolicy === "quarantine"
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-amber-600"
                  }`}
                >
                  {dns.mailSecurity.dmarcPolicy === "reject"
                    ? "거부 (p=reject)"
                    : dns.mailSecurity.dmarcPolicy === "quarantine"
                      ? "격리 (p=quarantine)"
                      : dns.mailSecurity.dmarcPolicy === "none"
                        ? "모니터링 (p=none)"
                        : "미설정"}
                </div>
              </div>
            </div>

            {dns.mailSecurity.verifiedServices.length > 0 && (
              <div className="huny-soft rounded-xl p-3">
                <div className="mb-1.5 text-[11px] font-bold text-[var(--ink-muted)]">
                  DNS TXT로 소유권 인증된 외부 플랫폼 ({dns.mailSecurity.verifiedServices.length}개)
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {dns.mailSecurity.verifiedServices.map((srv) => (
                    <span
                      key={srv}
                      className="inline-flex items-center gap-1 rounded-md bg-[var(--teal-soft)] px-2 py-0.5 text-[11px] font-bold text-[var(--teal-dark)]"
                    >
                      <ShieldCheck className="h-3 w-3" /> {srv}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Row 2: Complete DNS Records Explorer */}
      <div className="huny-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <Network className="h-4 w-4 text-sky-500" />
            DNS 전체 레코드 조회 ({allRecords.length}개 · Cloudflare DoH 실시간 질의)
          </h3>
          <div className="flex flex-wrap gap-1">
            {(
              [
                ["ALL", allRecords.length],
                ["A", dns.records.A.length],
                ["AAAA", dns.records.AAAA.length],
                ["CNAME", dns.records.CNAME.length],
                ["NS", dns.records.NS.length],
                ["MX", dns.records.MX.length],
                ["TXT", dns.records.TXT.length],
                ["CAA", dns.records.CAA.length],
                ["HTTPS", dns.records.HTTPS.length],
                ["SOA", dns.records.SOA.length]
              ] as const
            ).map(([tab, count]) => (
              <button
                key={tab}
                type="button"
                onClick={() => setDnsTab(tab)}
                className={`cursor-pointer rounded-lg border px-2.5 py-1 font-mono-code text-xs font-bold transition ${
                  dnsTab === tab
                    ? "border-[var(--border-ink)] bg-[var(--teal)] text-white"
                    : count > 0
                      ? "border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] hover:border-[var(--teal)]"
                      : "border-transparent bg-transparent text-[var(--ink-muted)] opacity-50"
                }`}
              >
                {tab} ({count})
              </button>
            ))}
          </div>
        </div>

        {displayedRecords.length === 0 ? (
          <p className="mt-4 rounded-xl border border-dashed border-[var(--border-subtle)] p-4 text-center text-xs text-[var(--ink-muted)]">
            선택한 타입({dnsTab})의 DNS 레코드가 존재하지 않습니다.
          </p>
        ) : (
          <div className="mt-3.5 max-h-96 overflow-y-auto rounded-xl border border-[var(--border-subtle)]">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 bg-[var(--bg-surface-soft)] font-mono-code text-[11px] font-bold text-[var(--ink-muted)]">
                <tr>
                  <th className="w-20 px-3 py-2">타입</th>
                  <th className="w-52 px-3 py-2">이름 (Name)</th>
                  <th className="w-20 px-3 py-2">TTL</th>
                  <th className="px-3 py-2">값 (RDATA)</th>
                  <th className="w-12 px-2 py-2"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)] font-mono-code">
                {displayedRecords.map((rec, i) => (
                  <tr key={`${rec.type}-${rec.name}-${i}`} className="hover:bg-[var(--bg-surface-soft)]/60">
                    <td className="px-3 py-2">
                      <span className="rounded bg-[var(--teal-soft)] px-1.5 py-0.5 text-[11px] font-bold text-[var(--teal-dark)]">
                        {rec.type}
                      </span>
                    </td>
                    <td className="truncate px-3 py-2 font-semibold">{rec.name}</td>
                    <td className="px-3 py-2 text-[11px] text-[var(--ink-muted)]">{rec.ttl}s</td>
                    <td className="break-all px-3 py-2">
                      {rec.priority !== undefined && (
                        <span className="mr-1.5 rounded bg-[var(--bg-surface-soft)] px-1.5 py-0.5 text-[10px] font-bold">
                          pri:{rec.priority}
                        </span>
                      )}
                      {rec.data}
                    </td>
                    <td className="px-2 py-2 text-right">
                      <button
                        type="button"
                        onClick={() => copyValue(rec.data)}
                        title="레코드 값 복사"
                        className="cursor-pointer rounded p-1 text-[var(--ink-muted)] hover:bg-[var(--bg-surface-soft)] hover:text-[var(--ink)]"
                      >
                        {copiedText === rec.data ? (
                          <Check className="h-3.5 w-3.5 text-emerald-500" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Row 3: TLS & Certificate Transparency Log */}
      <div className="huny-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 font-display text-base font-bold">
            <KeyRound className="h-4 w-4 text-emerald-500" />
            TLS 암호화 & 인증서 투명성(Certificate Transparency) 발급 이력
          </h3>
          <div className="flex flex-wrap gap-1.5 font-mono-code text-xs">
            <span
              className={`rounded-md px-2 py-0.5 font-bold ${
                tls.httpsActive
                  ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                  : "bg-rose-500/20 text-rose-700"
              }`}
            >
              {tls.httpsActive ? "HTTPS 활성" : "HTTPS 미적용"}
            </span>
            {tls.caaRestricted && (
              <span className="rounded-md bg-[var(--teal-soft)] px-2 py-0.5 font-bold text-[var(--teal-dark)]">
                CAA 제한: {tls.caaIssuers.slice(0, 2).join(", ")}
              </span>
            )}
          </div>
        </div>

        {tls.ctCertificates.length === 0 ? (
          <p className="mt-3 text-xs text-[var(--ink-muted)]">
            공개 CT 로그에서 최근 인증서 목록을 조회하지 못했거나 상위 와일드카드 인증서로 운영 중입니다.
          </p>
        ) : (
          <div className="mt-3.5 grid grid-cols-1 gap-3 md:grid-cols-2">
            {tls.ctCertificates.slice(0, 6).map((cert) => (
              <div key={cert.id} className="huny-soft rounded-xl p-3.5 text-xs">
                <div className="flex items-start justify-between gap-2">
                  <div className="font-display text-sm font-bold">{cert.issuerName}</div>
                  <span
                    className={`shrink-0 rounded px-2 py-0.5 font-mono-code text-[10px] font-bold ${
                      cert.isExpired
                        ? "bg-slate-500/20 text-[var(--ink-muted)]"
                        : cert.daysRemaining < 14
                          ? "bg-amber-500/20 text-amber-700"
                          : "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                    }`}
                  >
                    {cert.isExpired ? "만료됨" : `유효 (D-${cert.daysRemaining})`}
                  </span>
                </div>
                <div className="mt-1 truncate font-mono-code text-[11px] text-[var(--ink-muted)]">
                  {formatDate(cert.notBefore)} ~ {formatDate(cert.notAfter)}
                </div>
                <div className="mt-2 flex flex-wrap gap-1">
                  {cert.dnsNames.slice(0, 6).map((san) => (
                    <span
                      key={san}
                      className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono-code text-[10px]"
                    >
                      {san}
                    </span>
                  ))}
                  {cert.dnsNames.length > 6 && (
                    <span className="px-1 text-[10px] text-[var(--ink-muted)]">
                      +{cert.dnsNames.length - 6}개
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
