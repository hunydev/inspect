import { Check, Copy, Terminal, X } from "lucide-react";
import { useState } from "react";

interface ApiDocsModalProps {
  open: boolean;
  onClose: () => void;
  sampleUrl?: string;
}

export function ApiDocsModal({ open, onClose, sampleUrl }: ApiDocsModalProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  if (!open) return null;

  const target = sampleUrl || "https://huny.dev";
  const encoded = encodeURIComponent(target);

  const curlSnippet = `curl -sS "https://inspect.huny.dev/api/inspect?url=${encoded}" | jq .`;
  const jsSnippet = `const res = await fetch(
  "https://inspect.huny.dev/api/inspect?url=${encoded}"
);
const { ok, report } = await res.json();
console.log(report.verdict, report.techStack.items, report.dns);`;

  const postSnippet = `curl -sS -X POST "https://inspect.huny.dev/api/inspect" \\
  -H "Content-Type: application/json" \\
  -d '{"url": "${target}", "fresh": true}'`;

  const copy = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1800);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="huny-panel max-h-[88vh] w-full max-w-2xl overflow-y-auto rounded-2xl p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border-2 border-[var(--border-ink)] bg-[var(--teal)] text-white">
              <Terminal className="h-5 w-5" />
            </div>
            <div>
              <h2 className="font-display text-lg font-bold">inspect.huny.dev Public REST API</h2>
              <p className="text-xs text-[var(--ink-muted)]">
                인증 키 없이 스크립트·봇·자동화 파이프라인에서 URL 정밀 리포트 JSON을 조회할 수 있습니다.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="huny-btn cursor-pointer rounded-lg bg-[var(--bg-surface-soft)] p-1.5"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-5 space-y-5 text-sm">
          <div className="huny-soft rounded-xl p-3.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-md bg-[var(--teal)] px-2 py-0.5 font-mono-code text-xs font-bold text-white">
                GET
              </span>
              <span className="rounded-md bg-[var(--orange)] px-2 py-0.5 font-mono-code text-xs font-bold text-white">
                POST
              </span>
              <code className="font-mono-code text-xs font-semibold">
                https://inspect.huny.dev/api/inspect
              </code>
            </div>
            <ul className="mt-2.5 space-y-1 text-xs text-[var(--ink-muted)]">
              <li>
                • <code className="font-mono-code font-semibold text-[var(--ink)]">url</code> (필수):
                조사할 URL 또는 도메인 (예: <code className="font-mono-code">huny.dev</code>,{" "}
                <code className="font-mono-code">https://cloudflare.com</code>)
              </li>
              <li>
                • <code className="font-mono-code font-semibold text-[var(--ink)]">fresh=1</code>{" "}
                (선택): 45초 엣지 캐시를 우회하고 실시간 재수집 강제 실행
              </li>
              <li>
                • SSRF 보호 정책에 따라 사설 IP(<code className="font-mono-code">127.0.0.1</code>,{" "}
                <code className="font-mono-code">10.0.0.0/8</code>,{" "}
                <code className="font-mono-code">169.254.169.254</code> 등) 및 내부 도메인은 자동
                차단됩니다.
              </li>
            </ul>
          </div>

          {[
            { key: "curl", label: "cURL (GET)", code: curlSnippet },
            { key: "post", label: "cURL (POST · 캐시 우회)", code: postSnippet },
            { key: "js", label: "JavaScript / TypeScript (fetch)", code: jsSnippet }
          ].map((b) => (
            <div key={b.key}>
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-xs font-bold text-[var(--ink-muted)]">{b.label}</span>
                <button
                  type="button"
                  onClick={() => copy(b.key, b.code)}
                  className="flex cursor-pointer items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-soft)] px-2 py-1 text-xs font-semibold"
                >
                  {copiedKey === b.key ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-500" /> 복사됨
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" /> 복사
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-xl bg-[var(--bg-code)] p-3.5 font-mono-code text-xs leading-relaxed text-slate-100">
                {b.code}
              </pre>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
