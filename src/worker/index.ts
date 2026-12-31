import type { InspectApiResponse } from "../shared/types";
import { runFullInspection } from "./inspector";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept"
};

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return Response.json(body, {
    status,
    headers: {
      ...CORS_HEADERS,
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders
    }
  });
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const reqUrl = new URL(request.url);
    const { pathname } = reqUrl;

    if (request.method === "OPTIONS" && pathname.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (pathname === "/health") {
      return jsonResponse({
        ok: true,
        service: env.APP_NAME,
        colo: (request.cf?.colo as string | undefined) || null,
        timestamp: new Date().toISOString()
      });
    }

    if (pathname === "/api/inspect") {
      if (request.method !== "GET" && request.method !== "POST") {
        return jsonResponse({ ok: false, error: "GET 또는 POST 메서드만 허용됩니다." }, 405);
      }

      let targetParam = reqUrl.searchParams.get("url") || reqUrl.searchParams.get("q") || "";
      let forceFresh = reqUrl.searchParams.get("fresh") === "1";

      if (request.method === "POST" && !targetParam) {
        try {
          const payload = (await request.json()) as { url?: string; fresh?: boolean };
          targetParam = payload?.url || "";
          if (payload?.fresh) forceFresh = true;
        } catch {
          return jsonResponse({ ok: false, error: "잘못된 JSON 요청 본문입니다." }, 400);
        }
      }

      if (!targetParam.trim()) {
        return jsonResponse(
          { ok: false, error: "조사할 URL 파라미터(?url=https://example.com)가 필요합니다." },
          400
        );
      }

      const workerColo = (request.cf?.colo as string | undefined) || null;
      const cacheKeyUrl = new URL(reqUrl.origin + "/api/inspect");
      cacheKeyUrl.searchParams.set("url", targetParam.trim());
      const cacheKey = new Request(cacheKeyUrl.toString(), { method: "GET" });
      const edgeCache = caches.default;

      if (!forceFresh) {
        const cached = await edgeCache.match(cacheKey);
        if (cached) {
          const headers = new Headers(cached.headers);
          headers.set("X-Inspect-Cache", "HIT");
          return new Response(cached.body, { status: cached.status, headers });
        }
      }

      try {
        console.log(
          JSON.stringify({
            message: "inspect_started",
            target: targetParam.trim().slice(0, 200),
            colo: workerColo
          })
        );

        const report = await runFullInspection({
          rawInput: targetParam,
          selfHost: reqUrl.hostname,
          workerColo,
          env
        });

        console.log(
          JSON.stringify({
            message: "inspect_completed",
            hostname: report.target.hostname,
            status: report.http.status,
            trustScore: report.verdict.trustScore,
            riskLevel: report.verdict.riskLevel,
            techCount: report.techStack.items.length,
            durationMs: report.meta.durationMs
          })
        );

        const payload: InspectApiResponse = { ok: true, report };
        const response = jsonResponse(payload, 200, {
          "Cache-Control": "public, max-age=45",
          "X-Inspect-Cache": "MISS"
        });

        ctx.waitUntil(edgeCache.put(cacheKey, response.clone()));
        return response;
      } catch (err) {
        const message = err instanceof Error ? err.message : "URL 조사 중 알 수 없는 오류가 발생했습니다.";
        console.error(
          JSON.stringify({
            message: "inspect_failed",
            target: targetParam.trim().slice(0, 200),
            error: message
          })
        );
        return jsonResponse({ ok: false, error: message } satisfies InspectApiResponse, 400);
      }
    }

    if (pathname.startsWith("/api/")) {
      return jsonResponse({ ok: false, error: "존재하지 않는 API 경로입니다." }, 404);
    }

    return env.ASSETS.fetch(request);
  }
} satisfies ExportedHandler<Env>;
