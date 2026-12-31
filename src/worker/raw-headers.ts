import { connect } from "cloudflare:sockets";

export interface RawOriginHeadersResult {
  succeeded: boolean;
  headers: { name: string; value: string }[];
  headersMap: Map<string, string>;
}

/**
 * Cloudflare Workers' built-in fetch() routes outbound HTTP subrequests through Cloudflare's edge
 * cache/proxy daemon, which overwrites `Server` with `cloudflare` and injects `cf-ray`,
 * `cf-cache-status`, `nel`, and `report-to` (`cf-nel`) even for non-Cloudflare websites.
 *
 * For non-Cloudflare targets, we open a direct TLS/TCP socket via `cloudflare:sockets` and send a
 * lightweight HTTP/1.1 HEAD request to capture the true, unmodified `Server` and wire headers.
 */
export async function probeRawOriginHeaders(targetUrl: URL): Promise<RawOriginHeadersResult> {
  const empty: RawOriginHeadersResult = {
    succeeded: false,
    headers: [],
    headersMap: new Map()
  };

  const isHttps = targetUrl.protocol === "https:";
  const port = targetUrl.port ? Number(targetUrl.port) : isHttps ? 443 : 80;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    return empty;
  }

  let socket: Socket | null = null;
  try {
    socket = connect(
      { hostname: targetUrl.hostname, port },
      { secureTransport: isHttps ? "on" : "off", allowHalfOpen: false }
    );

    const pathWithQuery = `${targetUrl.pathname || "/"}${targetUrl.search || ""}`;
    const hostHeader = targetUrl.port
      ? `${targetUrl.hostname}:${targetUrl.port}`
      : targetUrl.hostname;

    const reqText =
      `HEAD ${pathWithQuery} HTTP/1.1\r\n` +
      `Host: ${hostHeader}\r\n` +
      `User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36\r\n` +
      `Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n` +
      `Accept-Language: ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7\r\n` +
      `Connection: close\r\n\r\n`;

    const ioTask = (async (): Promise<RawOriginHeadersResult> => {
      if (!socket) return empty;
      const writer = socket.writable.getWriter();
      try {
        await writer.write(new TextEncoder().encode(reqText));
      } finally {
        writer.releaseLock();
      }

      const reader = socket.readable.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      const maxBytes = 16_384;
      let headerText = "";

      try {
        while (total < maxBytes) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.byteLength;

          const merged = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            merged.set(c, off);
            off += c.byteLength;
          }
          const decoded = new TextDecoder("latin1").decode(merged);
          const endIdx = decoded.indexOf("\r\n\r\n");
          if (endIdx >= 0) {
            headerText = decoded.slice(0, endIdx);
            break;
          }
          const lfIdx = decoded.indexOf("\n\n");
          if (lfIdx >= 0) {
            headerText = decoded.slice(0, lfIdx);
            break;
          }
          headerText = decoded;
        }
      } finally {
        reader.releaseLock();
      }

      if (!headerText.startsWith("HTTP/")) {
        return empty;
      }

      const lines = headerText.split(/\r?\n/).slice(1);
      const headers: { name: string; value: string }[] = [];
      const headersMap = new Map<string, string>();

      for (const line of lines) {
        const idx = line.indexOf(":");
        if (idx <= 0) continue;
        const name = line.slice(0, idx).trim();
        const value = line.slice(idx + 1).trim();
        if (!name) continue;
        headers.push({ name, value });
        const lower = name.toLowerCase();
        if (!headersMap.has(lower)) {
          headersMap.set(lower, value);
        }
      }

      return {
        succeeded: headers.length > 0,
        headers,
        headersMap
      };
    })();

    const timeoutTask = new Promise<RawOriginHeadersResult>((resolve) => {
      setTimeout(() => resolve(empty), 1800);
    });

    return await Promise.race([ioTask, timeoutTask]);
  } catch {
    return empty;
  } finally {
    try {
      await socket?.close();
    } catch {
      // ignore close errors
    }
  }
}

/**
 * Cleans Cloudflare Worker subrequest egress proxy artifacts from `fetch()` headers
 * when the target domain is NOT actually hosted/proxied on Cloudflare, and restores
 * unmodified wire headers (such as `Server: nfront`, `Server: Vercel`) from the raw TLS probe.
 */
export function sanitizeNonCloudflareHeaders(params: {
  fetchHeadersList: { name: string; value: string }[];
  rawProbe: RawOriginHeadersResult;
}): {
  headersList: { name: string; value: string }[];
  headersMap: Map<string, string>;
} {
  const { fetchHeadersList, rawProbe } = params;
  const reportToVal =
    fetchHeadersList.find((h) => h.name.toLowerCase() === "report-to")?.value || "";
  const isCfNelInjected =
    reportToVal.includes("nel.cloudflare.com") || reportToVal.includes('"cf-nel"');

  const cleaned: { name: string; value: string }[] = [];

  for (const h of fetchHeadersList) {
    const lower = h.name.toLowerCase();

    // Always strip Cloudflare Worker fetch() subrequest proxy headers on non-Cloudflare targets
    if (
      lower === "cf-ray" ||
      lower === "cf-cache-status" ||
      lower === "cf-apo-via" ||
      lower === "cf-bgj" ||
      lower === "cf-polished"
    ) {
      continue;
    }

    if (isCfNelInjected && (lower === "nel" || lower === "report-to")) {
      continue;
    }

    // Worker fetch() overwrites origin `Server` with `cloudflare`
    if (lower === "server" && h.value.trim().toLowerCase() === "cloudflare") {
      const trueServer = rawProbe.headersMap.get("server");
      if (trueServer) {
        cleaned.push({ name: "server", value: trueServer });
      }
      continue;
    }

    cleaned.push(h);
  }

  // If fetch() had no server header left, but rawProbe captured one, add it
  const hasServer = cleaned.some((h) => h.name.toLowerCase() === "server");
  const rawServer = rawProbe.headersMap.get("server");
  if (!hasServer && rawServer) {
    cleaned.push({ name: "server", value: rawServer });
  }

  // Restore any extra origin headers that Cloudflare's fetch() proxy stripped (e.g. via, alt-svc, x-powered-by)
  for (const key of ["via", "alt-svc", "x-powered-by", "x-cache", "x-served-by"]) {
    if (!cleaned.some((h) => h.name.toLowerCase() === key) && rawProbe.headersMap.has(key)) {
      cleaned.push({ name: key, value: rawProbe.headersMap.get(key)! });
    }
  }

  const headersMap = new Map<string, string>();
  for (const h of cleaned) {
    headersMap.set(h.name.toLowerCase(), h.value);
  }

  return {
    headersList: cleaned,
    headersMap
  };
}
