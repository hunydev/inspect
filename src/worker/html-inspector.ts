import { parse as parseTld } from "tldts";
import type { InspectionReport } from "../shared/types";
import { isBlockedHostname } from "./ssrf";

export interface RawHtmlSignals {
  rawSample: string;
  cssSample: string;
  inlineStyleSample: string;
  htmlAttributes: Record<string, string>;
  bodyClasses: string[];
  rootElementIds: string[];
  dataAttributeNames: string[];
  inlineScriptSample: string;
  responsiveMetrics: {
    pictureElementsCount: number;
    responsiveImagesCount: number;
    lazyImagesCount: number;
    textInputsTotal: number;
    mobileFriendlyInputsCount: number;
    legacyPluginsCount: number;
  };
}

function resolveRelativeUrl(baseUrl: string, candidate: string | null): string | null {
  if (!candidate) return null;
  const trimmed = candidate.trim();
  if (!trimmed) return null;
  try {
    return new URL(trimmed, baseUrl).toString();
  } catch {
    return trimmed;
  }
}

export async function analyzeHtmlAndWellKnown(params: {
  finalUrl: string;
  contentType: string | null;
  bodyBytes: Uint8Array;
  selfHost?: string;
  assetsFetcher?: Fetcher;
}): Promise<{
  page: InspectionReport["page"];
  clientSideRedirects: InspectionReport["http"]["clientSideRedirects"];
  rawSignals: RawHtmlSignals;
}> {
  const { finalUrl, contentType, bodyBytes, selfHost, assetsFetcher } = params;
  const selfFetchCtx: SelfFetchCtx = { selfHost, assetsFetcher };
  const parsedBase = new URL(finalUrl);
  const origin = parsedBase.origin;
  const baseDomain =
    parseTld(parsedBase.hostname, { allowPrivateDomains: true }).domain ||
    parsedBase.hostname.toLowerCase();

  const text = new TextDecoder("utf-8", { fatal: false }).decode(bodyBytes);
  const headSample = text.slice(0, 4096).trimStart();
  const isHtml =
    /text\/html|application\/xhtml\+xml/i.test(contentType || "") ||
    /^<!doctype\s+html|^<html[\s>]/i.test(headSample);

  const rawSignals: RawHtmlSignals = {
    rawSample: text.slice(0, 200_000),
    cssSample: "",
    inlineStyleSample: "",
    htmlAttributes: {},
    bodyClasses: [],
    rootElementIds: [],
    dataAttributeNames: [],
    inlineScriptSample: "",
    responsiveMetrics: {
      pictureElementsCount: 0,
      responsiveImagesCount: 0,
      lazyImagesCount: 0,
      textInputsTotal: 0,
      mobileFriendlyInputsCount: 0,
      legacyPluginsCount: 0
    }
  };

  const clientSideRedirects: InspectionReport["http"]["clientSideRedirects"] = [];

  if (!isHtml || bodyBytes.byteLength === 0) {
    const wellKnown = await probeWellKnownFiles(origin, selfFetchCtx);
    return {
      clientSideRedirects,
      rawSignals,
      page: {
        isHtml: false,
        doctype: false,
        htmlLang: null,
        htmlDir: null,
        title: null,
        titleLength: 0,
        description: null,
        descriptionLength: 0,
        canonical: null,
        canonicalMatchesFinal: null,
        robotsMeta: null,
        viewport: null,
        themeColor: null,
        generator: null,
        author: null,
        keywords: null,
        charset: null,
        og: {
          title: null,
          description: null,
          image: null,
          imageResolved: null,
          imageMeta: null,
          url: null,
          type: null,
          siteName: null,
          locale: null,
          raw: []
        },
        twitter: {
          card: null,
          title: null,
          description: null,
          image: null,
          imageResolved: null,
          site: null,
          creator: null,
          raw: []
        },
        icons: [],
        alternates: [],
        resourceHints: [],
        allMeta: [],
        jsonLd: [],
        headings: {
          counts: { h1: 0, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0 },
          items: []
        },
        links: {
          total: 0,
          internal: 0,
          external: 0,
          mailto: 0,
          tel: 0,
          nofollow: 0,
          insecureHttp: 0,
          topExternalDomains: [],
          samples: []
        },
        assets: {
          scriptsTotal: 0,
          externalScripts: 0,
          inlineScripts: 0,
          scriptDomains: [],
          scriptUrls: [],
          stylesheetsTotal: 0,
          stylesheetUrls: [],
          imagesTotal: 0,
          imagesMissingAlt: 0,
          iframesTotal: 0,
          iframeUrls: []
        },
        forms: {
          total: 0,
          passwordInputs: 0,
          externalActionForms: 0,
          insecureActionForms: 0,
          suspiciousExfilEndpoints: [],
          items: []
        },
        manifest: null,
        wellKnown
      }
    };
  }

  const doctype = /<!doctype\s+html/i.test(headSample);
  let htmlLang: string | null = null;
  let htmlDir: string | null = null;
  let titleBuf = "";
  let inTitle = false;

  const allMeta: InspectionReport["page"]["allMeta"] = [];
  const ogRaw: { property: string; content: string }[] = [];
  const twitterRaw: { name: string; content: string }[] = [];
  const icons: InspectionReport["page"]["icons"] = [];
  const alternates: InspectionReport["page"]["alternates"] = [];
  const resourceHints: InspectionReport["page"]["resourceHints"] = [];
  let canonical: string | null = null;
  let manifestHref: string | null = null;

  const headingCounts: Record<"h1" | "h2" | "h3" | "h4" | "h5" | "h6", number> = {
    h1: 0,
    h2: 0,
    h3: 0,
    h4: 0,
    h5: 0,
    h6: 0
  };
  const headingItems: { level: number; text: string }[] = [];
  let activeHeading: { level: number; buf: string } | null = null;

  let linksTotal = 0;
  let linksInternal = 0;
  let linksExternal = 0;
  let linksMailto = 0;
  let linksTel = 0;
  let linksNofollow = 0;
  let linksInsecureHttp = 0;
  const extDomainCounts = new Map<string, number>();
  const linkSamples: InspectionReport["page"]["links"]["samples"] = [];
  let activeAnchor: { href: string; external: boolean; rel: string | null; buf: string } | null = null;

  let scriptsTotal = 0;
  let externalScripts = 0;
  let inlineScripts = 0;
  const scriptDomainsMap = new Map<string, number>();
  const scriptUrls: string[] = [];
  const jsonLdBuffers: string[] = [];
  let activeJsonLdBuf: string | null = null;
  const inlineScriptChunks: string[] = [];
  let activeInlineScriptBuf: string | null = null;

  let stylesheetsTotal = 0;
  const stylesheetUrls: string[] = [];

  let imagesTotal = 0;
  let imagesMissingAlt = 0;
  let pictureElementsCount = 0;
  let responsiveImagesCount = 0;
  let lazyImagesCount = 0;
  let textInputsTotal = 0;
  let mobileFriendlyInputsCount = 0;
  let legacyPluginsCount = 0;
  const inlineStyleChunks: string[] = [];
  let activeInlineStyleBuf: string | null = null;

  let iframesTotal = 0;
  const iframeUrls: string[] = [];

  const formItems: InspectionReport["page"]["forms"]["items"] = [];
  let currentFormIndex = -1;
  let totalPasswordInputs = 0;

  const dataAttrSet = new Set<string>();
  const rootIdSet = new Set<string>();

  const collectDataAttrs = (el: Element) => {
    for (const [attrName] of el.attributes) {
      if (attrName.startsWith("data-") && dataAttrSet.size < 60) {
        dataAttrSet.add(attrName.toLowerCase());
      }
    }
  };

  const rewriter = new HTMLRewriter()
    .on("html", {
      element(el) {
        htmlLang = el.getAttribute("lang")?.trim() || null;
        htmlDir = el.getAttribute("dir")?.trim() || null;
        for (const [k, v] of el.attributes) {
          rawSignals.htmlAttributes[k.toLowerCase()] = v;
        }
        collectDataAttrs(el);
      }
    })
    .on("body", {
      element(el) {
        const cls = el.getAttribute("class") || "";
        rawSignals.bodyClasses = cls.split(/\s+/).filter(Boolean).slice(0, 40);
        collectDataAttrs(el);
      }
    })
    .on("div[id], main[id]", {
      element(el) {
        const id = el.getAttribute("id")?.trim();
        if (id && rootIdSet.size < 30) {
          rootIdSet.add(id);
        }
        collectDataAttrs(el);
      }
    })
    .on("title", {
      element() {
        if (!titleBuf) inTitle = true;
      },
      text(chunk) {
        if (inTitle && titleBuf.length < 600) {
          titleBuf += chunk.text;
        }
        if (chunk.lastInTextNode) {
          inTitle = false;
        }
      }
    })
    .on("meta", {
      element(el) {
        const charset = el.getAttribute("charset");
        const name = el.getAttribute("name");
        const property = el.getAttribute("property");
        const httpEquiv = el.getAttribute("http-equiv");
        const itemprop = el.getAttribute("itemprop");
        const content = el.getAttribute("content") ?? "";

        if (charset) {
          allMeta.push({ key: "charset", attrType: "charset", content: charset });
        }
        if (property) {
          allMeta.push({ key: property, attrType: "property", content });
          if (property.toLowerCase().startsWith("og:") || property.toLowerCase().startsWith("article:")) {
            ogRaw.push({ property: property.toLowerCase(), content });
          }
          if (property.toLowerCase().startsWith("twitter:")) {
            twitterRaw.push({ name: property.toLowerCase(), content });
          }
        }
        if (name) {
          if (!property || property !== name) {
            allMeta.push({ key: name, attrType: "name", content });
          }
          if (name.toLowerCase().startsWith("twitter:")) {
            twitterRaw.push({ name: name.toLowerCase(), content });
          }
        }
        if (httpEquiv) {
          allMeta.push({ key: httpEquiv, attrType: "http-equiv", content });
          if (httpEquiv.toLowerCase() === "refresh" && content) {
            const m = content.match(/url\s*=\s*['"]?([^'";\s]+)['"]?/i);
            if (m?.[1]) {
              const resolved = resolveRelativeUrl(finalUrl, m[1]) || m[1];
              clientSideRedirects.push({
                type: "meta_refresh",
                target: resolved,
                raw: content.slice(0, 200)
              });
            }
          }
        }
        if (itemprop && !name && !property) {
          allMeta.push({ key: itemprop, attrType: "itemprop", content });
        }
      }
    })
    .on("link", {
      element(el) {
        const relRaw = (el.getAttribute("rel") || "").trim().toLowerCase();
        const hrefRaw = el.getAttribute("href");
        const resolved = resolveRelativeUrl(finalUrl, hrefRaw);
        if (!relRaw || !resolved) return;

        const relTokens = relRaw.split(/\s+/);
        if (relTokens.includes("canonical") && !canonical) {
          canonical = resolved;
        }
        if (relTokens.includes("manifest") && !manifestHref) {
          manifestHref = resolved;
        }
        if (
          relTokens.includes("icon") ||
          relTokens.includes("apple-touch-icon") ||
          relTokens.includes("apple-touch-icon-precomposed") ||
          relTokens.includes("mask-icon")
        ) {
          if (icons.length < 12) {
            icons.push({
              rel: relRaw,
              href: resolved,
              sizes: el.getAttribute("sizes"),
              type: el.getAttribute("type")
            });
          }
        }
        if (relTokens.includes("stylesheet")) {
          stylesheetsTotal++;
          if (stylesheetUrls.length < 30) {
            stylesheetUrls.push(resolved);
          }
        }
        if (relTokens.includes("alternate")) {
          if (alternates.length < 25) {
            alternates.push({
              hreflang: el.getAttribute("hreflang"),
              type: el.getAttribute("type"),
              title: el.getAttribute("title"),
              href: resolved
            });
          }
        }
        if (
          relTokens.includes("preconnect") ||
          relTokens.includes("dns-prefetch") ||
          relTokens.includes("preload") ||
          relTokens.includes("modulepreload")
        ) {
          if (resourceHints.length < 30) {
            resourceHints.push({ rel: relRaw, href: resolved });
          }
        }
      }
    })
    .on("h1, h2, h3, h4, h5, h6", {
      element(el) {
        const tag = el.tagName.toLowerCase() as "h1" | "h2" | "h3" | "h4" | "h5" | "h6";
        if (tag in headingCounts) {
          headingCounts[tag]++;
          const level = Number(tag.slice(1));
          if (headingItems.length < 40) {
            activeHeading = { level, buf: "" };
            el.onEndTag(() => {
              if (activeHeading) {
                const cleaned = activeHeading.buf.replace(/\s+/g, " ").trim();
                if (cleaned) {
                  headingItems.push({ level: activeHeading.level, text: cleaned.slice(0, 160) });
                }
                activeHeading = null;
              }
            });
          }
        }
      },
      text(chunk) {
        if (activeHeading && activeHeading.buf.length < 200) {
          activeHeading.buf += chunk.text;
        }
      }
    })
    .on("a[href]", {
      element(el) {
        const rawHref = (el.getAttribute("href") || "").trim();
        if (!rawHref || rawHref.startsWith("#") || rawHref.toLowerCase().startsWith("javascript:")) {
          return;
        }
        linksTotal++;
        const rel = el.getAttribute("rel");
        if (rel && /\bnofollow\b/i.test(rel)) {
          linksNofollow++;
        }
        if (rawHref.toLowerCase().startsWith("mailto:")) {
          linksMailto++;
          return;
        }
        if (rawHref.toLowerCase().startsWith("tel:")) {
          linksTel++;
          return;
        }
        const resolved = resolveRelativeUrl(finalUrl, rawHref);
        if (!resolved) return;

        let external = false;
        try {
          const u = new URL(resolved);
          if (u.protocol === "http:") linksInsecureHttp++;
          const linkApex =
            parseTld(u.hostname, { allowPrivateDomains: true }).domain || u.hostname.toLowerCase();
          if (linkApex !== baseDomain) {
            external = true;
            linksExternal++;
            extDomainCounts.set(u.hostname.toLowerCase(), (extDomainCounts.get(u.hostname.toLowerCase()) || 0) + 1);
          } else {
            linksInternal++;
          }
        } catch {
          linksInternal++;
        }

        if (linkSamples.length < 30) {
          activeAnchor = { href: resolved, external, rel, buf: "" };
          el.onEndTag(() => {
            if (activeAnchor) {
              linkSamples.push({
                href: activeAnchor.href,
                text: activeAnchor.buf.replace(/\s+/g, " ").trim().slice(0, 100) || "(텍스트 없음)",
                external: activeAnchor.external,
                rel: activeAnchor.rel
              });
              activeAnchor = null;
            }
          });
        }
      },
      text(chunk) {
        if (activeAnchor && activeAnchor.buf.length < 140) {
          activeAnchor.buf += chunk.text;
        }
      }
    })
    .on("script", {
      element(el) {
        scriptsTotal++;
        const type = (el.getAttribute("type") || "").trim().toLowerCase();
        const src = el.getAttribute("src");
        if (type === "application/ld+json") {
          activeJsonLdBuf = "";
          el.onEndTag(() => {
            if (activeJsonLdBuf && activeJsonLdBuf.trim() && jsonLdBuffers.length < 12) {
              jsonLdBuffers.push(activeJsonLdBuf.trim());
            }
            activeJsonLdBuf = null;
          });
          return;
        }
        if (src) {
          externalScripts++;
          const resolved = resolveRelativeUrl(finalUrl, src);
          if (resolved) {
            if (scriptUrls.length < 50) scriptUrls.push(resolved);
            try {
              const host = new URL(resolved).hostname.toLowerCase();
              scriptDomainsMap.set(host, (scriptDomainsMap.get(host) || 0) + 1);
            } catch {
              // ignore
            }
          }
        } else {
          inlineScripts++;
          if (inlineScriptChunks.length < 20) {
            activeInlineScriptBuf = "";
            el.onEndTag(() => {
              if (activeInlineScriptBuf) {
                inlineScriptChunks.push(activeInlineScriptBuf.slice(0, 4000));
              }
              activeInlineScriptBuf = null;
            });
          }
        }
      },
      text(chunk) {
        if (activeJsonLdBuf !== null && activeJsonLdBuf.length < 60_000) {
          activeJsonLdBuf += chunk.text;
        }
        if (activeInlineScriptBuf !== null && activeInlineScriptBuf.length < 4000) {
          activeInlineScriptBuf += chunk.text;
        }
      }
    })
    .on("style", {
      element(el) {
        if (inlineStyleChunks.length < 25) {
          activeInlineStyleBuf = "";
          el.onEndTag(() => {
            if (activeInlineStyleBuf) {
              inlineStyleChunks.push(activeInlineStyleBuf.slice(0, 20_000));
            }
            activeInlineStyleBuf = null;
          });
        }
      },
      text(chunk) {
        if (activeInlineStyleBuf !== null && activeInlineStyleBuf.length < 20_000) {
          activeInlineStyleBuf += chunk.text;
        }
      }
    })
    .on("picture", {
      element() {
        pictureElementsCount++;
      }
    })
    .on("source[srcset]", {
      element() {
        responsiveImagesCount++;
      }
    })
    .on("frameset, applet, embed, object", {
      element(el) {
        const tag = el.tagName.toLowerCase();
        const type = (el.getAttribute("type") || "").toLowerCase();
        if (tag === "frameset" || tag === "applet" || type.includes("shockwave-flash") || type.includes("java")) {
          legacyPluginsCount++;
        }
      }
    })
    .on("img", {
      element(el) {
        imagesTotal++;
        const alt = el.getAttribute("alt");
        if (alt === null) {
          imagesMissingAlt++;
        }
        if (el.getAttribute("srcset") || el.getAttribute("sizes")) {
          responsiveImagesCount++;
        }
        const loading = (el.getAttribute("loading") || "").toLowerCase();
        const decoding = (el.getAttribute("decoding") || "").toLowerCase();
        if (loading === "lazy" || decoding === "async") {
          lazyImagesCount++;
        }
      }
    })
    .on("iframe", {
      element(el) {
        iframesTotal++;
        const src = resolveRelativeUrl(finalUrl, el.getAttribute("src"));
        if (src && iframeUrls.length < 20) {
          iframeUrls.push(src);
        }
      }
    })
    .on("form", {
      element(el) {
        const method = (el.getAttribute("method") || "GET").toUpperCase();
        const rawAction = el.getAttribute("action");
        const resolvedAction = rawAction ? resolveRelativeUrl(finalUrl, rawAction) : finalUrl;
        let actionHost: string | null = null;
        let isExternal = false;
        if (resolvedAction) {
          try {
            const u = new URL(resolvedAction);
            actionHost = u.hostname.toLowerCase();
            const formApex =
              parseTld(actionHost, { allowPrivateDomains: true }).domain || actionHost;
            isExternal = formApex !== baseDomain;
          } catch {
            // ignore
          }
        }
        formItems.push({
          method,
          action: resolvedAction,
          actionHost,
          isExternal,
          hasPassword: false,
          inputTypes: []
        });
        currentFormIndex = formItems.length - 1;
        el.onEndTag(() => {
          currentFormIndex = -1;
        });
      }
    })
    .on("input", {
      element(el) {
        const t = (el.getAttribute("type") || "text").toLowerCase();
        if (t === "password") {
          totalPasswordInputs++;
        }
        if (
          !["hidden", "submit", "button", "checkbox", "radio", "file", "reset", "image", "range", "color"].includes(
            t
          )
        ) {
          textInputsTotal++;
          if (
            ["tel", "email", "url", "number", "search", "date", "datetime-local", "month", "time"].includes(t) ||
            Boolean(el.getAttribute("inputmode")) ||
            Boolean(el.getAttribute("autocomplete"))
          ) {
            mobileFriendlyInputsCount++;
          }
        }
        if (currentFormIndex >= 0 && formItems[currentFormIndex]) {
          const f = formItems[currentFormIndex];
          if (t === "password") f.hasPassword = true;
          if (f.inputTypes.length < 20 && !f.inputTypes.includes(t)) {
            f.inputTypes.push(t);
          }
        }
      }
    });

  // Consume transformed stream
  const transformed = rewriter.transform(new Response(bodyBytes));
  await transformed.arrayBuffer();

  rawSignals.rootElementIds = [...rootIdSet];
  rawSignals.dataAttributeNames = [...dataAttrSet];
  rawSignals.inlineScriptSample = inlineScriptChunks.join("\n").slice(0, 40_000);
  rawSignals.inlineStyleSample = inlineStyleChunks.join("\n").slice(0, 64_000);
  rawSignals.responsiveMetrics = {
    pictureElementsCount,
    responsiveImagesCount,
    lazyImagesCount,
    textInputsTotal,
    mobileFriendlyInputsCount,
    legacyPluginsCount
  };

  // Detect JS client-side location redirects & suspicious exfiltration endpoints in inline scripts
  const suspiciousExfilSet = new Set<string>();
  const inlineCombined = rawSignals.inlineScriptSample;
  if (inlineCombined) {
    const jsRedirectMatch = inlineCombined.match(
      /(?:window\.|document\.)?location(?:\.href|\.replace|\.assign)?\s*(?:=\s*|\(\s*)['"](https?:\/\/[^'"]{4,300})['"]/i
    );
    if (jsRedirectMatch?.[1]) {
      clientSideRedirects.push({
        type: "js_location",
        target: jsRedirectMatch[1],
        raw: jsRedirectMatch[0].slice(0, 180)
      });
    }

    const tgMatches = inlineCombined.match(/https:\/\/api\.telegram\.org\/bot[0-9A-Za-z:_-]+/gi) || [];
    if (tgMatches.length > 0) {
      suspiciousExfilSet.add("Telegram Bot API (api.telegram.org/bot...)");
    }

    const discordMatches =
      inlineCombined.match(/https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[0-9]+/gi) || [];
    if (discordMatches.length > 0) {
      suspiciousExfilSet.add("Discord Webhook (discord.com/api/webhooks/...)");
    }
  }

  // Helper to lookup meta values case-insensitively
  const findMeta = (keys: string[]): string | null => {
    const lowerKeys = new Set(keys.map((k) => k.toLowerCase()));
    const hit = allMeta.find((m) => lowerKeys.has(m.key.toLowerCase()) && m.content.trim());
    return hit ? hit.content.trim() : null;
  };

  const title = titleBuf.replace(/\s+/g, " ").trim() || null;
  const description = findMeta(["description"]);
  const charsetMeta =
    findMeta(["charset"]) ||
    (() => {
      const ct = findMeta(["content-type"]) || contentType || "";
      const m = ct.match(/charset=([A-Za-z0-9._-]+)/i);
      return m?.[1] || null;
    })();

  const ogImageRaw = ogRaw.find((x) => x.property === "og:image" || x.property === "og:image:url")?.content || null;
  const ogImageResolved = resolveRelativeUrl(finalUrl, ogImageRaw);
  const twitterImageRaw =
    twitterRaw.find((x) => x.name === "twitter:image" || x.name === "twitter:image:src")?.content || null;
  const twitterImageResolved = resolveRelativeUrl(finalUrl, twitterImageRaw);

  // Parse JSON-LD blocks
  const jsonLd: InspectionReport["page"]["jsonLd"] = jsonLdBuffers.map((buf) => {
    try {
      const parsed = JSON.parse(buf) as Record<string, unknown> | Record<string, unknown>[];
      const extractType = (obj: unknown): string => {
        if (Array.isArray(obj)) return obj.map(extractType).filter(Boolean).join(", ");
        if (obj && typeof obj === "object") {
          const rec = obj as Record<string, unknown>;
          if (Array.isArray(rec["@graph"])) {
            return (rec["@graph"] as unknown[]).map(extractType).filter(Boolean).join(", ");
          }
          const t = rec["@type"];
          if (Array.isArray(t)) return t.join(", ");
          if (typeof t === "string") return t;
        }
        return "SchemaObject";
      };
      const typeName = extractType(parsed) || "JSON-LD";
      const firstObj = Array.isArray(parsed) ? parsed[0] : parsed;
      const summary =
        (firstObj && typeof firstObj === "object" && typeof firstObj.name === "string" && firstObj.name) ||
        (firstObj && typeof firstObj === "object" && typeof firstObj.headline === "string" && firstObj.headline) ||
        typeName;
      return {
        type: typeName,
        valid: true,
        summary: String(summary).slice(0, 140),
        raw: parsed
      };
    } catch {
      return {
        type: "Invalid JSON-LD",
        valid: false,
        summary: "구문 오류 (JSON 파싱 실패)",
        raw: buf.slice(0, 500)
      };
    }
  });

  // Fallback favicon if none declared
  if (icons.length === 0) {
    icons.push({
      rel: "icon (default)",
      href: `${origin}/favicon.ico`,
      sizes: null,
      type: "image/x-icon"
    });
  }

  // Pick up to 2 non-font stylesheets (up to 96KB each) to sample CSS framework tokens & @media breakpoints
  const candidateCssUrls = stylesheetUrls
    .filter((u) => !u.includes("fonts.googleapis.com") && !u.includes("pretendard"))
    .slice(0, 2);

  // Run auxiliary probes in parallel: well-known files, manifest.json, og:image HEAD check, and CSS samples
  const [wellKnown, manifest, ogImageMeta, ...cssProbes] = await Promise.all([
    probeWellKnownFiles(origin, selfFetchCtx),
    probeManifest(manifestHref, selfFetchCtx),
    probeOgImageMeta(ogImageResolved),
    ...candidateCssUrls.map((u) => fetchBoundedText(u, 98_304, 2000, selfFetchCtx))
  ]);

  rawSignals.cssSample = cssProbes
    .filter((p): p is NonNullable<typeof p> => Boolean(p?.ok && p.text))
    .map((p) => p.text!)
    .join("\n")
    .slice(0, 180_000);

  const topExternalDomains = [...extDomainCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 12)
    .map(([domain, count]) => ({ domain, count }));

  const scriptDomains = [...scriptDomainsMap.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 15)
    .map(([domain, count]) => ({ domain, count }));

  const canonicalMatchesFinal = canonical
    ? normalizeUrlForCompare(canonical) === normalizeUrlForCompare(finalUrl)
    : null;

  const externalActionForms = formItems.filter((f) => f.isExternal).length;
  const insecureActionForms = formItems.filter((f) => f.action?.startsWith("http://")).length;

  return {
    clientSideRedirects,
    rawSignals,
    page: {
      isHtml: true,
      doctype,
      htmlLang,
      htmlDir,
      title,
      titleLength: title ? title.length : 0,
      description,
      descriptionLength: description ? description.length : 0,
      canonical,
      canonicalMatchesFinal,
      robotsMeta: findMeta(["robots", "googlebot"]),
      viewport: findMeta(["viewport"]),
      themeColor: findMeta(["theme-color"]),
      generator: findMeta(["generator"]),
      author: findMeta(["author"]),
      keywords: findMeta(["keywords"]),
      charset: charsetMeta,
      og: {
        title: ogRaw.find((x) => x.property === "og:title")?.content || null,
        description: ogRaw.find((x) => x.property === "og:description")?.content || null,
        image: ogImageRaw,
        imageResolved: ogImageResolved,
        imageMeta: ogImageMeta,
        url: ogRaw.find((x) => x.property === "og:url")?.content || null,
        type: ogRaw.find((x) => x.property === "og:type")?.content || null,
        siteName: ogRaw.find((x) => x.property === "og:site_name")?.content || null,
        locale: ogRaw.find((x) => x.property === "og:locale")?.content || null,
        raw: ogRaw
      },
      twitter: {
        card: twitterRaw.find((x) => x.name === "twitter:card")?.content || null,
        title: twitterRaw.find((x) => x.name === "twitter:title")?.content || null,
        description: twitterRaw.find((x) => x.name === "twitter:description")?.content || null,
        image: twitterImageRaw,
        imageResolved: twitterImageResolved,
        site: twitterRaw.find((x) => x.name === "twitter:site")?.content || null,
        creator: twitterRaw.find((x) => x.name === "twitter:creator")?.content || null,
        raw: twitterRaw
      },
      icons,
      alternates,
      resourceHints,
      allMeta,
      jsonLd,
      headings: {
        counts: headingCounts,
        items: headingItems
      },
      links: {
        total: linksTotal,
        internal: linksInternal,
        external: linksExternal,
        mailto: linksMailto,
        tel: linksTel,
        nofollow: linksNofollow,
        insecureHttp: linksInsecureHttp,
        topExternalDomains,
        samples: linkSamples
      },
      assets: {
        scriptsTotal,
        externalScripts,
        inlineScripts,
        scriptDomains,
        scriptUrls,
        stylesheetsTotal,
        stylesheetUrls,
        imagesTotal,
        imagesMissingAlt,
        iframesTotal,
        iframeUrls
      },
      forms: {
        total: formItems.length,
        passwordInputs: totalPasswordInputs,
        externalActionForms,
        insecureActionForms,
        suspiciousExfilEndpoints: [...suspiciousExfilSet],
        items: formItems.slice(0, 15)
      },
      manifest,
      wellKnown
    }
  };
}

function normalizeUrlForCompare(u: string): string {
  try {
    const parsed = new URL(u);
    return `${parsed.origin.toLowerCase()}${parsed.pathname.replace(/\/$/, "")}${parsed.search}`;
  } catch {
    return u.replace(/\/$/, "");
  }
}

interface SelfFetchCtx {
  selfHost?: string;
  assetsFetcher?: Fetcher;
}

async function fetchBoundedText(
  url: string,
  maxBytes = 24_576,
  timeoutMs = 2400,
  selfCtx?: SelfFetchCtx
): Promise<{ ok: boolean; status: number | null; contentType: string | null; text: string | null }> {
  try {
    const parsed = new URL(url);
    if (isBlockedHostname(parsed.hostname)) {
      return { ok: false, status: null, contentType: null, text: null };
    }
    let res: Response;
    const isSelf =
      Boolean(selfCtx?.selfHost && selfCtx?.assetsFetcher) &&
      parsed.hostname.toLowerCase() === selfCtx?.selfHost?.toLowerCase();
    try {
      res = await fetch(url, {
        headers: { "User-Agent": "inspect.huny.dev/1.0" },
        redirect: "follow",
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (isSelf && res.status >= 520 && selfCtx?.assetsFetcher) {
        res = await selfCtx.assetsFetcher.fetch(new Request(url, { method: "GET" }));
      }
    } catch (e) {
      if (isSelf && selfCtx?.assetsFetcher) {
        res = await selfCtx.assetsFetcher.fetch(new Request(url, { method: "GET" }));
      } else {
        throw e;
      }
    }
    const ct = res.headers.get("content-type");
    if (!res.ok || !res.body) {
      return { ok: false, status: res.status, contentType: ct, text: null };
    }
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (total < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        const slice = total + value.byteLength > maxBytes ? value.subarray(0, maxBytes - total) : value;
        chunks.push(slice);
        total += slice.byteLength;
        if (total >= maxBytes) break;
      }
    } finally {
      await reader.cancel().catch(() => undefined);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return {
      ok: true,
      status: res.status,
      contentType: ct,
      text: new TextDecoder("utf-8", { fatal: false }).decode(merged)
    };
  } catch {
    return { ok: false, status: null, contentType: null, text: null };
  }
}

const KNOWN_AI_BOTS = [
  "GPTBot",
  "OAI-SearchBot",
  "ChatGPT-User",
  "ClaudeBot",
  "anthropic-ai",
  "Google-Extended",
  "PerplexityBot",
  "CCBot",
  "Applebot-Extended",
  "Bytespider"
];

async function probeWellKnownFiles(
  origin: string,
  selfCtx?: SelfFetchCtx
): Promise<InspectionReport["page"]["wellKnown"]> {
  const [robotsRes, secRes, llmsRes, sitemapRes] = await Promise.all([
    fetchBoundedText(`${origin}/robots.txt`, 32_768, 2200, selfCtx),
    fetchBoundedText(`${origin}/.well-known/security.txt`, 16_384, 2200, selfCtx),
    fetchBoundedText(`${origin}/llms.txt`, 16_384, 2200, selfCtx),
    fetchBoundedText(`${origin}/sitemap.xml`, 4096, 2200, selfCtx)
  ]);

  // Verify robots.txt isn't an SPA HTML fallback
  const robotsValid =
    robotsRes.ok &&
    Boolean(robotsRes.text) &&
    !/^\s*<!doctype\s+html|^\s*<html/i.test(robotsRes.text || "");

  const sitemapUrls: string[] = [];
  const aiBotsBlocked = new Set<string>();
  const aiBotsAllowed = new Set<string>();

  if (robotsValid && robotsRes.text) {
    let currentAgents: string[] = [];
    for (const rawLine of robotsRes.text.split(/\r?\n/)) {
      const line = rawLine.split("#")[0].trim();
      if (!line) {
        currentAgents = [];
        continue;
      }
      const idx = line.indexOf(":");
      if (idx < 0) continue;
      const directive = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (directive === "sitemap" && val && sitemapUrls.length < 10) {
        sitemapUrls.push(val);
      } else if (directive === "user-agent") {
        currentAgents.push(val);
      } else if (directive === "disallow" && val === "/") {
        for (const ua of currentAgents) {
          const matched = KNOWN_AI_BOTS.find((b) => b.toLowerCase() === ua.toLowerCase());
          if (matched) aiBotsBlocked.add(matched);
        }
      } else if (directive === "allow" && (val === "/" || val === "")) {
        for (const ua of currentAgents) {
          const matched = KNOWN_AI_BOTS.find((b) => b.toLowerCase() === ua.toLowerCase());
          if (matched) aiBotsAllowed.add(matched);
        }
      }
    }
  }

  // security.txt check
  const secValid =
    secRes.ok &&
    Boolean(secRes.text) &&
    /contact:/i.test(secRes.text || "") &&
    !/^\s*<!doctype\s+html/i.test(secRes.text || "");
  const contacts: string[] = [];
  let secExpires: string | null = null;
  if (secValid && secRes.text) {
    for (const line of secRes.text.split(/\r?\n/)) {
      const mContact = line.match(/^Contact:\s*(.+)$/i);
      if (mContact?.[1] && contacts.length < 6) contacts.push(mContact[1].trim());
      const mExp = line.match(/^Expires:\s*(.+)$/i);
      if (mExp?.[1]) secExpires = mExp[1].trim();
    }
  }

  // llms.txt check
  const llmsValid =
    llmsRes.ok &&
    Boolean(llmsRes.text) &&
    !/^\s*<!doctype\s+html|^\s*<html/i.test(llmsRes.text || "") &&
    /text\/plain|text\/markdown/i.test(llmsRes.contentType || "text/plain");

  // sitemap.xml check
  const defaultSitemapUrl = sitemapUrls[0] || `${origin}/sitemap.xml`;
  const sitemapValid =
    sitemapUrls.length > 0 ||
    (sitemapRes.ok && /<(?:urlset|sitemapindex)\b/i.test(sitemapRes.text || ""));

  return {
    robotsTxt: {
      found: robotsValid,
      status: robotsRes.status,
      sitemapUrls,
      aiBotsBlocked: [...aiBotsBlocked],
      aiBotsAllowed: [...aiBotsAllowed],
      preview: robotsValid && robotsRes.text ? robotsRes.text.slice(0, 1200) : null
    },
    securityTxt: {
      found: secValid,
      status: secRes.status,
      contact: contacts,
      expires: secExpires,
      preview: secValid && secRes.text ? secRes.text.slice(0, 1000) : null
    },
    llmsTxt: {
      found: llmsValid,
      status: llmsRes.status,
      preview: llmsValid && llmsRes.text ? llmsRes.text.slice(0, 1200) : null
    },
    sitemapXml: {
      found: sitemapValid,
      status: sitemapRes.status,
      url: defaultSitemapUrl
    }
  };
}

async function probeManifest(
  manifestUrl: string | null,
  selfCtx?: SelfFetchCtx
): Promise<InspectionReport["page"]["manifest"]> {
  if (!manifestUrl) return null;
  const res = await fetchBoundedText(manifestUrl, 32_768, 2200, selfCtx);
  if (!res.ok || !res.text) {
    return {
      url: manifestUrl,
      found: false,
      name: null,
      shortName: null,
      display: null,
      themeColor: null,
      backgroundColor: null,
      iconsCount: 0
    };
  }
  try {
    const data = JSON.parse(res.text) as Record<string, unknown>;
    return {
      url: manifestUrl,
      found: true,
      name: typeof data.name === "string" ? data.name : null,
      shortName: typeof data.short_name === "string" ? data.short_name : null,
      display: typeof data.display === "string" ? data.display : null,
      themeColor: typeof data.theme_color === "string" ? data.theme_color : null,
      backgroundColor: typeof data.background_color === "string" ? data.background_color : null,
      iconsCount: Array.isArray(data.icons) ? data.icons.length : 0
    };
  } catch {
    return {
      url: manifestUrl,
      found: false,
      name: null,
      shortName: null,
      display: null,
      themeColor: null,
      backgroundColor: null,
      iconsCount: 0
    };
  }
}

async function probeOgImageMeta(
  imageUrl: string | null
): Promise<InspectionReport["page"]["og"]["imageMeta"]> {
  if (!imageUrl) return null;
  try {
    const parsed = new URL(imageUrl);
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      isBlockedHostname(parsed.hostname)
    ) {
      return null;
    }
    const res = await fetch(imageUrl, {
      method: "HEAD",
      headers: { "User-Agent": "inspect.huny.dev/1.0" },
      redirect: "follow",
      signal: AbortSignal.timeout(2200)
    });
    const len = res.headers.get("content-length");
    return {
      status: res.status,
      contentType: res.headers.get("content-type"),
      byteLength: len && /^\d+$/.test(len) ? Number(len) : null,
      ok: res.ok
    };
  } catch {
    return {
      status: null,
      contentType: null,
      byteLength: null,
      ok: false
    };
  }
}
