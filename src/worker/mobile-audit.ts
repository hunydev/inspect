import type {
  InspectionReport,
  MobileDeliveryArchitecture,
  MobileOptimizationCheck,
  MobileOptimizationSection,
  SecurityGrade
} from "../shared/types";
import type { RawHtmlSignals } from "./html-inspector";
import { isBlockedHostname } from "./ssrf";

const MOBILE_SAFARI_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1";

export interface MobileUaProbeResult {
  tested: boolean;
  redirectsToMobileUrl: boolean;
  mobileRedirectTarget: string | null;
  varyUserAgent: boolean;
  mobileViewportMeta: string | null;
}

/**
 * Probes the target URL with an iPhone Mobile Safari User-Agent to detect:
 * 1) Mobile-specific subdomain redirects (e.g. www.naver.com -> m.naver.com)
 * 2) Dynamic serving (same URL serving a mobile <meta name="viewport"> when desktop omitted it)
 */
export async function probeMobileUserAgent(
  finalUrl: URL,
  selfHost?: string
): Promise<MobileUaProbeResult> {
  const empty: MobileUaProbeResult = {
    tested: false,
    redirectsToMobileUrl: false,
    mobileRedirectTarget: null,
    varyUserAgent: false,
    mobileViewportMeta: null
  };

  if (selfHost && finalUrl.hostname.toLowerCase() === selfHost.toLowerCase()) {
    return empty;
  }
  if (isBlockedHostname(finalUrl.hostname)) {
    return empty;
  }

  try {
    const res = await fetch(finalUrl.toString(), {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(2200),
      headers: {
        "User-Agent": MOBILE_SAFARI_UA,
        Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8",
        "Sec-CH-UA-Mobile": "?1"
      }
    });

    const vary = res.headers.get("vary") || "";
    const varyUserAgent = /user-agent|sec-ch-ua-mobile/i.test(vary);

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      await res.body?.cancel().catch(() => undefined);
      if (loc) {
        const resolved = new URL(loc, finalUrl).toString();
        const resolvedUrl = new URL(resolved);
        const differentTarget =
          resolvedUrl.hostname.toLowerCase() !== finalUrl.hostname.toLowerCase() ||
          resolvedUrl.pathname !== finalUrl.pathname;
        return {
          tested: true,
          redirectsToMobileUrl: differentTarget,
          mobileRedirectTarget: differentTarget ? resolved : null,
          varyUserAgent,
          mobileViewportMeta: null
        };
      }
    }

    // Read first 16 KB to check if Mobile UA receives a viewport meta tag dynamically
    let mobileViewportMeta: string | null = null;
    if (res.ok && res.body) {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      const cap = 16_384;
      try {
        while (total < cap) {
          const { done, value } = await reader.read();
          if (done) break;
          const slice = total + value.byteLength > cap ? value.subarray(0, cap - total) : value;
          chunks.push(slice);
          total += slice.byteLength;
        }
      } finally {
        await reader.cancel().catch(() => undefined);
      }
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      const headHtml = new TextDecoder("utf-8", { fatal: false }).decode(merged);
      const vpMatch =
        headHtml.match(/<meta[^>]+name=["']viewport["'][^>]+content=["']([^"']+)["']/i) ||
        headHtml.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']viewport["']/i);
      if (vpMatch?.[1]) {
        mobileViewportMeta = vpMatch[1].trim();
      }
    } else {
      await res.body?.cancel().catch(() => undefined);
    }

    return {
      tested: true,
      redirectsToMobileUrl: false,
      mobileRedirectTarget: null,
      varyUserAgent,
      mobileViewportMeta
    };
  } catch {
    return empty;
  }
}

function parseViewportDetails(rawViewport: string | null): MobileOptimizationSection["viewport"] {
  if (!rawViewport || !rawViewport.trim()) {
    return {
      present: false,
      raw: null,
      hasDeviceWidth: false,
      fixedWidthPx: null,
      initialScale: null,
      blocksPinchZoom: false,
      viewportFitCover: false
    };
  }

  const normalized = rawViewport.trim();
  const pairs = normalized.split(/[,;]/).map((s) => s.trim());
  const kv = new Map<string, string>();
  for (const p of pairs) {
    const eq = p.indexOf("=");
    if (eq > 0) {
      kv.set(p.slice(0, eq).trim().toLowerCase(), p.slice(eq + 1).trim().toLowerCase());
    }
  }

  const widthVal = kv.get("width") || "";
  const hasDeviceWidth = widthVal === "device-width";
  const fixedWidthPx =
    !hasDeviceWidth && /^\d+$/.test(widthVal.replace(/px$/, ""))
      ? Number(widthVal.replace(/px$/, ""))
      : null;

  const initialScale = kv.get("initial-scale") || null;
  const userScalable = kv.get("user-scalable") || "";
  const maxScaleStr = kv.get("maximum-scale") || "";
  const maxScale = maxScaleStr ? Number(maxScaleStr) : null;

  const blocksPinchZoom =
    userScalable === "no" ||
    userScalable === "0" ||
    userScalable === "false" ||
    (maxScale !== null && !Number.isNaN(maxScale) && maxScale <= 1.05);

  const viewportFitCover = kv.get("viewport-fit") === "cover";

  return {
    present: true,
    raw: normalized,
    hasDeviceWidth,
    fixedWidthPx,
    initialScale,
    blocksPinchZoom,
    viewportFitCover
  };
}

function analyzeCssResponsiveness(
  combinedCss: string,
  rawHtmlSample: string
): MobileOptimizationSection["breakpointsAndCss"] {
  const bpSet = new Set<number>();

  // Match classic (min-width: 768px), (max-width: 48rem) AND modern range (@media (width >= 48rem))
  const mqRegex =
    /(?:min-width|max-width|width)\s*(?::|>=|<=|>|<)\s*(\d+(?:\.\d+)?)\s*(px|rem|em)\b/gi;
  let match: RegExpExecArray | null;
  while ((match = mqRegex.exec(combinedCss)) !== null) {
    const num = Number(match[1]);
    const unit = match[2].toLowerCase();
    if (Number.isNaN(num) || num <= 0) continue;
    const px = Math.round(unit === "px" ? num : num * 16);
    if (px >= 280 && px <= 2560) {
      bpSet.add(px);
    }
  }

  // Also infer Tailwind / Bootstrap responsive class prefixes present in SSR/static HTML markup
  // when external CSS is hosted on a separate CDN or CSS-in-JS runtime
  if (/\b(?:sm|max-sm):[a-z0-9-]+/.test(rawHtmlSample)) bpSet.add(640);
  if (/\b(?:md|max-md|col-md-\d+):?[a-z0-9-]*/.test(rawHtmlSample)) {
    if (/\b(?:md|max-md):[a-z0-9-]+/.test(rawHtmlSample) || /\bcol-md-\d+\b/.test(rawHtmlSample)) {
      bpSet.add(768);
    }
  }
  if (/\b(?:lg|max-lg):[a-z0-9-]+/.test(rawHtmlSample) || /\bcol-lg-\d+\b/.test(rawHtmlSample)) {
    bpSet.add(1024);
  }
  if (/\b(?:xl|max-xl):[a-z0-9-]+/.test(rawHtmlSample) || /\bcol-xl-\d+\b/.test(rawHtmlSample)) {
    bpSet.add(1280);
  }

  const breakpointsPx = [...bpSet].sort((a, b) => a - b);
  const mediaQueriesDetected = breakpointsPx.length > 0 || /@media\b/i.test(combinedCss);

  const hasMobileBreakpoint = breakpointsPx.some((px) => px <= 640);
  const hasTabletBreakpoint = breakpointsPx.some((px) => px >= 641 && px <= 1100);
  const hasDesktopBreakpoint = breakpointsPx.some((px) => px > 1100);

  const touchHoverSeparated =
    /@media[^{]*\((?:hover|any-hover|pointer|any-pointer)\s*:/i.test(combinedCss);
  const orientationQueries = /@media[^{]*\(orientation\s*:/i.test(combinedCss);
  const usesDynamicViewportUnits = /\b\d+(?:\.\d+)?(?:dvh|svh|lvh|dvw)\b/i.test(combinedCss);
  const usesSafeAreaInsets = /env\(\s*safe-area-inset-/i.test(combinedCss);
  const usesFluidClamp = /\bclamp\s*\(/i.test(combinedCss);
  const usesContainerQueries = /@container\b|container-type\s*:/i.test(combinedCss);
  const usesFlexOrGrid =
    /display\s*:\s*(?:flex|inline-flex|grid|inline-grid)/i.test(combinedCss) ||
    /\b(?:flex|grid)\b/.test(rawHtmlSample);

  return {
    mediaQueriesDetected,
    breakpointsPx,
    hasMobileBreakpoint,
    hasTabletBreakpoint,
    hasDesktopBreakpoint,
    touchHoverSeparated,
    orientationQueries,
    usesDynamicViewportUnits,
    usesSafeAreaInsets,
    usesFluidClamp,
    usesContainerQueries,
    usesFlexOrGrid
  };
}

export function evaluateMobileAndTabletOptimization(params: {
  http: InspectionReport["http"];
  page: InspectionReport["page"];
  raw: RawHtmlSignals;
  mobileUaProbe: MobileUaProbeResult;
}): MobileOptimizationSection {
  const { http, page, raw, mobileUaProbe } = params;
  const combinedCss = `${raw.inlineStyleSample}\n${raw.cssSample}`;

  const viewport = parseViewportDetails(page.viewport);
  const css = analyzeCssResponsiveness(combinedCss, raw.rawSample);
  const varyHeader = http.cache.vary || "";
  const varyUserAgent =
    mobileUaProbe.varyUserAgent || /user-agent|sec-ch-ua-mobile/i.test(varyHeader);

  // Determine delivery architecture
  let architecture: MobileDeliveryArchitecture = "desktop_only";
  let architectureLabelKo = "데스크톱 고정형 (모바일·태블릿 미최적화)";

  const hasResponsiveViewport = viewport.present && (viewport.hasDeviceWidth || viewport.fixedWidthPx === null);

  if (mobileUaProbe.redirectsToMobileUrl) {
    architecture = hasResponsiveViewport ? "adaptive_hybrid" : "separate_mobile_url";
    architectureLabelKo = hasResponsiveViewport
      ? "반응형 + 모바일 전용 URL 하이브리드"
      : "모바일 전용 도메인 분기 (m.* 리다이렉트)";
  } else if (!viewport.present && mobileUaProbe.mobileViewportMeta) {
    architecture = "dynamic_serving";
    architectureLabelKo = "User-Agent 기반 동적 서빙 (Dynamic Serving)";
  } else if (hasResponsiveViewport && (css.breakpointsPx.length > 0 || css.usesFlexOrGrid)) {
    architecture = varyUserAgent ? "adaptive_hybrid" : "responsive";
    architectureLabelKo = varyUserAgent
      ? "반응형 웹 (RWD) + 기기별 적응형 서빙"
      : "반응형 웹 디자인 (Responsive Web Design)";
  } else if (hasResponsiveViewport) {
    architecture = "responsive";
    architectureLabelKo = "기본 뷰포트 반응형 웹";
  }

  const hasAppleTouchIcon = page.icons.some((i) => i.rel.includes("apple-touch-icon"));
  const hasManifest = Boolean(page.manifest?.found);
  const pwaStandalone = Boolean(
    page.manifest?.found &&
      ["standalone", "fullscreen", "minimal-ui"].includes(
        (page.manifest.display || "").toLowerCase()
      )
  );
  const hasThemeColor = Boolean(page.themeColor || page.manifest?.themeColor);
  const tapHighlightOrTouchAction =
    /touch-action\s*:\s*manipulation|-webkit-tap-highlight-color/i.test(combinedCss);

  const htmlSizeKb = Number((http.bodyBytesRead / 1024).toFixed(1));
  const compressedTransfer = Boolean(
    http.contentEncoding && /br|gzip|zstd|deflate/i.test(http.contentEncoding)
  );

  // Scoring (0 - 100) + Structured Checks + Recommendations
  let score = 0;
  const checks: MobileOptimizationCheck[] = [];
  const recommendations: MobileOptimizationSection["recommendations"] = [];

  // 1. Viewport & Delivery Architecture (32 pts)
  if (hasResponsiveViewport && viewport.hasDeviceWidth) {
    score += 26;
    checks.push({
      id: "viewport_device_width",
      category: "viewport",
      label: "모바일·태블릿 반응형 뷰포트 (width=device-width)",
      status: "pass",
      value: viewport.raw || "width=device-width",
      detail: "기기 화면 폭에 맞춰 레이아웃이 유연하게 스케일링되도록 설정되어 있습니다."
    });
  } else if (architecture === "separate_mobile_url" || architecture === "dynamic_serving") {
    score += 20;
    checks.push({
      id: "mobile_separate_delivery",
      category: "delivery",
      label: "모바일 기기 분기 서빙 감지",
      status: "pass",
      value:
        mobileUaProbe.mobileRedirectTarget ||
        mobileUaProbe.mobileViewportMeta ||
        "User-Agent 동적 서빙",
      detail:
        architecture === "separate_mobile_url"
          ? `데스크톱 HTML에는 viewport가 없으나, 모바일 접속 시 전용 페이지(${mobileUaProbe.mobileRedirectTarget})로 자동 전환됩니다. (단, 데스크톱 UA를 쓰는 최신 iPad 태블릿에서는 데스크톱 화면이 노출됩니다.)`
          : "동일 URL에서 모바일 User-Agent 접속 시 모바일 전용 뷰포트 HTML을 동적으로 내려줍니다."
    });
  } else if (viewport.present && viewport.fixedWidthPx) {
    score += 8;
    checks.push({
      id: "viewport_fixed_width",
      category: "viewport",
      label: "고정 픽셀 뷰포트 사용",
      status: "warn",
      value: viewport.raw || `width=${viewport.fixedWidthPx}`,
      detail: `고정 폭(${viewport.fixedWidthPx}px) 뷰포트가 지정되어 다양한 스마트폰·태블릿 화면 비율에서 여백이나 축소가 발생할 수 있습니다.`
    });
    recommendations.push({
      priority: "high",
      title: "고정 폭 viewport를 width=device-width로 전환",
      action: '<meta name="viewport" content="width=device-width, initial-scale=1.0"> 설정을 권장합니다.'
    });
  } else {
    checks.push({
      id: "viewport_missing",
      category: "viewport",
      label: "반응형 뷰포트(<meta name=\"viewport\">) 미설정",
      status: "fail",
      value: "미설정 (모바일 분기 리다이렉트도 없음)",
      detail: "모바일 및 태블릿 브라우저가 약 980px 가상 데스크톱 폭으로 축소 렌더링하여 글씨가 매우 작게 보입니다."
    });
    recommendations.push({
      priority: "high",
      title: "반응형 viewport 메타 태그 추가",
      action: '<head>에 <meta name="viewport" content="width=device-width, initial-scale=1.0">를 추가하세요.'
    });
  }

  // Pinch-to-Zoom accessibility (6 pts within viewport)
  if (viewport.present || mobileUaProbe.mobileViewportMeta) {
    const mobileVpParsed = mobileUaProbe.mobileViewportMeta
      ? parseViewportDetails(mobileUaProbe.mobileViewportMeta)
      : viewport;
    if (mobileVpParsed.blocksPinchZoom) {
      checks.push({
        id: "pinch_zoom_blocked",
        category: "viewport",
        label: "핀치 줌(두 손가락 화면 확대) 제한 감지",
        status: "warn",
        value: mobileVpParsed.raw || "user-scalable=no / maximum-scale=1",
        detail:
          "user-scalable=no 또는 maximum-scale=1은 모바일·태블릿 사용자의 텍스트 확대를 막아 웹 접근성(WCAG) 및 사용성을 저하시킵니다."
      });
      recommendations.push({
        priority: "medium",
        title: "모바일 화면 확대(Pinch Zoom) 허용",
        action: "viewport에서 user-scalable=no 및 maximum-scale=1 제한을 제거해 최대 5배 이상 확대를 허용하세요."
      });
    } else {
      score += 6;
      checks.push({
        id: "pinch_zoom_allowed",
        category: "viewport",
        label: "핀치 줌(화면 확대) 접근성 허용",
        status: "pass",
        value: "확대 제한 없음 (접근성 양호)",
        detail: "모바일·태블릿에서 사용자가 자유롭게 두 손가락으로 화면을 확대해 읽을 수 있습니다."
      });
    }
  }

  // 2. CSS Responsive Breakpoints — Mobile & Tablet Coverage (30 pts)
  if (css.hasMobileBreakpoint && css.hasTabletBreakpoint) {
    score += 24;
    checks.push({
      id: "breakpoints_mobile_tablet",
      category: "tablet_css",
      label: "모바일 + 태블릿(768~1024px) 다중 브레이크포인트 완비",
      status: "pass",
      value: css.breakpointsPx.map((p) => `${p}px`).join(" · "),
      detail:
        "스마트폰(≤640px), 태블릿 세로/가로(768~1024px), 데스크톱 해상도 구간이 CSS 미디어 쿼리로 세밀하게 분리되어 있습니다."
    });
  } else if (css.hasTabletBreakpoint || css.hasMobileBreakpoint) {
    score += 17;
    checks.push({
      id: "breakpoints_partial",
      category: "tablet_css",
      label: css.hasTabletBreakpoint
        ? "태블릿/데스크톱 브레이크포인트 감지"
        : "모바일 단일 브레이크포인트 위주 (태블릿 중간 구간 부족)",
      status: css.hasTabletBreakpoint ? "pass" : "warn",
      value: css.breakpointsPx.map((p) => `${p}px`).join(" · "),
      detail: css.hasTabletBreakpoint
        ? "태블릿(768~1024px) 전환 구간을 포함한 반응형 미디어 쿼리가 적용되어 있습니다."
        : "소형 모바일 기준 분기는 있으나 태블릿(768px~1024px) 중간 해상도 전용 레이아웃 분기가 부족합니다."
    });
    if (!css.hasTabletBreakpoint) {
      recommendations.push({
        priority: "low",
        title: "태블릿(768px ~ 1024px) 전용 레이아웃 브레이크포인트 보강",
        action: "iPad 및 태블릿 가로/세로 화면에서 카드 열 수와 여백이 자연스럽도록 768px(md)·1024px(lg) 구간을 추가하세요."
      });
    }
  } else if (architecture === "separate_mobile_url") {
    score += 14;
    checks.push({
      id: "breakpoints_m_domain",
      category: "tablet_css",
      label: "별도 모바일 도메인 아키텍처 (태블릿 UA 주의)",
      status: "info",
      value: mobileUaProbe.mobileRedirectTarget || "m.*",
      detail:
        "스마트폰은 모바일 전용 도메인으로 이동하지만, iPadOS(기본 데스크톱 UA 전송) 등 태블릿은 데스크톱 레이아웃을 보게 됩니다."
    });
  } else if (css.usesFlexOrGrid) {
    score += 10;
    checks.push({
      id: "css_fluid_flex_grid",
      category: "tablet_css",
      label: "Flexbox/Grid 유동 레이아웃 (명시적 @media 브레이크포인트 미감지)",
      status: "warn",
      value: "Flex/Grid 감지 · @media 폭 분기 미확인",
      detail: "유동 레이아웃은 사용 중이나 외부 CDN CSS 또는 런타임 스타일에 있어 명시적 브레이크포인트를 확인하지 못했습니다."
    });
  } else {
    checks.push({
      id: "breakpoints_none",
      category: "tablet_css",
      label: "CSS 반응형 미디어 쿼리(@media) 미감지",
      status: "fail",
      value: "브레이크포인트 없음",
      detail: "화면 크기에 따라 레이아웃을 재배치하는 @media 브레이크포인트가 감지되지 않았습니다."
    });
    recommendations.push({
      priority: "high",
      title: "모바일(≤640px) 및 태블릿(768px~1024px) CSS 미디어 쿼리 적용",
      action: "Flexbox/CSS Grid와 @media (min-width: 768px), (min-width: 1024px) 반응형 레이아웃을 구성하세요."
    });
  }

  // Modern touch/hover & dynamic viewport units bonus (6 pts)
  const modernCssFeatures: string[] = [];
  if (css.touchHoverSeparated) modernCssFeatures.push("@media(hover:hover)");
  if (css.usesDynamicViewportUnits) modernCssFeatures.push("dvh/svh 주소창 대응");
  if (css.usesSafeAreaInsets || viewport.viewportFitCover) modernCssFeatures.push("Safe-Area 노치 대응");
  if (css.usesFluidClamp) modernCssFeatures.push("clamp() 유동 크기");
  if (css.usesContainerQueries) modernCssFeatures.push("@container");
  if (tapHighlightOrTouchAction) modernCssFeatures.push("터치 딜레이 제거");

  if (modernCssFeatures.length > 0) {
    score += Math.min(6, modernCssFeatures.length * 3);
    checks.push({
      id: "modern_touch_css",
      category: "tablet_css",
      label: "터치 호버 분리 및 모던 모바일 CSS 기법",
      status: "pass",
      value: modernCssFeatures.join(" · "),
      detail: "터치 기기에서의 hover 고착 방지 또는 모바일 주소창/노치 영역에 대응하는 최신 CSS가 적용되어 있습니다."
    });
  } else {
    checks.push({
      id: "modern_touch_css",
      category: "tablet_css",
      label: "모던 터치/뷰포트 CSS (@media hover, dvh, safe-area)",
      status: "info",
      value: "기본 CSS",
      detail: "@media (hover: hover)나 100dvh, env(safe-area-inset-*) 적용 시 모바일·태블릿 완성도가 더욱 높아집니다."
    });
  }

  // 3. Responsive Images & Mobile Network Payload (20 pts)
  const imgs = page.assets.imagesTotal;
  const respImgs = raw.responsiveMetrics.responsiveImagesCount;
  const lazyImgs = raw.responsiveMetrics.lazyImagesCount;

  if (imgs === 0) {
    score += 12;
    checks.push({
      id: "responsive_images_none",
      category: "media",
      label: "초기 HTML 이미지 페이로드 경량",
      status: "pass",
      value: "초기 정적 <img> 0개 (SVG/CSS 또는 동적 렌더링)",
      detail: "초기 HTML에서 무거운 래스터 이미지 병목이 없습니다."
    });
  } else if (respImgs > 0 || lazyImgs > 0) {
    const ratio = Math.min(1, (respImgs + lazyImgs) / imgs);
    score += ratio >= 0.4 ? 12 : 8;
    checks.push({
      id: "responsive_images_active",
      category: "media",
      label: "반응형 이미지(srcset/picture) 및 지연 로딩(lazy)",
      status: "pass",
      value: `전체 ${imgs}개 중 srcset/sizes ${respImgs}개 · lazy/async ${lazyImgs}개`,
      detail: "모바일·태블릿 Retina 해상도와 셀룰러 데이터 절약을 위한 이미지 최적화가 적용되어 있습니다."
    });
  } else if (imgs >= 4) {
    score += 3;
    checks.push({
      id: "responsive_images_missing",
      category: "media",
      label: "다수의 이미지에 srcset / loading=\"lazy\" 미적용",
      status: "warn",
      value: `<img> ${imgs}개 중 srcset 0개 · lazy 0개`,
      detail: "모바일 기기에서도 데스크톱 원본 크기의 이미지를 그대로 내려받아 데이터 소모와 LCP 지연이 발생할 수 있습니다."
    });
    recommendations.push({
      priority: "medium",
      title: "반응형 이미지(srcset/sizes) 및 loading=\"lazy\" 적용",
      action: "화면 폭에 맞는 이미지 해상도를 내려주도록 srcset과 스크롤 하단 이미지 loading=\"lazy\"를 추가하세요."
    });
  } else {
    score += 9;
    checks.push({
      id: "responsive_images_small",
      category: "media",
      label: "소량의 이미지 리소스 사용",
      status: "info",
      value: `<img> ${imgs}개`,
      detail: "이미지 수가 적어 모바일 네트워크 부담이 낮습니다."
    });
  }

  // Mobile network compression & HTML weight (8 pts)
  if (compressedTransfer && htmlSizeKb <= 250) {
    score += 8;
    checks.push({
      id: "mobile_payload_budget",
      category: "media",
      label: "모바일 네트워크 전송 압축 & HTML 경량화",
      status: "pass",
      value: `${http.contentEncoding?.toUpperCase()} 압축 · HTML ${htmlSizeKb}KB`,
      detail: "모바일 셀룰러 환경에서도 빠르게 첫 화면을 파싱할 수 있는 전송 크기입니다."
    });
  } else {
    score += compressedTransfer ? 4 : 2;
    checks.push({
      id: "mobile_payload_heavy",
      category: "media",
      label: "모바일 전송 압축 / 초기 HTML 크기",
      status: "warn",
      value: `${http.contentEncoding || "비압축"} · HTML ${htmlSizeKb}KB`,
      detail: compressedTransfer
        ? `초기 HTML 크기(${htmlSizeKb}KB)가 다소 커서 저속 모바일 네트워크에서 파싱 지연이 생길 수 있습니다.`
        : "텍스트 압축(Brotli/Gzip)이 확인되지 않아 모바일 데이터 전송량이 증가할 수 있습니다."
    });
  }

  // 4. Mobile OS / Touch / PWA Integration (18 pts)
  let appPoints = 0;
  if (hasAppleTouchIcon) appPoints += 6;
  if (hasManifest) appPoints += pwaStandalone ? 7 : 5;
  if (hasThemeColor) appPoints += 5;
  score += appPoints;

  const appBadges = [
    hasAppleTouchIcon ? "apple-touch-icon" : null,
    hasManifest ? `Web Manifest${pwaStandalone ? " (PWA)" : ""}` : null,
    hasThemeColor ? `theme-color (${page.themeColor || page.manifest?.themeColor})` : null
  ].filter(Boolean);

  checks.push({
    id: "mobile_os_integration",
    category: "app_ux",
    label: "iOS/iPadOS · Android 홈 화면 아이콘 & 테마 컬러",
    status: appBadges.length >= 2 ? "pass" : appBadges.length === 1 ? "info" : "warn",
    value: appBadges.length > 0 ? appBadges.join(" · ") : "미설정",
    detail:
      appBadges.length >= 2
        ? "모바일·태블릿 홈 화면 추가 아이콘과 브라우저 상단 상태바 컬러 통합이 잘 갖춰져 있습니다."
        : "apple-touch-icon(180×180), manifest.json, <meta name=\"theme-color\">를 추가하면 모바일 앱 수준의 완성도를 제공합니다."
  });

  if (appBadges.length === 0) {
    recommendations.push({
      priority: "low",
      title: "모바일 홈 화면 아이콘(apple-touch-icon) 및 theme-color 설정",
      action: "iOS/Android 홈 화면 북마크 및 모바일 브라우저 주소창 테마 색상을 지정하세요."
    });
  }

  if (raw.responsiveMetrics.legacyPluginsCount > 0) {
    score -= 25;
    checks.push({
      id: "legacy_plugins_detected",
      category: "app_ux",
      label: "모바일 미지원 레거시 태그(frameset / Flash / Applet) 감지",
      status: "fail",
      value: `${raw.responsiveMetrics.legacyPluginsCount}개 감지`,
      detail: "iOS/Android 모바일·태블릿 브라우저에서 정상 작동하지 않는 구형 플러그인 또는 프레임셋 구조입니다."
    });
  }

  score = Math.max(0, Math.min(100, score));

  let grade: SecurityGrade = "F";
  if (score >= 90) grade = "A+";
  else if (score >= 78) grade = "A";
  else if (score >= 62) grade = "B";
  else if (score >= 45) grade = "C";
  else if (score >= 28) grade = "D";

  const mobileReady =
    architecture !== "desktop_only" &&
    !raw.responsiveMetrics.legacyPluginsCount &&
    score >= 55;

  const tabletReady =
    hasResponsiveViewport &&
    (css.hasTabletBreakpoint || css.usesFlexOrGrid) &&
    !viewport.fixedWidthPx &&
    !raw.responsiveMetrics.legacyPluginsCount;

  let summaryKo = "";
  if (architecture === "separate_mobile_url") {
    summaryKo = `스마트폰 접속 시 전용 모바일 페이지(${mobileUaProbe.mobileRedirectTarget})로 리다이렉트되어 모바일 대응은 되어 있으나, 데스크톱 UA를 전송하는 최신 iPad 등 태블릿에서는 데스크톱 화면이 표시됩니다.`;
  } else if (mobileReady && tabletReady) {
    summaryKo = `반응형 뷰포트와 ${css.breakpointsPx.length > 0 ? `${css.breakpointsPx.length}단계 브레이크포인트(${css.breakpointsPx.slice(0, 4).map((p) => `${p}px`).join("·")})` : "유동 레이아웃"}를 갖추어 스마트폰과 태블릿(세로·가로) 모두에 잘 최적화되어 있습니다.`;
  } else if (mobileReady && !tabletReady) {
    summaryKo =
      "스마트폰 모바일 화면 대응은 적용되어 있으나, 태블릿(768px~1024px) 중간 해상도 전용 브레이크포인트나 유동 레이아웃 보강이 권장됩니다.";
  } else {
    summaryKo =
      "반응형 viewport 메타 태그와 모바일 전용 도메인 분기가 모두 확인되지 않아 스마트폰·태블릿에서 데스크톱 화면이 작게 축소 노출됩니다.";
  }

  return {
    score,
    grade,
    mobileReady,
    tabletReady,
    architecture,
    architectureLabelKo,
    summaryKo,
    mobileUaProbe,
    viewport,
    breakpointsAndCss: css,
    mediaAndPerformance: {
      imagesTotal: imgs,
      responsiveImagesCount: respImgs,
      pictureElementsCount: raw.responsiveMetrics.pictureElementsCount,
      lazyImagesCount: lazyImgs,
      htmlSizeKb,
      compressedTransfer,
      legacyPluginsCount: raw.responsiveMetrics.legacyPluginsCount
    },
    touchAndApp: {
      hasAppleTouchIcon,
      hasManifest,
      pwaStandalone,
      hasThemeColor,
      textInputsTotal: raw.responsiveMetrics.textInputsTotal,
      mobileFriendlyInputsCount: raw.responsiveMetrics.mobileFriendlyInputsCount,
      tapHighlightOrTouchAction
    },
    checks,
    recommendations
  };
}
