import type {
  DetectedTech,
  DnsRecordItem,
  InspectionReport,
  ParsedCookie,
  TechCategory
} from "../shared/types";
import type { RawHtmlSignals } from "./html-inspector";

interface TechRule {
  id: string;
  name: string;
  category: TechCategory;
  website: string;
  descriptionKo: string;
  check: (ctx: TechCheckContext) => string[];
}

interface TechCheckContext {
  hostname: string;
  isOnCloudflare: boolean;
  geoOrg: string | null;
  headers: Map<string, string>;
  cookies: ParsedCookie[];
  cnames: DnsRecordItem[];
  page: InspectionReport["page"];
  raw: RawHtmlSignals;
}

const TECH_RULES: TechRule[] = [
  // === Frontend Frameworks ===
  {
    id: "nextjs",
    name: "Next.js",
    category: "Frontend Framework",
    website: "https://nextjs.org",
    descriptionKo: "React 기반 풀스택 웹 프레임워크 (SSR/SSG/App Router)",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.get("x-powered-by")?.toLowerCase().includes("next.js")) {
        ev.push(`Header: x-powered-by (${ctx.headers.get("x-powered-by")})`);
      }
      if (ctx.headers.has("x-nextjs-cache") || ctx.headers.has("x-nextjs-matched-path")) {
        ev.push("Header: x-nextjs-cache / matched-path");
      }
      if (ctx.raw.rootElementIds.includes("__next")) {
        ev.push("DOM: #__next 루트 컨테이너");
      }
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("/_next/static/"))) {
        ev.push("Script: /_next/static/ 번들 경로");
      }
      if (ctx.raw.inlineScriptSample.includes("self.__next_f")) {
        ev.push("RSC Payload: self.__next_f (Next.js App Router)");
      } else if (ctx.raw.rawSample.includes("__NEXT_DATA__")) {
        ev.push("Hydration: __NEXT_DATA__ (Next.js Pages Router)");
      }
      return ev;
    }
  },
  {
    id: "react",
    name: "React",
    category: "Frontend Framework",
    website: "https://react.dev",
    descriptionKo: "Meta의 컴포넌트 기반 UI 라이브러리",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.dataAttributeNames.includes("data-reactroot") || ctx.raw.dataAttributeNames.includes("data-reactid")) {
        ev.push("DOM: data-reactroot 속성");
      }
      if (
        ctx.page.assets.scriptUrls.some((u) => /react(?:\.production\.min|\.development|-dom)/i.test(u))
      ) {
        ev.push("Script: React 런타임 번들");
      }
      if (
        ctx.raw.rootElementIds.includes("__next") ||
        ctx.raw.inlineScriptSample.includes("self.__next_f")
      ) {
        ev.push("Framework: Next.js 기반 React 런타임");
      }
      if (
        ctx.raw.rootElementIds.includes("root") &&
        ctx.page.assets.scriptUrls.some((u) => /\/assets\/index-[A-Za-z0-9_-]+\.js/.test(u))
      ) {
        ev.push("DOM: #root + Vite SPA 엔트리 번들");
      }
      return ev;
    }
  },
  {
    id: "nuxt",
    name: "Nuxt",
    category: "Frontend Framework",
    website: "https://nuxt.com",
    descriptionKo: "Vue.js 기반 풀스택 메타 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.rootElementIds.includes("__nuxt")) ev.push("DOM: #__nuxt 루트 컨테이너");
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("/_nuxt/"))) ev.push("Script: /_nuxt/ 에셋 경로");
      if (ctx.raw.inlineScriptSample.includes("window.__NUXT__")) ev.push("Hydration: window.__NUXT__");
      return ev;
    }
  },
  {
    id: "vue",
    name: "Vue.js",
    category: "Frontend Framework",
    website: "https://vuejs.org",
    descriptionKo: "프로그레시브 프론트엔드 UI 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.dataAttributeNames.some((a) => /^data-v-[0-9a-f]{6,}$/i.test(a))) {
        ev.push("DOM: Vue Scoped CSS (data-v-*) 속성");
      }
      if (ctx.page.assets.scriptUrls.some((u) => /\bvue(?:\.runtime|\.global|\.esm|\.min)?\.js/i.test(u))) {
        ev.push("Script: Vue 런타임 스크립트");
      }
      if (ctx.raw.rootElementIds.includes("__nuxt")) {
        ev.push("Framework: Nuxt 기반 Vue 런타임");
      }
      return ev;
    }
  },
  {
    id: "sveltekit",
    name: "Svelte / SvelteKit",
    category: "Frontend Framework",
    website: "https://svelte.dev",
    descriptionKo: "컴파일러 기반 경량 고성능 UI 및 풀스택 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.inlineScriptSample.includes("__sveltekit_")) ev.push("Hydration: __sveltekit_ 부트스트랩");
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("/_app/immutable/"))) {
        ev.push("Script: /_app/immutable/ (SvelteKit)");
      }
      if (ctx.raw.rawSample.match(/class="[^"]*\bsvelte-[a-z0-9]{5,}\b/i)) {
        ev.push("DOM: svelte-* 해시 클래스");
      }
      return ev;
    }
  },
  {
    id: "astro",
    name: "Astro",
    category: "Frontend Framework",
    website: "https://astro.build",
    descriptionKo: "콘텐츠 중심 아일랜드 아키텍처 웹 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (/^astro\b/i.test(ctx.page.generator || "")) ev.push(`Meta Generator: ${ctx.page.generator}`);
      if (ctx.raw.dataAttributeNames.some((a) => a.startsWith("data-astro-cid-"))) {
        ev.push("DOM: data-astro-cid-* 스코프 속성");
      }
      if (ctx.raw.rawSample.includes("<astro-island")) ev.push("DOM: <astro-island> 컴포넌트");
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("/_astro/")) || ctx.page.assets.stylesheetUrls.some((u) => u.includes("/_astro/"))) {
        ev.push("Asset: /_astro/ 빌드 번들");
      }
      return ev;
    }
  },
  {
    id: "remix",
    name: "Remix / React Router",
    category: "Frontend Framework",
    website: "https://remix.run",
    descriptionKo: "웹 표준 중심 풀스택 React 라우팅 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.inlineScriptSample.includes("__remixContext")) ev.push("Hydration: window.__remixContext");
      if (ctx.raw.inlineScriptSample.includes("__reactRouterContext")) ev.push("Hydration: window.__reactRouterContext");
      return ev;
    }
  },
  {
    id: "angular",
    name: "Angular",
    category: "Frontend Framework",
    website: "https://angular.dev",
    descriptionKo: "Google의 엔터프라이즈 TypeScript 프론트엔드 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.rawSample.includes("ng-version=")) ev.push("DOM: ng-version 속성");
      if (ctx.raw.rawSample.includes("_ngcontent-") || ctx.raw.rawSample.includes("_nghost-")) {
        ev.push("DOM: _ngcontent / _nghost 캡슐화 속성");
      }
      return ev;
    }
  },
  {
    id: "gatsby",
    name: "Gatsby",
    category: "Frontend Framework",
    website: "https://www.gatsbyjs.com",
    descriptionKo: "React 및 GraphQL 기반 정적 사이트 생성기",
    check: (ctx) => {
      const ev: string[] = [];
      if (/^gatsby/i.test(ctx.page.generator || "")) ev.push(`Meta Generator: ${ctx.page.generator}`);
      if (ctx.raw.rootElementIds.includes("___gatsby")) ev.push("DOM: #___gatsby 루트 컨테이너");
      return ev;
    }
  },
  {
    id: "htmx",
    name: "htmx",
    category: "Frontend Framework",
    website: "https://htmx.org",
    descriptionKo: "HTML 속성 기반 하이퍼미디어 인터랙션 라이브러리",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => /htmx(?:\.min)?\.js/i.test(u))) ev.push("Script: htmx.js");
      if (/\bhx-(?:get|post|target|swap)=/i.test(ctx.raw.rawSample)) ev.push("DOM: hx-get/post/swap 속성");
      return ev;
    }
  },
  {
    id: "alpinejs",
    name: "Alpine.js",
    category: "Frontend Framework",
    website: "https://alpinejs.dev",
    descriptionKo: "마크업 중심 초경량 선언형 JS 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => /alpinejs|alpine(?:\.min)?\.js/i.test(u))) ev.push("Script: alpine.js");
      if (/\bx-data=/i.test(ctx.raw.rawSample)) ev.push("DOM: x-data 디렉티브");
      return ev;
    }
  },
  {
    id: "jquery",
    name: "jQuery",
    category: "Frontend Framework",
    website: "https://jquery.com",
    descriptionKo: "DOM 조작 및 크로스브라우저 유틸리티 JS 라이브러리",
    check: (ctx) => {
      const ev: string[] = [];
      const hit = ctx.page.assets.scriptUrls.find((u) => /jquery(?:-[0-9.]+)?(?:\.min|\.slim)?\.js/i.test(u));
      if (hit) ev.push(`Script: ${hit.split("/").pop()?.split("?")[0] || "jquery.js"}`);
      return ev;
    }
  },

  // === UI & Styling ===
  {
    id: "tailwindcss",
    name: "Tailwind CSS",
    category: "UI & Styling",
    website: "https://tailwindcss.com",
    descriptionKo: "유틸리티 퍼스트 CSS 디자인 시스템",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("cdn.tailwindcss.com"))) {
        ev.push("Script: cdn.tailwindcss.com");
      }
      if (/tailwindcss\s+v[0-9.]+/i.test(ctx.raw.cssSample)) {
        const ver = ctx.raw.cssSample.match(/tailwindcss\s+v[0-9.]+/i)?.[0];
        ev.push(`CSS Bundle: ${ver || "Tailwind CSS"}`);
      } else if (
        /--tw-(?:ring|shadow|translate|gradient|border-style)/i.test(ctx.raw.rawSample) ||
        /--tw-(?:ring|shadow|translate|gradient|border-style)/i.test(ctx.raw.cssSample)
      ) {
        ev.push("CSS Vars: --tw-* 유틸리티 토큰");
      }
      const utilityMatches =
        ctx.raw.rawSample.match(
          /class="[^"]*\b(?:flex|grid|items-center|justify-between|rounded-(?:lg|xl|2xl|full)|px-\d+|py-\d+|bg-(?:slate|zinc|neutral|white|black)|text-(?:xs|sm|lg|xl))\b[^"]*"/g
        ) || [];
      if (utilityMatches.length >= 6) {
        ev.push(`HTML Classes: Tailwind 유틸리티 클래스 패턴 (${utilityMatches.length}개 블록)`);
      }
      return ev;
    }
  },
  {
    id: "bootstrap",
    name: "Bootstrap",
    category: "UI & Styling",
    website: "https://getbootstrap.com",
    descriptionKo: "반응형 그리드 및 UI 컴포넌트 CSS 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.stylesheetUrls.some((u) => /bootstrap(?:\.min)?\.css/i.test(u)) ||
        ctx.page.assets.scriptUrls.some((u) => /bootstrap(?:\.bundle)?(?:\.min)?\.js/i.test(u))
      ) {
        ev.push("Asset: bootstrap.css / bootstrap.js");
      }
      if (/--bs-primary|--bs-body-bg/i.test(ctx.raw.rawSample)) {
        ev.push("CSS Vars: --bs-* 토큰");
      }
      return ev;
    }
  },
  {
    id: "shadcn-radix",
    name: "Radix UI / shadcn/ui",
    category: "UI & Styling",
    website: "https://ui.shadcn.com",
    descriptionKo: "접근성 기반 헤드리스 UI 프리미티브 및 디자인 컴포넌트",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.raw.dataAttributeNames.includes("data-slot") ||
        ctx.raw.rawSample.includes("data-radix-popper-content-wrapper") ||
        ctx.raw.dataAttributeNames.some((a) => a.startsWith("data-radix-"))
      ) {
        ev.push("DOM: data-radix-* / data-slot 컴포넌트 속성");
      }
      return ev;
    }
  },
  {
    id: "mui",
    name: "Material UI (MUI)",
    category: "UI & Styling",
    website: "https://mui.com",
    descriptionKo: "Google Material Design 기반 React UI 컴포넌트",
    check: (ctx) => {
      const ev: string[] = [];
      if (/\bMuiBox-root\b|\bMuiButton-root\b|\bMuiTypography-root\b/.test(ctx.raw.rawSample)) {
        ev.push("DOM: Mui*-root 클래스");
      }
      return ev;
    }
  },
  {
    id: "styled-components",
    name: "styled-components / Emotion",
    category: "UI & Styling",
    website: "https://styled-components.com",
    descriptionKo: "CSS-in-JS 런타임 스타일링 엔진",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.rawSample.includes("data-styled=") || ctx.raw.rawSample.includes("data-styled-version=")) {
        ev.push("DOM: <style data-styled> 태그");
      }
      if (ctx.raw.rawSample.includes("data-emotion=")) {
        ev.push("DOM: <style data-emotion> 태그");
      }
      return ev;
    }
  },

  // === Build & Tooling ===
  {
    id: "vite",
    name: "Vite",
    category: "Build & Tooling",
    website: "https://vite.dev",
    descriptionKo: "차세대 초고속 프론트엔드 번들러 및 빌드 도구",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => /\/assets\/index-[A-Za-z0-9_-]{6,}\.js$/.test(u)) ||
        ctx.page.assets.stylesheetUrls.some((u) => /\/assets\/index-[A-Za-z0-9_-]{6,}\.css$/.test(u))
      ) {
        ev.push("Bundle: /assets/index-[hash].js|css (Vite 기본 출력 구조)");
      }
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("/@vite/client"))) {
        ev.push("Script: /@vite/client");
      }
      return ev;
    }
  },
  {
    id: "webpack",
    name: "Webpack",
    category: "Build & Tooling",
    website: "https://webpack.js.org",
    descriptionKo: "모듈 번들러 (webpackChunk 런타임)",
    check: (ctx) => {
      const ev: string[] = [];
      if (/webpackChunk|__webpack_require__/i.test(ctx.raw.inlineScriptSample)) {
        ev.push("Inline JS: webpackChunk 런타임");
      }
      return ev;
    }
  },

  // === CMS, Docs & Blog ===
  {
    id: "wordpress",
    name: "WordPress",
    category: "CMS & Blog",
    website: "https://wordpress.org",
    descriptionKo: "오픈소스 웹 CMS 및 블로그 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (/wordpress/i.test(ctx.page.generator || "")) ev.push(`Meta Generator: ${ctx.page.generator}`);
      if (
        ctx.page.assets.scriptUrls.some((u) => u.includes("/wp-content/") || u.includes("/wp-includes/")) ||
        ctx.page.assets.stylesheetUrls.some((u) => u.includes("/wp-content/"))
      ) {
        ev.push("Asset: /wp-content/ 또는 /wp-includes/");
      }
      if (ctx.headers.get("link")?.includes("api.w.org")) ev.push("Header: Link rel=https://api.w.org/");
      return ev;
    }
  },
  {
    id: "ghost",
    name: "Ghost",
    category: "CMS & Blog",
    website: "https://ghost.org",
    descriptionKo: "Node.js 기반 퍼블리싱 및 뉴스레터 CMS",
    check: (ctx) => {
      const ev: string[] = [];
      if (/^ghost\b/i.test(ctx.page.generator || "")) ev.push(`Meta Generator: ${ctx.page.generator}`);
      if (ctx.headers.has("x-ghost-cache-status")) ev.push("Header: x-ghost-cache-status");
      return ev;
    }
  },
  {
    id: "webflow",
    name: "Webflow",
    category: "CMS & Blog",
    website: "https://webflow.com",
    descriptionKo: "비주얼 웹 디자인 및 호스팅 CMS",
    check: (ctx) => {
      const ev: string[] = [];
      if (/webflow/i.test(ctx.page.generator || "")) ev.push(`Meta Generator: ${ctx.page.generator}`);
      if (ctx.raw.htmlAttributes["data-wf-site"] || ctx.raw.htmlAttributes["data-wf-page"]) {
        ev.push("HTML: data-wf-site / data-wf-page");
      }
      return ev;
    }
  },
  {
    id: "framer",
    name: "Framer",
    category: "CMS & Blog",
    website: "https://www.framer.com",
    descriptionKo: "인터랙티브 노코드 웹 빌더 및 퍼블리싱 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.rawSample.includes("framerusercontent.com") || ctx.raw.dataAttributeNames.includes("data-framer-hydrate-v2")) {
        ev.push("Asset/DOM: framerusercontent.com / data-framer-*");
      }
      return ev;
    }
  },
  {
    id: "tistory",
    name: "Tistory (티스토리)",
    category: "CMS & Blog",
    website: "https://www.tistory.com",
    descriptionKo: "카카오/다음 기반 국내 블로그 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.raw.rawSample.includes("tistorycdn.daumcdn.net") ||
        ctx.raw.inlineScriptSample.includes("T.config")
      ) {
        ev.push("CDN: tistorycdn.daumcdn.net");
      }
      if (ctx.hostname.endsWith(".tistory.com")) ev.push("Domain: *.tistory.com");
      return ev;
    }
  },
  {
    id: "naver-platform",
    name: "NAVER Platform",
    category: "CMS & Blog",
    website: "https://www.naver.com",
    descriptionKo: "네이버 웹 서비스 / 블로그 / 스마트스토어 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("pstatic.net"))) {
        ev.push("CDN: *.pstatic.net (네이버 정적 에셋)");
      }
      return ev;
    }
  },
  {
    id: "docusaurus",
    name: "Docusaurus",
    category: "CMS & Blog",
    website: "https://docusaurus.io",
    descriptionKo: "Meta 오픈소스 기술 문서 사이트 생성기",
    check: (ctx) => {
      const ev: string[] = [];
      if (/^docusaurus/i.test(ctx.page.generator || "")) ev.push(`Meta Generator: ${ctx.page.generator}`);
      return ev;
    }
  },
  {
    id: "hugo",
    name: "Hugo",
    category: "CMS & Blog",
    website: "https://gohugo.io",
    descriptionKo: "Go 기반 초고속 정적 사이트 생성기",
    check: (ctx) => {
      const ev: string[] = [];
      if (/^hugo\b/i.test(ctx.page.generator || "")) ev.push(`Meta Generator: ${ctx.page.generator}`);
      return ev;
    }
  },

  // === E-Commerce ===
  {
    id: "shopify",
    name: "Shopify",
    category: "E-Commerce",
    website: "https://www.shopify.com",
    descriptionKo: "글로벌 SaaS 이커머스 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.has("x-shopid") || ctx.headers.has("x-shopify-stage")) ev.push("Header: x-shopid / x-shopify-stage");
      if (ctx.raw.rawSample.includes("cdn.shopify.com") || ctx.raw.inlineScriptSample.includes("Shopify.shop")) {
        ev.push("CDN/JS: cdn.shopify.com / Shopify.shop");
      }
      return ev;
    }
  },
  {
    id: "cafe24",
    name: "카페24 (Cafe24)",
    category: "E-Commerce",
    website: "https://www.cafe24.com",
    descriptionKo: "국내 대표 쇼핑몰 및 웹 호스팅 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.inlineScriptSample.includes("CAFE24") || ctx.raw.rawSample.includes("echosting.cafe24.com")) {
        ev.push("Asset/JS: echosting.cafe24.com / CAFE24 객체");
      }
      if (ctx.cookies.some((c) => /^ECSESSID|^ec_mem_level/i.test(c.name))) {
        ev.push("Cookie: ECSESSID (카페24 세션)");
      }
      return ev;
    }
  },
  {
    id: "imweb",
    name: "아임웹 (Imweb)",
    category: "E-Commerce",
    website: "https://imweb.me",
    descriptionKo: "국내 노코드 웹사이트 및 브랜드 커머스 빌더",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.rawSample.includes("cdn.imweb.me") || ctx.cookies.some((c) => c.name === "IMWEBVSSID")) {
        ev.push("CDN/Cookie: cdn.imweb.me / IMWEBVSSID");
      }
      return ev;
    }
  },

  // === CDN & Edge ===
  {
    id: "cloudflare",
    name: "Cloudflare",
    category: "CDN & Edge",
    website: "https://www.cloudflare.com",
    descriptionKo: "글로벌 Anycast CDN, DDoS 방어, DNS 및 엣지 네트워크",
    check: (ctx) => {
      if (!ctx.isOnCloudflare) return [];
      const ev: string[] = ["Network: Cloudflare Anycast IP / CNAME 프록시 확인됨"];
      if (ctx.headers.has("cf-ray")) ev.push(`Header: cf-ray (${ctx.headers.get("cf-ray")})`);
      return ev;
    }
  },
  {
    id: "cloudfront",
    name: "Amazon CloudFront",
    category: "CDN & Edge",
    website: "https://aws.amazon.com/cloudfront/",
    descriptionKo: "AWS 글로벌 콘텐츠 전송 네트워크 (CDN)",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.has("x-amz-cf-id")) ev.push("Header: x-amz-cf-id");
      if (ctx.headers.has("x-amz-cf-pop")) ev.push(`Header: x-amz-cf-pop (${ctx.headers.get("x-amz-cf-pop")})`);
      if (ctx.cnames.some((c) => c.data.toLowerCase().endsWith(".cloudfront.net"))) ev.push("DNS CNAME: *.cloudfront.net");
      return ev;
    }
  },
  {
    id: "fastly",
    name: "Fastly",
    category: "CDN & Edge",
    website: "https://www.fastly.com",
    descriptionKo: "고성능 실시간 엣지 클라우드 및 Varnish 기반 CDN",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.has("x-fastly-request-id") || /varnish/i.test(ctx.headers.get("via") || "")) {
        ev.push("Header: x-fastly-request-id / Via varnish");
      }
      if (ctx.cnames.some((c) => c.data.toLowerCase().includes("fastly.net"))) ev.push("DNS CNAME: *.fastly.net");
      return ev;
    }
  },
  {
    id: "akamai",
    name: "Akamai",
    category: "CDN & Edge",
    website: "https://www.akamai.com",
    descriptionKo: "엔터프라이즈 글로벌 CDN 및 엣지 보안 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.has("x-akamai-transformed") || ctx.headers.has("akamai-grn")) {
        ev.push("Header: x-akamai-transformed / akamai-grn");
      }
      if (ctx.cnames.some((c) => /akamai|edgekey\.net|edgesuite\.net/i.test(c.data))) {
        ev.push("DNS CNAME: Akamai Edge");
      }
      if (/akamai/i.test(ctx.geoOrg || "")) {
        ev.push(`ASN Org: ${ctx.geoOrg}`);
      }
      return ev;
    }
  },
  {
    id: "bunnycdn",
    name: "BunnyCDN",
    category: "CDN & Edge",
    website: "https://bunny.net",
    descriptionKo: "고성능 글로벌 에셋 CDN 및 스토리지",
    check: (ctx) => {
      const ev: string[] = [];
      if (/bunnycdn/i.test(ctx.headers.get("server") || "")) ev.push("Header: server: BunnyCDN");
      if (ctx.cnames.some((c) => c.data.toLowerCase().endsWith(".b-cdn.net"))) ev.push("DNS CNAME: *.b-cdn.net");
      return ev;
    }
  },

  // === Hosting & PaaS ===
  {
    id: "cloudflare-workers",
    name: "Cloudflare Workers / Pages",
    category: "Hosting & PaaS",
    website: "https://workers.cloudflare.com",
    descriptionKo: "Cloudflare V8 Isolate 기반 서버리스 엣지 런타임 및 정적 에셋",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.hostname.endsWith(".workers.dev")) ev.push("Domain: *.workers.dev");
      if (ctx.hostname.endsWith(".pages.dev") || ctx.cnames.some((c) => c.data.toLowerCase().endsWith(".pages.dev"))) {
        ev.push("Domain/CNAME: *.pages.dev");
      }
      return ev;
    }
  },
  {
    id: "vercel",
    name: "Vercel",
    category: "Hosting & PaaS",
    website: "https://vercel.com",
    descriptionKo: "프론트엔드 및 서버리스 클라우드 배포 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.has("x-vercel-id")) ev.push(`Header: x-vercel-id (${ctx.headers.get("x-vercel-id")})`);
      if (/vercel/i.test(ctx.headers.get("server") || "")) ev.push("Header: server: Vercel");
      if (ctx.cnames.some((c) => /vercel-dns\.com|\.vercel\.app$/i.test(c.data))) ev.push("DNS CNAME: Vercel");
      return ev;
    }
  },
  {
    id: "netlify",
    name: "Netlify",
    category: "Hosting & PaaS",
    website: "https://www.netlify.com",
    descriptionKo: "JAMstack 웹 호스팅 및 엣지 함수 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.has("x-nf-request-id")) ev.push("Header: x-nf-request-id");
      if (/netlify/i.test(ctx.headers.get("server") || "")) ev.push("Header: server: Netlify");
      if (ctx.cnames.some((c) => c.data.toLowerCase().endsWith(".netlify.app"))) ev.push("DNS CNAME: *.netlify.app");
      return ev;
    }
  },
  {
    id: "github-pages",
    name: "GitHub Pages",
    category: "Hosting & PaaS",
    website: "https://pages.github.com",
    descriptionKo: "GitHub 저장소 기반 정적 웹 호스팅",
    check: (ctx) => {
      if (ctx.hostname === "github.com" || ctx.hostname.endsWith(".github.com")) {
        return [];
      }
      const ev: string[] = [];
      if (ctx.headers.get("server") === "GitHub.com") ev.push("Header: server: GitHub.com");
      if (ctx.hostname.endsWith(".github.io") || ctx.cnames.some((c) => c.data.toLowerCase().endsWith(".github.io"))) {
        ev.push("Domain/CNAME: *.github.io");
      }
      return ev;
    }
  },
  {
    id: "nfront",
    name: "NAVER nfront",
    category: "Web Server & Runtime",
    website: "https://www.navercorp.com",
    descriptionKo: "네이버 자체 고성능 프론트엔드 웹 서버 / 리버스 프록시",
    check: (ctx) => {
      const s = ctx.headers.get("server") || "";
      return /^nfront$/i.test(s) ? [`Header: server (${s})`] : [];
    }
  },
  {
    id: "fly-io",
    name: "Fly.io",
    category: "Hosting & PaaS",
    website: "https://fly.io",
    descriptionKo: "글로벌 MicroVM 기반 컨테이너 배포 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.headers.has("fly-request-id") || /fly\.io/i.test(ctx.headers.get("server") || "")) {
        ev.push("Header: fly-request-id / server: Fly.io");
      }
      return ev;
    }
  },
  {
    id: "firebase-hosting",
    name: "Firebase Hosting",
    category: "Hosting & PaaS",
    website: "https://firebase.google.com",
    descriptionKo: "Google Firebase 정적/동적 웹 앱 호스팅",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.hostname.endsWith(".web.app") || ctx.hostname.endsWith(".firebaseapp.com")) {
        ev.push("Domain: *.web.app / *.firebaseapp.com");
      }
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("/__/firebase/"))) {
        ev.push("Script: /__/firebase/ 초기화 스크립트");
      }
      return ev;
    }
  },

  // === Web Server & Runtime ===
  {
    id: "nginx",
    name: "Nginx",
    category: "Web Server & Runtime",
    website: "https://nginx.org",
    descriptionKo: "고성능 이벤트 기반 웹 서버 및 리버스 프록시",
    check: (ctx) => {
      const s = ctx.headers.get("server") || "";
      return /nginx/i.test(s) ? [`Header: server (${s})`] : [];
    }
  },
  {
    id: "apache",
    name: "Apache HTTP Server",
    category: "Web Server & Runtime",
    website: "https://httpd.apache.org",
    descriptionKo: "오픈소스 HTTP 웹 서버",
    check: (ctx) => {
      const s = ctx.headers.get("server") || "";
      return /apache/i.test(s) ? [`Header: server (${s})`] : [];
    }
  },
  {
    id: "caddy",
    name: "Caddy",
    category: "Web Server & Runtime",
    website: "https://caddyserver.com",
    descriptionKo: "자동 HTTPS 지원 Go 기반 모던 웹 서버",
    check: (ctx) => {
      const s = ctx.headers.get("server") || "";
      return /\bcaddy\b/i.test(s) ? [`Header: server (${s})`] : [];
    }
  },
  {
    id: "envoy",
    name: "Envoy Proxy",
    category: "Web Server & Runtime",
    website: "https://www.envoyproxy.io",
    descriptionKo: "클라우드 네이티브 L7 서비스 프록시",
    check: (ctx) => {
      const ev: string[] = [];
      if (/envoy/i.test(ctx.headers.get("server") || "")) ev.push("Header: server: envoy");
      if (ctx.headers.has("x-envoy-upstream-service-time")) ev.push("Header: x-envoy-upstream-service-time");
      return ev;
    }
  },
  {
    id: "litespeed",
    name: "LiteSpeed",
    category: "Web Server & Runtime",
    website: "https://www.litespeedtech.com",
    descriptionKo: "HTTP/3 지원 고성능 상용/오픈소스 웹 서버",
    check: (ctx) => {
      const s = ctx.headers.get("server") || "";
      return /litespeed/i.test(s) ? [`Header: server (${s})`] : [];
    }
  },
  {
    id: "iis",
    name: "Microsoft IIS / ASP.NET",
    category: "Web Server & Runtime",
    website: "https://www.iis.net",
    descriptionKo: "Windows Server IIS 및 .NET 웹 런타임",
    check: (ctx) => {
      const ev: string[] = [];
      const s = ctx.headers.get("server") || "";
      if (/microsoft-iis/i.test(s)) ev.push(`Header: server (${s})`);
      if (/asp\.net/i.test(ctx.headers.get("x-powered-by") || "") || ctx.headers.has("x-aspnet-version")) {
        ev.push("Header: X-Powered-By ASP.NET / X-AspNet-Version");
      }
      if (ctx.cookies.some((c) => /^ASP\.NET_SessionId|^\.AspNetCore/i.test(c.name))) {
        ev.push("Cookie: ASP.NET 세션 쿠키");
      }
      return ev;
    }
  },
  {
    id: "php",
    name: "PHP",
    category: "Web Server & Runtime",
    website: "https://www.php.net",
    descriptionKo: "서버사이드 스크립팅 언어 및 웹 백엔드 런타임",
    check: (ctx) => {
      const ev: string[] = [];
      const xp = ctx.headers.get("x-powered-by") || "";
      if (/\bphp\b/i.test(xp)) ev.push(`Header: x-powered-by (${xp})`);
      if (ctx.cookies.some((c) => c.name === "PHPSESSID")) ev.push("Cookie: PHPSESSID");
      return ev;
    }
  },
  {
    id: "laravel",
    name: "Laravel",
    category: "Web Server & Runtime",
    website: "https://laravel.com",
    descriptionKo: "모던 PHP 풀스택 웹 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.cookies.some((c) => /laravel_session|^XSRF-TOKEN$/i.test(c.name))) {
        const hasLaravel = ctx.cookies.some((c) => /laravel_session/i.test(c.name));
        if (hasLaravel) ev.push("Cookie: laravel_session");
      }
      return ev;
    }
  },
  {
    id: "express",
    name: "Node.js / Express",
    category: "Web Server & Runtime",
    website: "https://expressjs.com",
    descriptionKo: "Node.js 기반 웹 애플리케이션 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (/^express$/i.test(ctx.headers.get("x-powered-by") || "")) ev.push("Header: x-powered-by: Express");
      if (ctx.cookies.some((c) => c.name === "connect.sid")) ev.push("Cookie: connect.sid");
      return ev;
    }
  },
  {
    id: "django",
    name: "Django",
    category: "Web Server & Runtime",
    website: "https://www.djangoproject.com",
    descriptionKo: "Python 기반 풀스택 웹 프레임워크",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.cookies.some((c) => c.name === "csrftoken") && ctx.raw.rawSample.includes("csrfmiddlewaretoken")) {
        ev.push("Cookie/Form: csrftoken + csrfmiddlewaretoken");
      }
      return ev;
    }
  },
  {
    id: "spring",
    name: "Java / Spring",
    category: "Web Server & Runtime",
    website: "https://spring.io",
    descriptionKo: "JVM / Java 엔터프라이즈 백엔드 런타임",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.cookies.some((c) => c.name === "JSESSIONID")) ev.push("Cookie: JSESSIONID");
      return ev;
    }
  },

  // === Security & Auth ===
  {
    id: "turnstile",
    name: "Cloudflare Turnstile",
    category: "Security & Auth",
    website: "https://www.cloudflare.com/products/turnstile/",
    descriptionKo: "프라이버시 친화적 봇 검증 및 CAPTCHA 대체 솔루션",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("challenges.cloudflare.com/turnstile"))) {
        ev.push("Script: challenges.cloudflare.com/turnstile");
      }
      if (ctx.raw.rawSample.includes("cf-turnstile")) ev.push("DOM: .cf-turnstile 위젯");
      return ev;
    }
  },
  {
    id: "recaptcha",
    name: "Google reCAPTCHA",
    category: "Security & Auth",
    website: "https://www.google.com/recaptcha/",
    descriptionKo: "Google 봇 방지 및 트래픽 검증 시스템",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => /google\.com\/recaptcha|gstatic\.com\/recaptcha/i.test(u))) {
        ev.push("Script: google.com/recaptcha");
      }
      return ev;
    }
  },
  {
    id: "sentry",
    name: "Sentry",
    category: "Security & Auth",
    website: "https://sentry.io",
    descriptionKo: "실시간 애플리케이션 에러 추적 및 성능 모니터링",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => u.includes("browser.sentry-cdn.com") || u.includes("js.sentry-cdn.com")) ||
        ctx.raw.inlineScriptSample.includes("Sentry.init") ||
        ctx.raw.rawSample.includes("ingest.sentry.io")
      ) {
        ev.push("SDK: Sentry Browser SDK / ingest.sentry.io");
      }
      return ev;
    }
  },

  // === Analytics & Tracking ===
  {
    id: "gtm",
    name: "Google Tag Manager",
    category: "Analytics & Tracking",
    website: "https://tagmanager.google.com",
    descriptionKo: "마케팅 및 분석 태그 통합 관리 시스템",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => u.includes("googletagmanager.com/gtm.js")) ||
        /GTM-[A-Z0-9]{5,}/.test(ctx.raw.rawSample)
      ) {
        ev.push("Script: googletagmanager.com/gtm.js (GTM-*)");
      }
      return ev;
    }
  },
  {
    id: "ga4",
    name: "Google Analytics (GA4)",
    category: "Analytics & Tracking",
    website: "https://analytics.google.com",
    descriptionKo: "Google 웹/앱 사용자 행동 분석 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => u.includes("googletagmanager.com/gtag/js")) ||
        /\bG-[A-Z0-9]{8,12}\b/.test(ctx.raw.inlineScriptSample)
      ) {
        ev.push("Script: gtag/js (Measurement ID G-*)");
      }
      return ev;
    }
  },
  {
    id: "cf-analytics",
    name: "Cloudflare Web Analytics",
    category: "Analytics & Tracking",
    website: "https://www.cloudflare.com/web-analytics/",
    descriptionKo: "쿠키리스 경량 웹 성능 및 방문 분석",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("static.cloudflareinsights.com/beacon.min.js"))) {
        ev.push("Script: static.cloudflareinsights.com/beacon.min.js");
      }
      return ev;
    }
  },
  {
    id: "ms-clarity",
    name: "Microsoft Clarity",
    category: "Analytics & Tracking",
    website: "https://clarity.microsoft.com",
    descriptionKo: "세션 리플레이 및 히트맵 사용자 경험 분석",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => u.includes("clarity.ms/tag/")) ||
        ctx.raw.inlineScriptSample.includes("clarity.ms/tag/")
      ) {
        ev.push("Script: clarity.ms/tag");
      }
      return ev;
    }
  },
  {
    id: "posthog",
    name: "PostHog",
    category: "Analytics & Tracking",
    website: "https://posthog.com",
    descriptionKo: "프로덕트 분석, 피처 플래그 및 세션 리플레이",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.raw.rawSample.includes("posthog.com") || ctx.raw.inlineScriptSample.includes("posthog.init")) {
        ev.push("SDK: posthog.init / posthog.com");
      }
      return ev;
    }
  },
  {
    id: "naver-wcs",
    name: "NAVER Analytics (wcslog)",
    category: "Analytics & Tracking",
    website: "https://analytics.naver.com",
    descriptionKo: "네이버 웹 로그 및 전환 분석 스크립트",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("wcs.naver.net/wcslog.js"))) {
        ev.push("Script: wcs.naver.net/wcslog.js");
      }
      return ev;
    }
  },

  // === Marketing & CRM ===
  {
    id: "channel-io",
    name: "채널톡 (Channel.io)",
    category: "Marketing & CRM",
    website: "https://channel.io",
    descriptionKo: "고객 메신저 및 CRM 마케팅 올인원 솔루션",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => u.includes("cdn.channel.io")) ||
        ctx.raw.inlineScriptSample.includes("ChannelIO")
      ) {
        ev.push("SDK: cdn.channel.io / ChannelIO");
      }
      return ev;
    }
  },
  {
    id: "meta-pixel",
    name: "Meta Pixel",
    category: "Marketing & CRM",
    website: "https://www.facebook.com/business",
    descriptionKo: "Meta 광고 전환 추적 픽셀",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => u.includes("connect.facebook.net")) ||
        ctx.raw.inlineScriptSample.includes("fbq('init'")
      ) {
        ev.push("Script: connect.facebook.net / fbq('init')");
      }
      return ev;
    }
  },
  {
    id: "kakao-sdk",
    name: "Kakao SDK / Pixel",
    category: "Marketing & CRM",
    website: "https://developers.kakao.com",
    descriptionKo: "카카오 공유, 로그인 또는 카카오 픽셀 SDK",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.scriptUrls.some((u) => /developers\.kakao\.com|t1\.kakaocdn\.net\/kakao_js_sdk|t1\.daumcdn\.net\/kas/i.test(u))
      ) {
        ev.push("Script: Kakao JS SDK / Kakao AdFit·Pixel");
      }
      return ev;
    }
  },

  // === Payment ===
  {
    id: "stripe",
    name: "Stripe",
    category: "Payment",
    website: "https://stripe.com",
    descriptionKo: "글로벌 온라인 결제 인프라",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("js.stripe.com"))) {
        ev.push("Script: js.stripe.com");
      }
      return ev;
    }
  },
  {
    id: "toss-payments",
    name: "토스페이먼츠 (Toss Payments)",
    category: "Payment",
    website: "https://www.tosspayments.com",
    descriptionKo: "국내 전자결제(PG) 연동 SDK",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => u.includes("js.tosspayments.com"))) {
        ev.push("Script: js.tosspayments.com");
      }
      return ev;
    }
  },
  {
    id: "portone",
    name: "포트원 (PortOne / 아임포트)",
    category: "Payment",
    website: "https://portone.io",
    descriptionKo: "멀티 PG 통합 결제 연동 플랫폼",
    check: (ctx) => {
      const ev: string[] = [];
      if (ctx.page.assets.scriptUrls.some((u) => /cdn\.iamport\.kr|cdn\.portone\.io/i.test(u))) {
        ev.push("Script: cdn.portone.io / cdn.iamport.kr");
      }
      return ev;
    }
  },

  // === Font & Icon ===
  {
    id: "pretendard",
    name: "Pretendard",
    category: "Font & Icon",
    website: "https://github.com/orioncactus/pretendard",
    descriptionKo: "한글·영문 가독성 최적화 오픈소스 웹폰트",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.stylesheetUrls.some((u) => /pretendard/i.test(u)) ||
        /pretendard/i.test(ctx.raw.rawSample)
      ) {
        ev.push("Font: Pretendard 웹폰트 참조");
      }
      return ev;
    }
  },
  {
    id: "google-fonts",
    name: "Google Fonts",
    category: "Font & Icon",
    website: "https://fonts.google.com",
    descriptionKo: "Google 웹폰트 CDN (fonts.googleapis.com)",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.stylesheetUrls.some((u) => u.includes("fonts.googleapis.com")) ||
        ctx.page.resourceHints.some((h) => h.href.includes("fonts.gstatic.com"))
      ) {
        ev.push("Stylesheet: fonts.googleapis.com");
      }
      return ev;
    }
  },
  {
    id: "fontawesome",
    name: "Font Awesome",
    category: "Font & Icon",
    website: "https://fontawesome.com",
    descriptionKo: "아이콘 폰트 및 SVG 아이콘 툴킷",
    check: (ctx) => {
      const ev: string[] = [];
      if (
        ctx.page.assets.stylesheetUrls.some((u) => /font-?awesome/i.test(u)) ||
        ctx.page.assets.scriptUrls.some((u) => u.includes("kit.fontawesome.com"))
      ) {
        ev.push("Asset: Font Awesome CSS / Kit");
      }
      return ev;
    }
  }
];

export function detectTechStack(ctx: TechCheckContext): InspectionReport["techStack"] {
  const items: DetectedTech[] = [];
  const summaryByCategory: Record<string, string[]> = {};

  for (const rule of TECH_RULES) {
    const evidences = rule.check(ctx);
    if (evidences.length > 0) {
      const confidence: "high" | "medium" =
        evidences.length >= 2 || evidences[0].startsWith("Header:") || evidences[0].startsWith("DNS")
          ? "high"
          : "medium";
      items.push({
        id: rule.id,
        name: rule.name,
        category: rule.category,
        confidence,
        website: rule.website,
        descriptionKo: rule.descriptionKo,
        evidences
      });
      if (!summaryByCategory[rule.category]) {
        summaryByCategory[rule.category] = [];
      }
      summaryByCategory[rule.category].push(rule.name);
    }
  }

  return {
    items,
    summaryByCategory
  };
}
