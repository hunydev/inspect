export type RiskLevel = "safe" | "low" | "caution" | "high" | "critical";

export type SignalSeverity = "pass" | "info" | "low" | "medium" | "high" | "critical";

export type SignalCategory =
  | "domain"
  | "redirect"
  | "tls"
  | "content"
  | "brand"
  | "download"
  | "reputation";

export interface PhishingSignal {
  id: string;
  severity: SignalSeverity;
  category: SignalCategory;
  title: string;
  detail: string;
  evidence?: string;
}

export interface RedirectHop {
  step: number;
  url: string;
  hostname: string;
  status: number;
  location: string | null;
  server: string | null;
  durationMs: number;
  setCookieCount: number;
}

export interface ParsedCookie {
  name: string;
  valuePreview: string;
  domain: string | null;
  path: string | null;
  expires: string | null;
  maxAge: string | null;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  issues: string[];
}

export type SecurityGrade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface SecurityHeaderCheck {
  header: string;
  label: string;
  status: "pass" | "warn" | "fail" | "info";
  value: string | null;
  recommendation: string;
}

export type TechCategory =
  | "Frontend Framework"
  | "UI & Styling"
  | "CMS & Blog"
  | "E-Commerce"
  | "Hosting & PaaS"
  | "CDN & Edge"
  | "Web Server & Runtime"
  | "Security & Auth"
  | "Analytics & Tracking"
  | "Marketing & CRM"
  | "Payment"
  | "Build & Tooling"
  | "Font & Icon";

export interface DetectedTech {
  id: string;
  name: string;
  category: TechCategory;
  confidence: "high" | "medium";
  website: string;
  descriptionKo: string;
  evidences: string[];
}

export interface DnsRecordItem {
  name: string;
  type: string;
  ttl: number;
  data: string;
  priority?: number;
}

export interface CtCertificateItem {
  id: string;
  issuerName: string;
  issuerRaw: string;
  dnsNames: string[];
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
  isExpired: boolean;
  sha256: string;
}

export interface SecurityAuditRecommendation {
  priority: "high" | "medium" | "low";
  category: "transport" | "headers" | "csp" | "cookies" | "dns_email" | "content";
  title: string;
  action: string;
}

export interface SecurityAuditSection {
  overallSecurityScore: number;
  overallSecurityGrade: SecurityGrade;
  postureSummaryKo: string;
  transportSecurity: {
    https: boolean;
    httpToHttpsRedirect:
      | "upgraded"
      | "hsts_preload_tld"
      | "insecure_200"
      | "unreachable"
      | "skipped";
    http3Supported: boolean;
    hsts: {
      enabled: boolean;
      maxAge: number | null;
      includeSubDomains: boolean;
      preload: boolean;
      preloadTld: boolean;
    };
    caa: {
      restricted: boolean;
      allowedCas: string[];
    };
    activeCertificate: {
      issuer: string;
      validFrom: string;
      validTo: string;
      daysRemaining: number;
      sanCount: number;
      sha256: string;
    } | null;
  };
  cspAnalysis: {
    present: boolean;
    mode: "enforced" | "meta" | "report_only" | "missing";
    directivesCount: number;
    defaultSrc: string | null;
    scriptSrc: string | null;
    objectSrc: string | null;
    baseUri: string | null;
    frameAncestors: string | null;
    upgradeInsecureRequests: boolean;
    usesNonceOrHash: boolean;
    allowsUnsafeInlineScript: boolean;
    allowsUnsafeEvalScript: boolean;
    allowsWildcardScript: boolean;
    findings: string[];
  };
  domainAndDnsSecurity: {
    dnssecValidated: boolean;
    transferLockEnabled: boolean;
    spfConfigured: boolean;
    spfPolicy: "hardfail" | "softfail" | "neutral" | "allow_all" | "missing";
    dmarcConfigured: boolean;
    dmarcPolicy: "reject" | "quarantine" | "none" | "missing";
    emailSpoofingRisk: "low" | "medium" | "high";
    abuseContact: string | null;
    securityTxtFound: boolean;
    securityTxtContacts: string[];
  };
  surfaceAndSupplyChain: {
    thirdPartyScriptDomainsCount: number;
    thirdPartyScriptDomains: string[];
    externalIframesCount: number;
    externalIframeUrls: string[];
    insecureHttpLinksCount: number;
    passwordFormsCount: number;
    externalActionFormsCount: number;
    insecureActionFormsCount: number;
    suspiciousExfilEndpoints: string[];
    cookiesTotal: number;
    insecureCookiesCount: number;
    cookieIssues: string[];
    informationDisclosureHeaders: { header: string; value: string; note: string }[];
  };
  recommendations: SecurityAuditRecommendation[];
}

export type MobileDeliveryArchitecture =
  | "responsive"
  | "separate_mobile_url"
  | "dynamic_serving"
  | "adaptive_hybrid"
  | "desktop_only";

export interface MobileOptimizationCheck {
  id: string;
  category: "delivery" | "viewport" | "tablet_css" | "media" | "app_ux";
  label: string;
  status: "pass" | "warn" | "fail" | "info";
  value: string;
  detail: string;
}

export interface MobileOptimizationSection {
  score: number;
  grade: SecurityGrade;
  mobileReady: boolean;
  tabletReady: boolean;
  architecture: MobileDeliveryArchitecture;
  architectureLabelKo: string;
  summaryKo: string;
  mobileUaProbe: {
    tested: boolean;
    redirectsToMobileUrl: boolean;
    mobileRedirectTarget: string | null;
    varyUserAgent: boolean;
    mobileViewportMeta: string | null;
  };
  viewport: {
    present: boolean;
    raw: string | null;
    hasDeviceWidth: boolean;
    fixedWidthPx: number | null;
    initialScale: string | null;
    blocksPinchZoom: boolean;
    viewportFitCover: boolean;
  };
  breakpointsAndCss: {
    mediaQueriesDetected: boolean;
    breakpointsPx: number[];
    hasMobileBreakpoint: boolean;
    hasTabletBreakpoint: boolean;
    hasDesktopBreakpoint: boolean;
    touchHoverSeparated: boolean;
    orientationQueries: boolean;
    usesDynamicViewportUnits: boolean;
    usesSafeAreaInsets: boolean;
    usesFluidClamp: boolean;
    usesContainerQueries: boolean;
    usesFlexOrGrid: boolean;
  };
  mediaAndPerformance: {
    imagesTotal: number;
    responsiveImagesCount: number;
    pictureElementsCount: number;
    lazyImagesCount: number;
    htmlSizeKb: number;
    compressedTransfer: boolean;
    legacyPluginsCount: number;
  };
  touchAndApp: {
    hasAppleTouchIcon: boolean;
    hasManifest: boolean;
    pwaStandalone: boolean;
    hasThemeColor: boolean;
    textInputsTotal: number;
    mobileFriendlyInputsCount: number;
    tapHighlightOrTouchAction: boolean;
  };
  checks: MobileOptimizationCheck[];
  recommendations: {
    priority: "high" | "medium" | "low";
    title: string;
    action: string;
  }[];
}

export interface InspectionReport {
  meta: {
    id: string;
    inspectedAt: string;
    durationMs: number;
    workerColo: string | null;
    version: string;
  };
  target: {
    rawInput: string;
    normalizedUrl: string;
    finalUrl: string;
    scheme: "http" | "https";
    hostname: string;
    unicodeHostname: string;
    isPunycode: boolean;
    isIpLiteral: boolean;
    port: string | null;
    pathname: string;
    queryParams: { key: string; value: string }[];
    registrableDomain: string;
    subdomain: string | null;
    publicSuffix: string | null;
    isPrivateSuffix: boolean;
    initialHostname: string;
    changedDomainOnRedirect: boolean;
  };
  verdict: {
    trustScore: number;
    riskLevel: RiskLevel;
    headline: string;
    summary: string;
    isShortenerOrigin: boolean;
    shortenerService: string | null;
    impersonatedBrand: string | null;
    signals: PhishingSignal[];
  };
  http: {
    reachable: boolean;
    error?: string;
    status: number;
    statusText: string;
    ok: boolean;
    protocolHint: string | null;
    contentType: string | null;
    charset: string | null;
    contentEncoding: string | null;
    contentLengthHeader: number | null;
    bodyBytesRead: number;
    bodyTruncated: boolean;
    ttfbMs: number;
    totalFetchMs: number;
    httpToHttpsRedirect:
      | "upgraded"
      | "hsts_preload_tld"
      | "insecure_200"
      | "unreachable"
      | "skipped";
    redirectChain: RedirectHop[];
    clientSideRedirects: {
      type: "meta_refresh" | "js_location";
      target: string;
      raw: string;
    }[];
    headers: { name: string; value: string }[];
    cookies: ParsedCookie[];
    cache: {
      status: string | null;
      cacheControl: string | null;
      age: string | null;
      etag: string | null;
      lastModified: string | null;
      vary: string | null;
    };
  };
  securityHeaders: {
    grade: SecurityGrade;
    score: number;
    checks: SecurityHeaderCheck[];
    leakedHeaders: { header: string; value: string; note: string }[];
  };
  page: {
    isHtml: boolean;
    doctype: boolean;
    htmlLang: string | null;
    htmlDir: string | null;
    title: string | null;
    titleLength: number;
    description: string | null;
    descriptionLength: number;
    canonical: string | null;
    canonicalMatchesFinal: boolean | null;
    robotsMeta: string | null;
    viewport: string | null;
    themeColor: string | null;
    generator: string | null;
    author: string | null;
    keywords: string | null;
    charset: string | null;
    og: {
      title: string | null;
      description: string | null;
      image: string | null;
      imageResolved: string | null;
      imageMeta: {
        status: number | null;
        contentType: string | null;
        byteLength: number | null;
        ok: boolean;
      } | null;
      url: string | null;
      type: string | null;
      siteName: string | null;
      locale: string | null;
      raw: { property: string; content: string }[];
    };
    twitter: {
      card: string | null;
      title: string | null;
      description: string | null;
      image: string | null;
      imageResolved: string | null;
      site: string | null;
      creator: string | null;
      raw: { name: string; content: string }[];
    };
    icons: {
      rel: string;
      href: string;
      sizes: string | null;
      type: string | null;
    }[];
    alternates: {
      hreflang: string | null;
      type: string | null;
      title: string | null;
      href: string;
    }[];
    resourceHints: {
      rel: string;
      href: string;
    }[];
    allMeta: {
      key: string;
      attrType: "name" | "property" | "http-equiv" | "charset" | "itemprop" | "other";
      content: string;
    }[];
    jsonLd: {
      type: string;
      valid: boolean;
      summary: string;
      raw: unknown;
    }[];
    headings: {
      counts: Record<"h1" | "h2" | "h3" | "h4" | "h5" | "h6", number>;
      items: { level: number; text: string }[];
    };
    links: {
      total: number;
      internal: number;
      external: number;
      mailto: number;
      tel: number;
      nofollow: number;
      insecureHttp: number;
      topExternalDomains: { domain: string; count: number }[];
      samples: {
        href: string;
        text: string;
        external: boolean;
        rel: string | null;
      }[];
    };
    assets: {
      scriptsTotal: number;
      externalScripts: number;
      inlineScripts: number;
      scriptDomains: { domain: string; count: number }[];
      scriptUrls: string[];
      stylesheetsTotal: number;
      stylesheetUrls: string[];
      imagesTotal: number;
      imagesMissingAlt: number;
      iframesTotal: number;
      iframeUrls: string[];
    };
    forms: {
      total: number;
      passwordInputs: number;
      externalActionForms: number;
      insecureActionForms: number;
      suspiciousExfilEndpoints: string[];
      items: {
        method: string;
        action: string | null;
        actionHost: string | null;
        isExternal: boolean;
        hasPassword: boolean;
        inputTypes: string[];
      }[];
    };
    manifest: {
      url: string;
      found: boolean;
      name: string | null;
      shortName: string | null;
      display: string | null;
      themeColor: string | null;
      backgroundColor: string | null;
      iconsCount: number;
    } | null;
    wellKnown: {
      robotsTxt: {
        found: boolean;
        status: number | null;
        sitemapUrls: string[];
        aiBotsBlocked: string[];
        aiBotsAllowed: string[];
        preview: string | null;
      };
      securityTxt: {
        found: boolean;
        status: number | null;
        contact: string[];
        expires: string | null;
        preview: string | null;
      };
      llmsTxt: {
        found: boolean;
        status: number | null;
        preview: string | null;
      };
      sitemapXml: {
        found: boolean;
        status: number | null;
        url: string;
      };
    };
  };
  techStack: {
    items: DetectedTech[];
    summaryByCategory: Record<string, string[]>;
  };
  infrastructure: {
    webServer: string | null;
    edgeProvider: string | null;
    edgePop: string | null;
    originPlatform: string | null;
    hostingSummaryKo: string;
    ipv6Supported: boolean;
    http3Supported: boolean;
    primaryIp: string | null;
    reverseDnsPtr: string | null;
    geoIp: {
      ip: string;
      version: "IPv4" | "IPv6";
      country: string | null;
      countryCode: string | null;
      flagEmoji: string | null;
      region: string | null;
      city: string | null;
      latitude: number | null;
      longitude: number | null;
      timezone: string | null;
      asn: number | null;
      org: string | null;
      isp: string | null;
      domain: string | null;
      cidr: string | null;
    } | null;
    allIps: {
      ip: string;
      family: "IPv4" | "IPv6";
      ptr: string | null;
    }[];
  };
  domain: {
    queriedDomain: string;
    found: boolean;
    source: string | null;
    registrar: string | null;
    registrarIanaId: string | null;
    registrarUrl: string | null;
    abuseEmail: string | null;
    abusePhone: string | null;
    createdAt: string | null;
    updatedAt: string | null;
    expiresAt: string | null;
    ageDays: number | null;
    ageHumanKo: string | null;
    expiresInDays: number | null;
    statuses: { raw: string; labelKo: string }[];
    nameservers: string[];
    dnssecSigned: boolean | null;
  };
  dns: {
    hostname: string;
    apexDomain: string;
    dnsProvider: string | null;
    mailProvider: string | null;
    dnssecValidated: boolean;
    records: {
      A: DnsRecordItem[];
      AAAA: DnsRecordItem[];
      CNAME: DnsRecordItem[];
      NS: DnsRecordItem[];
      MX: DnsRecordItem[];
      TXT: DnsRecordItem[];
      CAA: DnsRecordItem[];
      HTTPS: DnsRecordItem[];
      SOA: DnsRecordItem[];
    };
    mailSecurity: {
      hasMx: boolean;
      spfRaw: string | null;
      spfPolicy: "hardfail" | "softfail" | "neutral" | "allow_all" | "missing";
      dmarcRaw: string | null;
      dmarcPolicy: "reject" | "quarantine" | "none" | "missing";
      verifiedServices: string[];
    };
  };
  tls: {
    httpsActive: boolean;
    hstsEnabled: boolean;
    hstsMaxAge: number | null;
    hstsPreload: boolean;
    caaRestricted: boolean;
    caaIssuers: string[];
    ctCertificates: CtCertificateItem[];
  };
  securityAudit: SecurityAuditSection;
  mobileOptimization: MobileOptimizationSection;
}

export interface InspectApiResponse {
  ok: boolean;
  report?: InspectionReport;
  error?: string;
}
