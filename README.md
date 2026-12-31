# inspect.huny.dev

> **Live**: [https://inspect.huny.dev](https://inspect.huny.dev)

Cloudflare Workers + Workers Static Assets 기반 **URL 심층 포렌식 · OG/Meta · 모바일/태블릿 최적화 · 기술 스택 · 도메인(RDAP) · DNS · 보안 감사 · 피싱/스미싱 판독기**입니다.

브라우저로 의심스러운 URL에 직접 접속하지 않고도 Cloudflare Edge에서 비접촉으로 페이지 구조, 인프라, 도메인 등록 이력, DNS 레코드, 보안 태세 및 모바일·태블릿 반응형 최적화 수준을 해부해 구조화된 리포트로 보여줍니다.

---

## 주요 분석 항목

1. **피싱 · 스미싱 위협 판독 & 리다이렉트 추적**
   - 0~100 신뢰도 점수 및 위험 등급(`안전` ~ `심각`), 항목별 탐지 근거 제시
   - URL 구조 해부: 서브도메인 위장을 즉시 식별하도록 실제 등록 루트 도메인(`eTLD+1`, `.co.kr` 등 다중 접미사 지원) 강조 및 Punycode(`xn--`) 동형이의어(Homograph) 디코딩
   - 단축 URL(`bit.ly`, `vo.la`, `han.gl`, `me2.do` 등) 및 최대 8단계 HTTP 리다이렉트 + `<meta http-equiv="refresh">` / JS `location` 클라이언트 자동 이동 추적
   - 국내외 주요 브랜드(포털·금융·택배·공공기관·글로벌 테크) 사칭 대조, `.apk`/`.exe` 악성 파일 다운로드 유도 탐지, 초신규 등록 도메인(NRD) 경고, 외부 전송 및 Telegram Bot / Discord Webhook 유출 스크립트 `<form>` 감사
   - 매 홉 SSRF 및 DNS 리바인딩(사설/메타데이터 IP 해석) 사전 차단

2. **Open Graph · 소셜 카드 시뮬레이터 & 전체 Meta / SEO**
   - Cloudflare 네이티브 스트리밍 `HTMLRewriter` 기반 분석 (1.5MB 스트리밍 상한)
   - **카카오톡 · Slack/Discord · X Card · 문자(SMS)** 4종 공유 카드 실시간 미리보기 및 `og:image` 실제 HTTP 상태/용량/MIME 검증
   - 문서 내 모든 `<meta>` 태그 원문 검색 테이블, 파비콘 & PWA `manifest.json`, `JSON-LD`(Schema.org), 헤딩(`H1`~`H6`) 트리, 내·외부 링크 분포
   - `/robots.txt`(AI 크롤러 `GPTBot`·`ClaudeBot` 등 차단 현황 포함), `/sitemap.xml`, `/llms.txt`, `/.well-known/security.txt` 자동 점검

3. **모바일 · 태블릿 반응형 & UX 최적화 진단**
   - iPhone Mobile Safari `User-Agent` 별도 프로브를 통한 서빙 아키텍처 자동 구분 (`반응형 웹 RWD` / `모바일 전용 도메인 분기 m.*` / `동적 서빙` / `데스크톱 고정형`)
   - 인라인 `<style>` 및 외부 CSS 번들에서 `@media` 브레이크포인트(`px`·`rem`·`em`)를 추출해 **스마트폰(`≤640px`) · 태블릿(`641~1100px`) · 데스크톱(`>1100px`)** 3구간 스케일 바로 시각화
   - `viewport`(`width=device-width`), 핀치 줌(두 손가락 확대) 차단 여부, `@media (hover: hover)` 터치/마우스 분리, `dvh`/`svh`, 노치 `safe-area-inset`, 반응형 이미지(`srcset`/`picture`/`lazy`), `apple-touch-icon`·PWA·가상 키보드 입력 속성 종합 채점

4. **기술 스택 핑거프린팅 & 서버·호스팅 인프라 토폴로지**
   - HTTP 헤더·쿠키·DOM 속성·스크립트/CSS 번들·DNS CNAME 다중 시그니처로 13개 카테고리 기술 스택 및 탐지 근거 표시
   - Cloudflare 공식 Anycast IP 대역 대조 + 비-Cloudflare 대상에 대한 `cloudflare:sockets` 직접 TLS 소켓 `HEAD` 프로브로 Worker `fetch()` 프록시 왜곡 없는 **순수 원본 `Server` 헤더** 복원
   - 앞단 Edge/CDN POP 위치 ↔ 오리진 호스팅 분리 판별, Team Cymru DoH + RIPEstat 기반 GeoIP/ASN, 전체 IPv4/IPv6 및 역방향 DNS(`PTR`), HTTP/3 지원 여부

5. **도메인 등록기관(RDAP) · DNS 전체 레코드 · TLS 인증서 투명성(CT)**
   - RDAP 레지스트리 조회: 등록대행자(Registrar & IANA ID), 최초 등록일·도메인 연령·만료 잔여일, 한국어 번역 EPP 도메인 보호 상태, Abuse 신고 연락처
   - Cloudflare DoH 실시간 질의: `A`, `AAAA`, `CNAME`(다단계 체인 병합), `NS`, `MX`, `TXT`, `CAA`, `HTTPS`, `SOA` 전체 레코드, DNS/메일 제공자 식별, `SPF`·`DMARC`·`DNSSEC` 및 TXT 도메인 소유권 인증 서비스 배지
   - Certificate Transparency(CT) 발급 인증서 이력(발급 CA, 유효 기간, SAN 도메인 목록)

6. **기술 보안 감사(`A+` ~ `F`) & 리포트 내보내기**
   - `HTTPS/TLS`, `HSTS`(TLD 내장 Preload 포함), 디렉티브 단위 정밀 `CSP` 분석, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `COOP`/`CORP`/`Permissions-Policy` 및 `Set-Cookie` 보안 속성 감사
   - 원클릭 공유 링크 복사, **심층 보안·모바일 감사가 포함된 Markdown 리포트 복사**, **원본 JSON 다운로드(`securityAudit`, `mobileOptimization` 포함)**

---

## Public REST API

### `GET /api/inspect`

```bash
curl -sS "https://inspect.huny.dev/api/inspect?url=https://huny.dev" | jq .
```

- `url` (필수): 조사할 URL 또는 도메인
- `fresh=1` (선택): 45초 엣지 캐시를 우회하고 실시간 재수집 강제 실행

### `POST /api/inspect`

```bash
curl -sS -X POST "https://inspect.huny.dev/api/inspect" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://huny.dev", "fresh": true}'
```

---

## 로컬 개발 및 배포

```bash
npm install
npm run cf-typegen

# 프론트엔드(5194) 및 Worker(8794) 로컬 실행
npm run dev:worker
npm run dev:client

# 타입체크 + 프로덕션 빌드 + Cloudflare Workers 배포
npm run build
npm run deploy
```
