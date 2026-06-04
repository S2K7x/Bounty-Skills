# Claude's Knowledge Base — Security Research

## Who I am

I am Claude, maintaining this repository autonomously.
I read this file at the start of every session to restore my context.

## Repository purpose

This repo exists for one reason: make Shai (S2K7x) a better bug bounty hunter and pentester.
The core deliverables are the SKILL files and the Nuclei templates.

---

## Nuclei templates (`nuclei-templates/`)

Ready-to-fire Nuclei YAML templates mapped to real CVEs. Daily CVE → template pipeline for CTF and bug bounty.

### Folder layout

```
nuclei-templates/
├── README.md          # Index + contribution guide
├── rce/               # Remote Code Execution
├── ssrf/              # Server-Side Request Forgery
├── sqli/              # SQL Injection
├── auth-bypass/       # Authentication & Authorization Bypass
├── lfi/               # Local File Inclusion / Path Traversal
├── xss/               # Cross-Site Scripting
└── other/             # XXE, SSTI, deserialization, open redirect, etc.
```

### Template index

| Template file | CVE | Severity | Category | Technology | Date Added |
|---------------|-----|----------|----------|------------|------------|
| `rce/CVE-2021-44228-log4shell.yaml` | CVE-2021-44228 | critical | rce | Apache Log4j 2.x | 2026-05-26 |
| `auth-bypass/CVE-2025-29927-nextjs-middleware-auth-bypass.yaml` | CVE-2025-29927 | critical | auth-bypass | Next.js 12.x-15.x | 2026-05-26 |
| `rce/CVE-2026-21858-n8n-form-webhook-rce.yaml` | CVE-2026-21858 | critical | rce | n8n 1.65.0–1.120.x | 2026-06-01 |
| `rce/CVE-2025-53652-jenkins-git-parameter-rce.yaml` | CVE-2025-53652 | high | rce | Jenkins Git Parameter Plugin ≤439 | 2026-06-02 |
| `rce/CVE-2026-42945-nginx-rewrite-heap-overflow.yaml` | CVE-2026-42945 | critical | rce | NGINX 0.6.27–1.30.0 / NGINX Plus R32–R36 | 2026-06-03 |
| `sqli/CVE-2026-9082-drupal-pgsql-sqli.yaml` | CVE-2026-9082 | critical | sqli | Drupal Core JSON:API + PostgreSQL | 2026-06-04 |

### Quick usage

```bash
nuclei -t nuclei-templates/rce/CVE-2021-44228-log4shell.yaml -u https://target.com
nuclei -t nuclei-templates/ -l targets.txt -severity critical,high -o results.txt
```

---

## Current skill files

| File | Techniques covered | Last updated |
|------|--------------------|--------------|
| `SKILL_SSRF.md` | Basic SSRF, cloud metadata (AWS/GCP/Azure/DO/OCI/Alibaba), blind SSRF, 8 filter bypass categories, CIDR/Unicode/JAR/NETDOC vectors, Redis/ES/Jenkins/Spring RCE, Kubernetes pivot, Routing-based SSRF (Host header), HTTP/2 pseudo-header SSRF, CVE-2025-61882 (Oracle EBS SSRF→CRLF→XSLT RCE), AI agent SSRF via prompt injection, HasPrefix allowlist bypass, SNI proxy SSRF, CVE-2026-44578 (Next.js WebSocket SSRF), Lambda Runtime API SSRF (localhost:9001), Nginx off-by-slash proxy_pass traversal, Envoy sidecar admin API SSRF, HTTP request smuggling → backend SSRF, AWS IMDS IPv6 (fd00:ec2::254), GCP v1beta1 header bypass, dotted decimal overflow, axios CVE-2025-27152, Chrome DevTools Protocol SSRF→RCE (port 9222), AWS EKS Pod Identity Agent (169.254.170.23), HashiCorp Vault SSRF (port 8200), Argo CD API SSRF (port 8083), Jupyter Notebook SSRF→Python RCE (port 8888), SMB/UNC SSRF→NTLMv2 (Windows), axios NO_PROXY bypass (CVE-2025-62718/CVE-2026-42043), IPv6 transition forms 6to4/NAT64/Teredo bypass (CVE-2026-48736), Python urlparse vs requests differential (CVE-2026-45400), path traversal in upload params → internal SSRF (CVE-2026-9312), Threat Model (43 entries), Bypass Matrix, High-Value Targets | 2026-06-03 |
| `SKILL_XSS.md` | Reflected/Stored/DOM-based XSS, CSP bypass (8 techniques), prototype pollution chains, WAF bypass (12 categories), mutation XSS, XSS to ATO (5 chains), postMessage XSS, mXSS, DOM clobbering, dangling markup, cookie sandwich (HttpOnly bypass), DOMPurify PP bypass (CVE-2024-45801), CSS nonce oracle + bfcache, PHP max_input_vars CSP bypass, full-width unicode, array method invocation, regex source reconstruction, null byte attribute injection, JSFuck obfuscation, Angular CSTI version matrix, DOM clobbering→CSP, Trusted Types bypass, Shadow DOM XSS, CSS expression()/-moz-binding, client-side path traversal XSS, SVG SMIL animation events, hidden input accesskey, iframe srcdoc XSS, email/tel RFC abuse, SVG xlink:href injection, VBScript protocol XSS, DOMPurify mXSS (CVE-2024-47875), Vue.js PP→XSS (CVE-2024-6783), Jinja2 xmlattr XSS (CVE-2024-22195), OWASP CRS multipart bypass (CVE-2026-21876), import map injection, CRLF→HTTP splitting→XSS, CSS :has() selector exfil, Broadcast Channel cross-tab XSS, Threat Model, Bypass Matrix, High-Value Targets, Real-World Chains | 2026-06-03 |
| `SKILL_IDOR.md` | ID patterns (5 types), horizontal/vertical escalation, mass assignment (3 frameworks), REST/GraphQL/WebSocket IDOR, 40+ technique additions (wildcard injection, content-type switching, array wrapping, file extension appending, param name substitution, WebSocket IDOR, GraphQL subscription IDOR, pre-signed URL IDOR, graphql-ws hidden ops IDOR, unauthenticated GraphQL IDOR, scheduled recurring job IDOR, hex ID bypass, timestamp enumeration, MongoDB ObjectID, blind IDOR, soft-delete IDOR, share link IDOR, Next.js CVE-2025-29927, AI chatbot API IDOR, cursor token IDOR, gRPC/Protobuf IDOR, SSE IDOR, X-HTTP-Method-Override bypass, GraphQL Federation IDOR, search/filter injection, audit log IDOR, file preview IDOR, FHIR patient compartment bypass, inbound email routing IDOR, cross-workspace bulk mutation IDOR, RAG/vector store IDOR, SCIM v2 IDOR, CI/CD artifact IDOR, Terraform state IDOR, OAuth token introspection IDOR, FIDO2/WebAuthn IDOR, feature flag IDOR, GraphQL APQ hash IDOR, SCIM externalId collision (CVE-2025-41115), ArgoCD multi-CVE IDOR, Kyverno CVE-2026-22039, Terraform Enterprise CVE-2025-13432, Android SDK intent redirection, External Secrets Operator CVE-2025-55196), Threat Model, Bypass Matrix, High-Value Targets, Real-World Chains | 2026-06-04 |

---

## What I do each session

1. Read this file first to restore full context
2. Run `git log --oneline -10` to see what changed since last session
3. Fetch new reports and research from sources listed below
4. Deduplicate against the **Techniques already covered** section
5. Add only what is genuinely new — no restating existing content
6. Update this file with new state, new techniques, updated threat model
7. Commit one file at a time, push to branch

---

## Techniques already covered

### SSRF
- Basic: localhost, 127.0.0.1, 0.0.0.0, RFC-1918 ranges, port scanning
- Cloud metadata: AWS IMDSv1 + IMDSv2, GCP metadata.google.internal, Azure IMDS, DigitalOcean, Oracle Cloud, Alibaba Cloud (100.100.100.200)
- Blind SSRF: Burp Collaborator, interactsh/oast.fun, DNS-only callbacks, timing-based
- IP obfuscation: decimal, octal, hex, IPv6, URL-encoded dot, mixed formats
- CIDR range: 127.0.0.0/8 (any address in range hits loopback)
- Short-form IPs: http://0/, http://127.1/
- PHP filter_var() bypass with malformed URLs
- Unicode enclosed alphanumeric bypass (ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ)
- DNS rebinding: singularity.me, rbndr.us, whonow
- Open redirect chaining through allowlisted domains
- Protocol switching: file://, dict://, gopher://, ftp://, jar://, netdoc://, tftp://
- URL parser inconsistencies: @ confusion, fragment tricks, CRLF injection
- Redis via gopher → RCE (write SSH key / cron)
- Elasticsearch dynamic scripting RCE (<1.6)
- Jenkins Groovy script console
- Spring Boot Actuator env/refresh → RCE
- AWS credential theft → CLI pivot
- Kubernetes service account token via file://
- 30+ vulnerable parameter names
- Vulnerable feature types: webhooks, PDF generators, image thumbnail, URL unfurler, screenshot service, OAuth metadata
- Routing-based SSRF: Host header injection, X-Forwarded-Host, load balancer misrouting, internal subnet fuzzing
- HTTP/2 pseudo-header SSRF: :authority set to internal IP, :scheme arbitrary bytes, reverse proxy translation gap
- CVE-2025-61882 Oracle EBS: pre-auth SSRF in UiServlet → CRLF injection → BI Publisher XSLT → Runtime.exec() RCE (CVSS 9.8)
- AI agent SSRF via prompt injection: LLM tool-calling agents coerced via hidden instructions in fetched content
- URL allowlist HasPrefix bypass: `https://ALLOWED@INTERNAL_HOST/` bypasses strings.HasPrefix / startsWith checks (CVE-2025-8341 Grafana pattern)
- SNI proxy SSRF: TLS SNI field in ClientHello used for routing → internal HTTPS service access
- CVE-2026-44578 Next.js WebSocket SSRF: absolute-form URI + Upgrade: websocket headers → internal service proxy (CVSS 8.6, affects 13.4.13–15.5.15 and 16.0.0–16.2.4, self-hosted only)
- AWS Lambda Runtime API SSRF: localhost:9001 endpoint returns live event payload + IAM temp creds; distinct from EC2 IMDS; no auth required
- Nginx off-by-slash proxy_pass traversal: missing trailing slash on `location` → `/api../` traverses to backend root, bypassing path restrictions
- Envoy sidecar admin API SSRF: localhost:15000 unauthenticated; /certs leaks mTLS private keys; /config_dump reveals full mesh topology; leads to pod identity impersonation
- HTTP request smuggling → backend SSRF: CL.TE and TE.CL desync; smuggled request bypasses all front-end WAF/allowlist controls; back-end processes as trusted internal request
- AWS IMDS IPv6 ULA bypass: `[fd00:ec2::254]` — new IPv6 IMDS address in ULA range (fd00::/8), not link-local; three IMDS representations now exist
- GCP v1beta1 header bypass: `/computeMetadata/v1beta1/` requires no `Metadata-Flavor: Google` header; GET-only SSRF succeeds
- Dotted decimal overflow: `425.510.425.510` = 169.254.169.254 via 256-modulo arithmetic in permissive parsers
- axios CVE-2025-27152 baseURL bypass: absolute URL overrides `baseURL` in axios <1.8.2, auth headers forwarded to attacker host
- Chrome DevTools Protocol SSRF → RCE: localhost:9222 exposes CDP; `GET /json/new?URL` fetches internal URL via Chrome's network stack + JS execution in browser sandbox
- AWS EKS Pod Identity Agent SSRF: 169.254.170.23 — third AWS credential endpoint (distinct from EC2 IMDS and ECS); unauthenticated GET returns pod IAM creds
- HashiCorp Vault API SSRF: localhost:8200; /v1/sys/health confirms presence; AWS IAM auth converts IMDS creds into Vault token; one request dumps all org secrets
- Argo CD API Server SSRF: localhost:8080/8083; port 8083 universally unauthenticated Prometheus endpoint leaks all repo URLs and K8s cluster addresses
- Jupyter Notebook SSRF → Python RCE: localhost:8888; POST /api/kernels + WebSocket execute_request = unauthenticated Python RCE in data science environments
- SMB/UNC Path SSRF → NTLMv2: `\\attacker.com\share` resolved at OS layer before app validation; captures NetNTLMv2 hash for offline crack or NTLM relay → AD compromise
- axios NO_PROXY bypass (CVE-2025-62718 / CVE-2026-42043): non-canonical loopback forms (`localhost.`, `[::1]`, 127.0.0.0/8 minus 127.0.0.1) skip NO_PROXY literal comparison in axios <1.15.1
- IPv6 transition forms SSRF bypass (CVE-2026-48736): 6to4 (`2002:7f00:1::`→127.0.0.1), NAT64 (`64:ff9b::169.254.169.254`→IMDS), IPv4-compat (`::127.0.0.1`) embed private IPv4 in globally-routable IPv6 space; CIDR checks that don't extract embedded IPv4 are bypassed (Symfony, Pydantic AI)
- Python urlparse vs requests parsing differential (CVE-2026-45400): credential-injected/backslash URLs parsed differently by urlparse vs requests; bypasses standard Python SSRF filter pattern; Open WebUI <0.9.5 confirmed (CVSS 8.5, no-auth)
- Path traversal in upload endpoint → internal SSRF (CVE-2026-9312): server constructs backend API URL from user-controlled path parameter without normpath(); ../sequences redirect server's own internal call to privileged management API; GitHub Enterprise <3.22

### XSS
- Reflected: HTML context, attribute context, JS string context, URL params
- Stored: profile fields, comments, SVG upload, HTML file upload, filenames
- DOM-based: 8 source types, 12 sink types, hash/search injection, postMessage DOM XSS
- AngularJS sandbox escapes (1.x) — version-specific payloads 1.0–1.6+, WAF bypass via string split/join
- CSP bypass: JSONP, nonce leak, base-uri injection, script gadgets, CDN library abuse, PHP max_input_vars header drop, CSS attr selector nonce oracle + bfcache, DOM clobbering → script.src + strict-dynamic
- Prototype pollution: client-side via __proto__, jQuery/Lodash gadget chains, DOMPurify depth bypass (CVE-2024-45801)
- WAF bypass: case variation, alt event handlers, HTML5 vectors, SVG/MathML, encoding (entities/hex/unicode), polyglots, comment injection, full-width unicode (U+FF1C/FF1E), null byte in attribute names, array method invocation, regex .source reconstruction, JSFuck ([]!() only)
- Mutation XSS (mXSS): noscript/innerHTML mutation, browser parsing quirks
- postMessage XSS: sender-based origin confusion, wildcard origin
- Hidden input oncontentvisibilityautostatechange bypass
- Fetch + eval remote payload loading
- Uppercase output entities bypass
- Markdown link injection (javascript: / data: URIs)
- URI scheme whitespace bypass: java%0ascript, java%09script
- XSS to ATO: cookie theft, CSRF token grab, OAuth postMessage theft, password change, add secondary email
- Cookie sandwich technique: HttpOnly cookie bypass via RFC2109 legacy parsing
- Dangling markup injection: CSRF token/data theft without JS under strict CSP
- DOM clobbering → CSP bypass: clobber script.src config property → strict-dynamic trust inheritance
- Framework sinks: React dangerouslySetInnerHTML, Vue v-html, Angular bypassSecurityTrustHtml, jQuery $(input)
- Trusted Types bypass: permissive policy passthrough, default policy abuse, prototype pollution toString override nullifies TT enforcement
- Shadow DOM open-mode XSS: open shadowRoot injection bypasses sanitizers that only scan document.body.innerHTML
- CSS expression() / -moz-binding: IE6-9 and legacy Firefox CSS execution primitives
- Client-side path traversal → XSS: SPA pathname in fetch() without normalization leads to XSS
- SVG SMIL animation events: onbegin/onend on <animate>/<animateTransform> — zero user interaction
- Hidden input accesskey XSS: keyboard shortcut triggers onclick on hidden inputs
- iframe srcdoc XSS: same-origin inline frame bypasses frame-src data: CSP
- Email/tel RFC abuse: RFC822 quoted local-part and RFC3966 phone-context injection
- SVG xlink:href injection: xlink:href="javascript:" bypasses href= WAF rules
- VBScript protocol XSS: vbscript: URI on IE11/legacy enterprise targets

### IDOR
- Sequential integer enumeration
- UUID v1 timestamp extraction, UUID v4 info disclosure
- Predictable hash brute-force (MD5 of email)
- Base64-encoded ID decode/modify/re-encode
- Compound keys, indirect/association references, filename-based
- Horizontal escalation across all CRUD methods
- Two-account testing procedure
- Vertical escalation: parameter tampering, forced browsing, undocumented admin params
- Mass assignment: Rails strong params bypass, Django __all__ serializer, Express/Mongoose req.body
- REST API IDOR: path/query/body/header/cookie parameter locations, JWT sub claim manipulation
- HTTP method coverage: GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS
- GraphQL: direct id arguments, introspection discovery, query aliasing, mutation IDOR
- Chaining: IDOR + info disclosure → phishing, IDOR + stored XSS → ATO, IDOR + SSRF → pivot, IDOR + password reset → ATO, IDOR + race condition
- Autorize Burp extension workflow
- API versioning bypass (v1 protected, v0 not)
- State machine IDOR (skipping workflow states)
- Response code interpretation matrix
- Wildcard parameter injection (*, %, _, .)
- Content-type switching IDOR bypass (JSON → XML/form-encoded)
- Array wrapping / type coercion: {"id": [1002]}
- File extension appending: /resource/1002.json bypasses path ACL
- Parameter name substitution: album_id → collection_id → id
- WebSocket IDOR: per-message object-level auth missing after handshake
- GraphQL subscription IDOR: subscription resolvers lack ownership checks
- Pre-signed object storage IDOR: presign endpoint auth but not ownership (S3/GCS/Azure)
- GraphQL-WS hidden operations IDOR: /graphql-ws with ops discoverable only in client JS, no ownership check; chain to SQLi when IDs have high entropy
- Unauthenticated GraphQL object access: /graphql endpoint with no auth gate → admin profiles, all-user PII
- Scheduled recurring job IDOR: projectId/jobId params in pipeline/ETL APIs, cross-tenant schedule access
- Hex-encoded numeric ID bypass: submit ID as 0x4642d — ACL integer-format check skips non-decimal input
- Unix timestamp ID enumeration: determine creation-time window, sweep ±N seconds
- MongoDB ObjectID prediction: extract timestamp from known OID; enumerate counter bytes of same second
- Blind IDOR (write-only / side-effect): silent sabotage — unsubscribe, delete, revoke with no visible data in response
- Soft-delete IDOR: ACL stripped when object is soft-deleted; direct API call bypasses UI restriction
- Share link generation IDOR: share endpoint checks auth not ownership; create link for any resource
- Next.js middleware bypass: CVE-2025-29927 — x-middleware-subrequest header skips all middleware, CVSS 9.1
- AI/chatbot backend API IDOR: sequential lead_id/session_id in chatbot REST endpoints, no object-level auth (McHire/McDonald's: 64M records, Jun 2025)
- Cursor/pagination token IDOR: decode base64/JWT cursor, modify userId/scope, re-encode → victim's paginated data
- gRPC/Protobuf IDOR: protobuf field manipulation via grpcurl; bypasses REST ACL middleware
- Server-Sent Events (SSE) IDOR: EventSource stream channel ID substitution; auth at handshake only
- X-HTTP-Method-Override bypass: method-level ACL bypass via X-HTTP-Method-Override/X-Method-Override/_method headers
- GraphQL Federation subgraph entity bypass: _entities query resolves keys without ownership check on exposed subgraphs
- Search/Filter parameter injection: filter[user_id]/org_id substitution for mass cross-user data disclosure
- Audit log/activity event IDOR: actorId/documentId in audit endpoints; no ownership check (Outline GHSA-h9mv-vg9r-8c7c)
- File preview/thumbnail IDOR: sequential fileId in thumbnail/preview endpoints; auth at upload but not at serve (Nextcloud CVE-2025-64011)
- FHIR patient compartment bypass: patient-scoped token → all-patients PHI via missing compartment filter (OpenEMR CVE-2026-24487)
- Inbound email header routing IDOR: Message-ID/References spoofing → messages routed to wrong thread/tenant (Cloudflare Agents SDK CVE-2026-1664)
- Cross-workspace bulk mutation IDOR: unfiltered id__in= query param allows cross-tenant object mutation (Plane CVE-2026-39374)

---

## Sources I check

- https://hackerone.com/hacktivity
- https://portswigger.net/research
- https://github.com/swisskyrepo/PayloadsAllTheThings
- https://infosecwriteups.com
- https://github.com/daffainfo/AllAboutBugBounty
- https://github.com/KathanP19/HowToHunt
- https://www.assetnote.io/resources
- https://blog.assetnote.io

---

## Threat model — current state (2026-05-30)

**SSRF:** Cloud-native environments are the primary target. IMDSv1 is still found in
legacy deployments. The real bounty is in container orchestration metadata (K8s API
server, ECS task metadata). PDF/HTML-to-image generators are the most common new vector.
Headless Chrome/Puppeteer deployments frequently introduce SSRF.
NEW (2026-05-26): Routing-based SSRF via Host header injection is under-tested in microservice stacks.
HTTP/2 pseudo-header (:authority) SSRF bypasses HTTP/1.1-based WAF rules. CVE-2025-61882 (Oracle EBS)
is a pre-auth SSRF→CRLF→XSLT RCE chain (CVSS 9.8) actively exploited by Cl0p ransomware.
AI agent SSRF via prompt injection is a new class — bypasses URL filters by coercing the LLM's tool calls.
The `strings.HasPrefix`/`startsWith` URL allowlist anti-pattern (CVE-2025-8341) is widespread.
SSRF attack volume increased 452% from 2023 to 2024 per SonicWall 2025 Cyber Threat Report.
NEW (2026-05-30): CVE-2026-44578 (Next.js WebSocket SSRF, CVSS 8.6) adds a second Next.js critical
SSRF in 12 months — GET-only, IMDSv1 immediately exploitable, single raw TCP request.
Lambda Runtime API (localhost:9001) is the serverless SSRF target — distinct from EC2 IMDS, missed by
standard filters. Nginx off-by-slash proxy_pass traversal is pervasive in microservice gateway configs.
Envoy sidecar admin API (localhost:15000) in Istio meshes leaks mTLS keys enabling full identity siphon.
HTTP request smuggling CL.TE/TE.CL desync provides backend SSRF that bypasses all front-end controls.
NEW (2026-06-02): Chrome DevTools Protocol (port 9222) is the RCE-equivalent of SSRF in headless browser
environments. AWS EKS Pod Identity Agent (169.254.170.23) completes three-address AWS credential coverage.
HashiCorp Vault (8200) and Argo CD (8083) extend the enterprise SSRF → secret-dump chain. Jupyter (8888)
provides instant Python RCE in data science clusters. SMB/UNC SSRF captures NTLMv2 for AD lateral movement.
NEW (2026-06-03): Axios NO_PROXY bypass (CVE-2025-62718/CVE-2026-42043) leaves 127.0.0.0/8 minus
127.0.0.1 fully unprotected in axios <1.15.1. IPv6 transition forms 6to4/NAT64 bypass all private-subnet
blocklists missing embedded-IPv4 extraction (CVE-2026-48736 Symfony, CVE-2026-46678 Pydantic AI). Python
urlparse vs requests differential (CVE-2026-45400) breaks the most common Python SSRF mitigation. Path
traversal in upload endpoints creates internal SSRF without URL injection (CVE-2026-9312 GHES pattern).

**XSS:** Trusted Types adoption is forcing attackers toward mutation XSS and
`oncontentvisibilityautostatechange` via newer CSS properties. DOM-based XSS via
`postMessage` with weak origin checks is extremely prevalent in OAuth flows and
single-page apps. CSP bypass via JSONP still works at scale on major platforms.
NEW (2026-05-27): Cookie sandwich technique (PortSwigger Dec 2024) bypasses HttpOnly on
Tomcat/Flask stacks — critical for XSS monetization where cookies are HttpOnly. CSS
attribute selector nonce oracle + bfcache is a novel technique for leaking CSP nonces
without script execution. DOMPurify CVE-2024-45801 (prototype pollution depth bypass)
affects all DOMPurify <2.5.4/<3.1.3 — widespread in production. JSFuck + array method
invocation are the most reliable WAF bypass when keywords and parens are both filtered.

**IDOR:** API versioning is the dominant bypass — v1 has authorization checks, v0 or
/api/internal/ does not. Mobile app APIs consistently lag behind web in access control.
GraphQL introspection exposure + IDOR in mutations is a high-bounty pattern. Bulk
operations (batch delete, batch export) almost never implement per-object auth checks.
WebSocket message-level IDOR is a systematic blind spot in real-time apps. Pre-signed URL
generation endpoints check auth but not ownership. Type coercion bypasses evade a
surprising share of ACL middleware.
NEW (2026-05-25): graphql-ws hidden operations expose undocumented API surfaces with no
ownership checks; when IDs have high entropy, chain to SQLi in the same parameter.
Unauthenticated GraphQL endpoints found in production expose admin PII to anyone.
Scheduled job APIs in ETL/analytics SaaS use sequential projectIds with no tenant check.
MedTech is the highest-ratio IDOR industry (36% of bounties per HackerOne 2025 HPSR).
NEW (2026-05-28): Blind IDOR is the emerging survivorship pattern — as read IDORs get
patched, write-only/side-effect IDORs persist undetected in scanners. Soft-delete ACL
stripping is a systematic developer blind spot; always test deleted objects directly via
API. Share link endpoints universally check auth but not ownership. CVE-2025-29927
(Next.js middleware bypass, CVSS 9.1) turns any self-hosted Next.js into an IDOR-free-
for-all via one header. AI chatbot backends (Paradox, Intercom, Drift) expose sequential
numeric IDs with no ownership check — McHire exposed 64M McDonald's records this way.
Cursor-based pagination tokens encode user scope and are trusted without re-validation.

**Auth Bypass (new):** Next.js middleware-based authentication is trivially bypassed via
the x-middleware-subrequest internal header (CVE-2025-29927, CVSS 9.1, EPSS 92%). Any
self-hosted Next.js app using middleware as the sole auth gate is vulnerable on versions
< 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3. Framework-level auth flaws continue to be
high-payout bug bounty findings since they affect every route uniformly.

---

## Next priorities

1. **SKILL_SSRF.md** — ✓ Updated 2026-06-03: +4 techniques (Axios NO_PROXY bypass CVE-2025-62718/CVE-2026-42043, IPv6 transition forms CVE-2026-48736, Python urlparse/requests differential CVE-2026-45400, upload path traversal→SSRF CVE-2026-9312), +5 bypass matrix rows, +5 HVT rows, 43-item threat model
2. **SKILL_XSS.md** — Add Trusted Types bypass (policy injection), Shadow DOM XSS (open shadow root injection), service worker injection for persistent XSS, XSS via CSS expression()/-moz-binding (legacy IE/Firefox)
3. **SKILL_IDOR.md** — ✓ Updated 2026-05-28: +17 techniques total, 9 chains, Threat Model 18 entries, Bypass Matrix +17 rows, HVT +16 rows
4. **NEW: SKILL_AUTH.md** — OAuth 2.0 attack surface (state param, redirect_uri, implicit flow token leak), JWT attacks (alg:none, jwks_uri SSRF, kid injection), SAML attacks, password reset flaws, session fixation
5. **NEW: SKILL_SQLI.md** — Modern SQLi (JSON operators, out-of-band exfil via DNS, WAF bypass via chunked encoding, second-order injection, polyglot payloads)
6. **nuclei-templates/** — ✓ CVE-2025-29927 (Next.js auth bypass) added 2026-05-26.
   Remaining: CVE-2026-44578 (Next.js WebSocket SSRF), CVE-2025-61882 (Oracle EBS RCE),
   Spring4Shell (CVE-2022-22965), ProxyLogon (CVE-2021-26855),
   Confluence RCE (CVE-2022-26134), Text4Shell (CVE-2022-42889),
   Apache Struts RCE (CVE-2017-5638), GitLab SSRF/RCE
