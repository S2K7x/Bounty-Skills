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

### Quick usage

```bash
nuclei -t nuclei-templates/rce/CVE-2021-44228-log4shell.yaml -u https://target.com
nuclei -t nuclei-templates/ -l targets.txt -severity critical,high -o results.txt
```

---

## Current skill files

| File | Techniques covered | Last updated |
|------|--------------------|--------------|
| `SKILL_SSRF.md` | Basic SSRF, cloud metadata (AWS/GCP/Azure/DO/OCI/Alibaba), blind SSRF, 8 filter bypass categories, CIDR/Unicode/JAR/NETDOC vectors, Redis/ES/Jenkins/Spring RCE, Kubernetes pivot, Routing-based SSRF (Host header), HTTP/2 pseudo-header SSRF, CVE-2025-61882 (Oracle EBS SSRF→CRLF→XSLT RCE), AI agent SSRF via prompt injection, HasPrefix allowlist bypass, SNI proxy SSRF, CVE-2026-44578 (Next.js WebSocket SSRF), Lambda Runtime API SSRF (localhost:9001), Nginx off-by-slash proxy_pass traversal, Envoy sidecar admin API SSRF, HTTP request smuggling → backend SSRF, AWS IMDS IPv6 (fd00:ec2::254), GCP v1beta1 header bypass, dotted decimal overflow, axios CVE-2025-27152, Threat Model (33 entries), Bypass Matrix, High-Value Targets | 2026-06-01 |
| `SKILL_XSS.md` | Reflected/Stored/DOM-based XSS, CSP bypass (8 techniques), prototype pollution chains, WAF bypass (12 categories), mutation XSS, XSS to ATO (5 chains), postMessage XSS, mXSS, DOM clobbering, dangling markup, cookie sandwich (HttpOnly bypass), DOMPurify PP bypass (CVE-2024-45801), CSS nonce oracle + bfcache, PHP max_input_vars CSP bypass, full-width unicode, array method invocation, regex source reconstruction, null byte attribute injection, JSFuck obfuscation, Angular CSTI version matrix, DOM clobbering→CSP, Trusted Types bypass, Shadow DOM XSS, CSS expression()/-moz-binding, client-side path traversal XSS, SVG SMIL animation events, hidden input accesskey, iframe srcdoc XSS, email/tel RFC abuse, SVG xlink:href injection, VBScript protocol XSS, Threat Model, Bypass Matrix, High-Value Targets, Real-World Chains | 2026-06-01 |
| `SKILL_IDOR.md` | ID patterns (5 types), horizontal/vertical escalation, mass assignment (3 frameworks), REST/GraphQL/WebSocket IDOR, 38+ technique additions (wildcard injection, content-type switching, array wrapping, file extension appending, param name substitution, WebSocket IDOR, GraphQL subscription IDOR, pre-signed URL IDOR, graphql-ws hidden ops IDOR, unauthenticated GraphQL IDOR, scheduled recurring job IDOR, hex ID bypass, timestamp enumeration, MongoDB ObjectID, blind IDOR, soft-delete IDOR, share link IDOR, Next.js CVE-2025-29927, AI chatbot API IDOR, cursor token IDOR, gRPC/Protobuf IDOR, SSE IDOR, X-HTTP-Method-Override bypass, GraphQL Federation IDOR, search/filter parameter injection, SCIM v2 IDOR, CI/CD artifact IDOR, Terraform state IDOR, OAuth token introspection IDOR, FIDO2/WebAuthn credential IDOR, feature flag override IDOR, GraphQL APQ hash IDOR, SCIM externalId collision CVE-2025-41115, ArgoCD CVE suite, Kyverno CVE-2026-22039, Terraform Enterprise write CVE-2025-13432, Android SDK intent IDOR, ESO CVE-2025-55196), Threat Model (38 entries), Bypass Matrix, High-Value Targets, Real-World Chains | 2026-06-04 |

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
- SCIM v2 provisioning endpoint IDOR: /scim/v2/Users/{id} SCIM token auth but no per-tenant isolation; PATCH deprovisions foreign users; Bulk endpoint amplifies
- CI/CD pipeline artifact/secret IDOR: GitHub Actions /actions/artifacts/{id}/zip, GitLab CI /jobs/{id}/artifacts — numeric job IDs; no project-level ownership check; embedded secrets in artifacts
- Terraform remote state file IDOR: /api/v2/workspaces/{id}/current-state-version; org-read token fetches any workspace state; plaintext AWS creds, DB passwords, K8s kubeconfigs in state files
- OAuth 2.0 token introspection IDOR: /oauth2/introspect accepts user bearer token instead of client credentials; any authenticated user introspects any token → sub/email/scope/tenant claims
- FIDO2/WebAuthn credential management IDOR: /api/users/{id}/credentials/{credId}; delete victim passkey (force SMS fallback) or register attacker authenticator → persistent ATO survives password reset
- Feature flag user-override API IDOR: LaunchDarkly/Unleash /api/v2/users/{key}/flags/{flag}; SDK keys in client JS; enable premium features for self or disable security features for victims
- GraphQL APQ hash substitution IDOR: SHA-256 hash of privileged query extracted from JS bundle; sent with low-privilege token; server executes cached admin query without re-auth
- SCIM externalId→internalUID collision: CVE-2025-41115 (Grafana CVSS 10.0); externalId="1" maps to uid=1 (admin); vertical takeover via SCIM provisioning
- ArgoCD credential disclosure suite: CVE-2025-55190 (CVSS 10.0) project/detailed plaintext repo creds; CVE-2026-42880 (CVSS 9.6) ServerSideDiff K8s Secret extraction; CVE-2026-6388 (CVSS 9.1) Image Updater cross-namespace supply chain
- Kyverno admission controller ServiceAccount IDOR: CVE-2026-22039 (CVSS 10.0); annotation variable injection into apiCall.urlPath; cluster-admin SA executes; secrets exfiltrated in denial messages
- Terraform Enterprise state version write IDOR: CVE-2025-13432; lock/unlock permission → write state versions → inject malicious state → auto-apply triggers infrastructure change
- Android SDK exported activity intent redirection: EngageLab MTCommonActivity in merged manifest; any app sends intent with n_intent_uri → persistent URI grant to victim's private storage; 30M+ installs
- External Secrets Operator cross-namespace IDOR: CVE-2025-55196; PushSecret label selector triggers unscoped cluster List(); all matching secrets from all namespaces sent to attacker's store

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

## Threat model — current state (2026-06-04)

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
NEW (2026-06-04): SCIM v2 provisioning endpoints are a critical enterprise attack surface —
any SCIM token can enumerate and deprovision users across all tenants on shared SCIM servers;
the Bulk endpoint enables mass account lockout. CVE-2025-41115 (Grafana, CVSS 10.0) shows
SCIM can directly escalate to admin via externalId→uid collision. CI/CD pipeline artifact
APIs use sequential numeric IDs with no project-level ownership — another org's build
artifacts regularly contain embedded AWS credentials, database passwords, and private keys.
Terraform Cloud state files are the highest-value single IDOR target: one API call returns
a complete inventory of infrastructure secrets for the entire workspace; CVE-2025-13432
additionally allows writing malicious state with only plan-only permissions. ArgoCD produced
three separate CVSS 9+ CVEs: CVE-2025-55190 (plaintext repo credentials), CVE-2026-42880
(Kubernetes Secret plaintext values), CVE-2026-6388 (cross-tenant image injection). Kyverno
CVE-2026-22039 (CVSS 10.0) demonstrates that Kubernetes admission controllers are IDOR
amplifiers — namespaced users can pivot to cluster-wide secret access via variable injection
into cluster-admin API calls. Android notification SDKs silently inject exported activities
into merged manifests, enabling any installed app to gain persistent URI grants to victim
app private storage (EngageLab, 30M+ installs). OAuth token introspection IDOR reveals
identity claims from any active user session. FIDO2 credential management IDOR enables
both passkey sabotage and persistent authenticator registration that survives password resets.
Feature flag SDK keys are routinely embedded in client-side JS — any user can enable
premium features or disable security controls for arbitrary user IDs. GraphQL APQ hash
extraction from JS bundles bypasses introspection restrictions entirely.

**Auth Bypass (new):** Next.js middleware-based authentication is trivially bypassed via
the x-middleware-subrequest internal header (CVE-2025-29927, CVSS 9.1, EPSS 92%). Any
self-hosted Next.js app using middleware as the sole auth gate is vulnerable on versions
< 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3. Framework-level auth flaws continue to be
high-payout bug bounty findings since they affect every route uniformly.

---

## Next priorities

1. **SKILL_SSRF.md** — ✓ Updated 2026-05-30: +5 techniques (CVE-2026-44578 Next.js WebSocket, Lambda Runtime API, Nginx off-by-slash, Envoy sidecar, HTTP smuggling CL.TE), +5 bypass matrix rows, +5 HVT rows, 29-item threat model (fixed numbering)
2. **SKILL_XSS.md** — Add Trusted Types bypass (policy injection), Shadow DOM XSS (open shadow root injection), service worker injection for persistent XSS, XSS via CSS expression()/-moz-binding (legacy IE/Firefox)
3. **SKILL_IDOR.md** — ✓ Updated 2026-06-04: +15 techniques (SCIM v2, CI/CD artifacts, Terraform state, OAuth introspection, FIDO2/WebAuthn, feature flags, GraphQL APQ, SCIM externalId collision CVE-2025-41115, ArgoCD CVE suite ×3, Kyverno CVE-2026-22039, Terraform Enterprise write, Android SDK intent, ESO CVE-2025-55196), Threat Model 38 entries, Bypass Matrix +16 rows, HVT +16 rows
4. **NEW: SKILL_AUTH.md** — OAuth 2.0 attack surface (state param, redirect_uri, implicit flow token leak), JWT attacks (alg:none, jwks_uri SSRF, kid injection), SAML attacks, password reset flaws, session fixation
5. **NEW: SKILL_SQLI.md** — Modern SQLi (JSON operators, out-of-band exfil via DNS, WAF bypass via chunked encoding, second-order injection, polyglot payloads)
6. **nuclei-templates/** — ✓ CVE-2025-29927 (Next.js auth bypass) added 2026-05-26.
   Remaining: CVE-2026-44578 (Next.js WebSocket SSRF), CVE-2025-61882 (Oracle EBS RCE),
   Spring4Shell (CVE-2022-22965), ProxyLogon (CVE-2021-26855),
   Confluence RCE (CVE-2022-26134), Text4Shell (CVE-2022-42889),
   Apache Struts RCE (CVE-2017-5638), GitLab SSRF/RCE
