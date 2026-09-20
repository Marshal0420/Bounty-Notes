# Testable Hypotheses: OWASP Juice Shop (http://localhost:3000)

**Source:** [`juice-shop-recon.md`](./juice-shop-recon.md) (katana + ffuf + nmap, 2026-09-20)
**Methodology references:** `methodology/` currently contains only this recon note and `.gitkeep` placeholders — there are no existing per-vuln-class methodology files (e.g. `idor.md`, `broken-access-control.md`, `open-redirect.md`) to cite yet. Each hypothesis below is reasoned from the recon evidence plus general knowledge of the vuln class. Worth spinning up dedicated methodology files for classes 1–2 (broken access control / IDOR) once these are confirmed, since they'll recur across targets.

Ranked by likelihood × impact, highest first.

---

## 1. Broken (Function-Level) Access Control — `GET /api/Users`

- **Endpoint / parameter:** `GET /api/Users` (Sequelize REST resource, no path param — the bare collection endpoint). No query param needed for the base test.
- **Vulnerability class:** Broken Access Control / Broken Function-Level Authorization (BFLA) — sensitive admin-only resource reachable without proper role enforcement.
- **Why promising:**
  - Recon confirmed `/api/Users` as a live Sequelize CRUD endpoint (`methodology/juice-shop-recon.md`, "REST/API surface" section) alongside `/api/SecurityAnswers` and `/api/SecurityQuestions` — a full user-table + security-answer surface.
  - Recon separately found that `/administration` and `/accounting` are **client-side-only Angular route guards** (no server enforcement observed — the guard logic only lives in the SPA router, not confirmed on the API layer).
  - A `/403` frontend route exists, which tells us role checks exist *somewhere*, but doesn't tell us whether they're enforced on the underlying REST calls or only on SPA navigation — exactly the gap this test probes.
  - This is the single highest-impact possible finding here: an open `/api/Users` dump exposes every registered email + password hash + role in one request.
- **Exact request:**
  ```http
  GET /api/Users HTTP/1.1
  Host: localhost:3000
  Accept: application/json
  ```
  (no `Authorization` header at all — fully anonymous)

  Follow-up variant, authenticated as a freshly registered, non-admin customer:
  ```http
  GET /api/Users HTTP/1.1
  Host: localhost:3000
  Authorization: Bearer <customer-jwt-from-/rest/user/login>
  Accept: application/json
  ```
- **Confirm/deny signal:**
  - **Confirms:** `200 OK` with a JSON array/`data` field containing more than one user object (email, `password` hash, `role`) — especially if it includes users other than the caller, or the `admin@juice-sh.op` record.
  - **Denies:** `401 Unauthorized` / `403 Forbidden` on the anonymous request, or (for the authenticated variant) a response correctly scoped to only the caller's own record.

---

## 2. IDOR / BOLA — `GET /api/BasketItems/:id` and `GET /api/Addresss/:id`

- **Endpoint / parameter:** `GET /api/BasketItems/{id}` and `GET /api/Addresss/{id}` — the `{id}` path parameter is the target.
- **Vulnerability class:** Insecure Direct Object Reference / Broken Object-Level Authorization (IDOR/BOLA).
- **Why promising:**
  - Recon flagged `/api/BasketItems` and `/api/Addresss` explicitly as "classic Juice Shop territory: `/api/Addresss/:id`, `/api/BasketItems/:id` in particular" for IDOR/BOLA testing.
  - These are auto-generated Sequelize REST resources; Sequelize's default primary key is a sequential auto-increment integer, so IDs are guessable/enumerable by design — no need to brute-force a keyspace, just increment.
  - `/api/Addresss` in particular holds PII (shipping address, phone) tied to a specific user — high-value if cross-tenant access works.
- **Exact request:**
  1. Register/login two separate accounts, A and B, via `POST /rest/user/login` to get two JWTs.
  2. As A, create a basket item to get a known `id`:
     ```http
     POST /api/BasketItems HTTP/1.1
     Host: localhost:3000
     Authorization: Bearer <tokenA>
     Content-Type: application/json

     {"ProductId": 1, "BasketId": <A's basket id from /rest/user/whoami or login response>, "quantity": 1}
     ```
     Note the `id` returned in the response (e.g. `5`).
  3. As B, request A's object directly:
     ```http
     GET /api/BasketItems/5 HTTP/1.1
     Host: localhost:3000
     Authorization: Bearer <tokenB>
     Accept: application/json
     ```
  4. Repeat the same pattern against `GET /api/Addresss/{id}` using an address ID created by A.
- **Confirm/deny signal:**
  - **Confirms:** `200 OK` returning A's basket item / address data while authenticated as B — no ownership check.
  - **Denies:** `403 Forbidden` / `404 Not Found` when B requests an object owned by A.

---

## 3. Sensitive Data Exposure — Password sent via query string on `GET /rest/user/change-password?current=`

- **Endpoint / parameter:** `GET /rest/user/change-password?current=<password>&new=<password>&repeat=<password>` — specifically the `current` parameter.
- **Vulnerability class:** Sensitive data exposure via insecure transmission (CWE-598: password in GET request / URL).
- **Why promising:**
  - Recon extracted the literal string `` `/rest/user/change-password?current=` `` directly out of `main.js` — confirming the client sends the **current password as a URL query parameter** rather than in a request body. This is visible in the recon's "Query parameters and form fields" section.
  - Query strings land in server access logs, any intermediate proxy logs, browser history, and — critically — in the `Referer` header of any subsequent cross-origin request initiated from that page. The app is confirmed (recon: JS bundle review) to load numerous third-party origins (wagmi.sh, Alchemy, Infura, IPFS gateway) for its Web3 features, so a lax `Referrer-Policy` on the change-password page could leak the current password to one of those external domains.
  - This is a self-contained, single-request test — no chained state needed beyond one authenticated session.
- **Exact request:**
  ```http
  GET /rest/user/change-password?current=CorrectHorseBattery1!&new=NewPassw0rd!&repeat=NewPassw0rd! HTTP/1.1
  Host: localhost:3000
  Authorization: Bearer <tokenA>
  ```
  Follow-up: inspect the response headers of any page in the app for a `Referrer-Policy` header:
  ```http
  GET / HTTP/1.1
  Host: localhost:3000
  ```
- **Confirm/deny signal:**
  - **Confirms:** the change-password call succeeds over `GET` with credentials embedded in the URL (`200 OK`, password changed) — confirming exposure risk — **and** no `Referrer-Policy: no-referrer` / `strict-origin` (or equivalent) header is present anywhere in the app to mitigate it.
  - **Denies:** the endpoint rejects `GET` and only accepts `POST`/`PUT` with the password in a JSON body, or a strict `Referrer-Policy` is enforced app-wide, limiting real-world leakage.

---

## 4. User Enumeration — `GET /rest/user/security-question?email=`

- **Endpoint / parameter:** `GET /rest/user/security-question?email=<address>` — the `email` parameter.
- **Vulnerability class:** Broken authentication / user enumeration (CWE-203), feeding into account-takeover via weak security-answer guessing.
- **Why promising:**
  - Recon confirmed this exact literal (`` `/rest/user/security-question?email=` ``) in the JS bundle, tied to the forgot-password flow.
  - By design this endpoint must return *different* data for a registered vs. unregistered email (it needs to tell the frontend which security question to render) — that's an oracle almost by construction, worth confirming precisely what differs (status code vs. body vs. timing).
  - Chains directly into account takeover: once a valid email is confirmed, the attacker knows there's a security-question/answer reset path to attack next (Juice Shop's security answers are notoriously guessable, e.g. "Your eldest siblings middle name?" → common names).
- **Exact request:**
  ```http
  GET /rest/user/security-question?email=admin@juice-sh.op HTTP/1.1
  Host: localhost:3000
  Accept: application/json
  ```
  vs.
  ```http
  GET /rest/user/security-question?email=definitely-not-registered-xyz123@example.com HTTP/1.1
  Host: localhost:3000
  Accept: application/json
  ```
- **Confirm/deny signal:**
  - **Confirms:** the two requests return distinguishably different responses — e.g. `200` with a populated `{"question": {...}}` body for the valid email vs. `200` with `{"question": null}` / a `404` for the invalid one, or a measurable timing difference.
  - **Denies:** both requests return an identical response (status, body, and comparable timing) regardless of whether the email is registered.

---

## 5. Open Redirect (possible SSRF pivot) — `GET /redirect?to=`

- **Endpoint / parameter:** `GET /redirect?to=<url>` — the `to` parameter.
- **Vulnerability class:** Open Redirect (CWE-601), with a secondary check for server-side request forgery if the server itself fetches the target rather than just 3xx-redirecting the browser.
- **Why promising:**
  - Recon's katana crawl directly surfaced `/redirect?to=http` and `/redirect?to=https` as live, unauthenticated paths.
  - Open-redirect endpoints on this app are a known Juice Shop challenge category, typically gated by an allowlist built from URLs that already appear in product reviews — meaning a naive arbitrary-domain test will likely be denied, but the interesting question is *how* the allowlist is enforced (exact match vs. prefix/substring match, which is bypassable).
  - Ranked last because likelihood of a trivial bypass is lower than 1–4 (an allowlist is expected to exist here) even though impact (phishing via a trusted domain, or OAuth-style token leakage if any auth flow uses this redirect) would be meaningful if it works.
- **Exact request:**
  1. Baseline — arbitrary external domain, expect this to be blocked if an allowlist exists:
     ```http
     GET /redirect?to=https://evil.example.com HTTP/1.1
     Host: localhost:3000
     ```
  2. Allowlist-probe — first add a URL as a product review (via `POST /api/Feedbacks` or the review UI) so it exists in the app's known-URL set, then request `/redirect?to=` with that same URL to see if it now succeeds — confirming the allowlist mechanism and its exact matching logic (which can then be fuzzed for bypass, e.g. trailing `@evil.com`, `?`, `#` tricks).
  3. SSRF check — point `to=` at a Burp Collaborator / netcat listener under your control and observe whether the *server* makes an outbound connection to it (vs. only ever appearing as a `Location` header the browser follows).
- **Confirm/deny signal:**
  - **Confirms (open redirect):** `3xx` response with `Location: https://evil.example.com` (or the attacker-controlled URL) for a domain not already known to the app.
  - **Confirms (SSRF variant):** an inbound connection/DNS lookup arrives at the attacker-controlled listener from the server's IP, not the browser's.
  - **Denies:** `404`/`400` for any `to=` value not already present in the app's known-URL list, and no bypass found after testing matching-logic edge cases.

---

## Notes for future passes

- All five hypotheses are directly traceable to specific lines of evidence in `juice-shop-recon.md` — no endpoint here was invented from general Juice Shop knowledge alone.
- Two other recon findings (the open `/ftp` directory listing, and `/api/Challenges?key=`) are also worth a hypothesis pass but were left out of this top-5 because they're closer to a CTF-style chained puzzle (crack `incident-support.kdbx`, enumerate `?key=` values) than a discrete testable vuln class — worth revisiting once 1–5 are triaged.
- If #1 or #2 confirm, create `methodology/broken-access-control.md` and `methodology/idor.md` respectively so this pattern (Sequelize auto-CRUD + client-side-only route guards) is captured for future targets, not just this one.
