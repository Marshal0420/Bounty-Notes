# Password Change via `GET` with Credentials in Query String

## Summary
`GET /rest/user/change-password` accepts `current`, `new`, and `repeat` password values as URL query-string parameters and fully executes the password change over a `GET` request — no request body, no CSRF token, no POST required. This was confirmed both with an incorrect current password (server evaluated and rejected it specifically, proving the parameter was parsed and checked) and with the correct current password (server accepted it, changed the password, and echoed the new password's hash back in the response body). The change was reproduced a second time (reverting the password) to confirm this isn't a one-off.

## Severity

**CVSS 3.1 Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N`
**Base Score:** 4.3 (Medium)

**Metric rationale:**
- **Attack Vector (AV): Network** — the credential travels over the network as part of the URL (query string), which is what makes it exposed to network-adjacent logging/caching infrastructure, not just the app's own database.
- **Attack Complexity (AC): Low** — no special conditions; every password change via this route works this way by default.
- **Privileges Required (PR): None** — I'm scoring this from the perspective of who can *observe* the leaked credential (proxy/server logs, browser history, a `Referer` header on a subsequent cross-origin request), not who can call the endpoint — the party exploiting the exposure doesn't need any privileges on the Juice Shop app itself, only access to one of those observation points.
- **User Interaction (UI): Required** — the leak only occurs when a legitimate user actually uses this feature to change their own password; an attacker cannot unilaterally trigger it without the victim performing that action (no CSRF chain was tested in this session).
- **Scope (S): Unchanged**
- **Confidentiality (C): Low** — what was actually demonstrated is that the endpoint mechanically accepts and processes credentials via `GET`/query-string, and that the *new* password's hash is echoed back in the JSON response body to the caller (see step 2 below). I did **not** in this session confirm actual capture of the leaked value in a real server access log, browser history entry, or a cross-origin `Referer` header — those are the standard real-world exposure channels for this bug class, but demonstrating them specifically wasn't performed here, so I'm scoring conservatively against what was captured rather than the full theoretical exposure surface.
- **Integrity (I): None** — the only integrity-relevant action (changing a password) was performed against my own test account, by design, to prove the mechanism; I'm not scoring this as an integrity impact on a victim since no cross-account write was demonstrated.
- **Availability (A): None**

## Affected Endpoint(s)
- `GET /rest/user/change-password?current=&new=&repeat=`

Target: OWASP Juice Shop, Docker container `juice-shop` on kali (`192.168.100.11:3000`), reached via the SSH tunnel workaround (`ssh -N -L 13000:localhost:3000 kali`, Burp → `http://127.0.0.1:13000`; see `methodology/environment-notes.md`). Authenticated as the `tester-a1b2@example.com` test account (`id:25`).

## Reproduction Steps

**1. Wrong current password — confirms the endpoint parses and checks the query-string value**
```
GET /rest/user/change-password?current=foo&new=bar&repeat=bar HTTP/1.1
Host: 127.0.0.1:13000
Authorization: Bearer <tester-a1b2@example.com JWT>
Accept: application/json
Connection: close

```
```
HTTP/1.1 401 Unauthorized
Content-Type: text/html; charset=utf-8
Content-Length: 32

Current password is not correct.
```

**2. Correct current password — full password change executed via `GET`**
```
GET /rest/user/change-password?current=TestPass123!&new=TestPass456!&repeat=TestPass456! HTTP/1.1
Host: 127.0.0.1:13000
Authorization: Bearer <tester-a1b2@example.com JWT>
Accept: application/json
Connection: close

```
```
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 357

{"user":{"id":25,"username":"","email":"tester-a1b2@example.com","password":"4b1807822cf857965e724288d1469858","role":"customer","deluxeToken":"","lastLoginIp":"0.0.0.0","profileImage":"/assets/public/images/uploads/default.svg","totpSecret":"","isActive":true,"createdAt":"2026-09-20T18:32:48.411Z","updatedAt":"2026-09-20T18:34:38.175Z","deletedAt":null}}
```
Note the response body itself echoes the new password's hash (`4b1807822cf857965e724288d1469858`) back to the caller — a secondary, separate leak from the query-string issue.

**3. Verified the change actually persisted** (logged in with the new password, got a fresh JWT — `200 OK`), then **reproduced the same GET-with-query-string mechanism a second time**, reverting the password back:
```
GET /rest/user/change-password?current=TestPass456!&new=TestPass123!&repeat=TestPass123! HTTP/1.1
Host: 127.0.0.1:13000
Authorization: Bearer <fresh JWT issued after the step-2 password change>
Accept: application/json
Connection: close

```
```
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 357

{"user":{"id":25,"username":"","email":"tester-a1b2@example.com","password":"480341a0aa25a0d5697a606d49517dfd","role":"customer", ... ,"updatedAt":"2026-09-20T18:35:31.883Z", ...}}
```
Reproduced cleanly: `200 OK`, password reverted, new hash again echoed in the response.

*(Note: a naive third attempt reusing the pre-change JWT for the revert returned `401 "Current password is not correct."` — this is because Juice Shop invalidates JWTs issued before the account's last password change; it is not evidence against the finding, just a token-freshness requirement that had to be worked around by re-logging in.)*

## Impact
Based strictly on the evidence above: the current and new password values for any user changing their own password transit as plaintext URL query-string parameters, which is a well-established anti-pattern (CWE-598) because URLs routinely end up in places their contents shouldn't — server access logs, reverse proxy/CDN logs, browser history, and the `Referer` header sent to any third-party resource loaded from the same page afterward. Separately, the response body unnecessarily echoes the new password's hash back to the caller.

## Remediation
- Change this endpoint to only accept `POST`/`PUT` with `current`/`new`/`repeat` in the JSON request body, never as query parameters.
- Stop returning the password hash (or any password-derived field) in the response body of the change-password endpoint — the caller already knows the password they just set and does not need it echoed back.

## References
- CWE-598: Use of GET Request Method With Sensitive Query Strings
- OWASP: [Testing for Sensitive Data Exposure via GET requests](https://owasp.org/www-project-web-security-testing-guide/)
- `methodology/juice-shop-hypotheses.md` — hypothesis #3
