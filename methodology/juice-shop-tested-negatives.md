# Tested Negatives — OWASP Juice Shop

Hypotheses and sub-tests that were actually tested (via Burp, through the SSH tunnel to `127.0.0.1:13000` — see `methodology/environment-notes.md`) and refuted. Recorded here so they aren't re-tested from scratch later, and so the hypothesis backlog in `methodology/juice-shop-hypotheses.md` has a paired record of what didn't pan out.

## `GET /api/Users` — anonymous (unauthenticated) request

**Hypothesis tested:** #1 (anonymous-access variant) — does a fully unauthenticated `GET /api/Users` return the user table?
**Date:** 2026-09-20
**Result:** Refuted.
```
GET /api/Users HTTP/1.1
Host: 127.0.0.1:13000
Accept: application/json
Connection: close
```
```
HTTP/1.1 401 Unauthorized
Content-Type: application/json; charset=utf-8
Content-Length: 234

{"error":{"message":"No Authorization header was found","name":"UnauthorizedError","code":"credentials_required","status":401,"inner":{"message":"No Authorization header was found"}}}
```
The endpoint correctly rejects fully anonymous requests. (The *authenticated*, low-privilege variant of this same endpoint was separately confirmed vulnerable — see `report-templates/juice-shop-bfla-api-users.md`. The access-control gap is specifically the missing role check once any valid session exists, not a missing auth check.)

## `GET /api/Addresss/{id}` — IDOR attempt

**Hypothesis tested:** #2 (IDOR sub-test) — does an authenticated low-privilege user's token allow reading another user's address by sequential ID?
**Date:** 2026-09-20
**Result:** Refuted — actively protected.
```
GET /api/Addresss/1 HTTP/1.1
Host: 127.0.0.1:13000
Authorization: Bearer <tester-a1b2@example.com JWT, bid:6>
Accept: application/json
Connection: close
```
```
HTTP/1.1 400 Bad Request
Content-Type: application/json; charset=utf-8
Content-Length: 56

{"status":"error","data":"Malicious activity detected."}
```
Juice Shop has working anti-tampering/anti-IDOR middleware specifically covering the `Addresss` (and, per the same code path, `Cards`) resources. Contrast with `GET /api/BasketItems/{id}`, which had no equivalent protection — see `report-templates/juice-shop-idor-basketitems.md`.

## `GET /redirect?to=`

**Hypothesis tested:** #5 — does the redirect endpoint follow an arbitrary attacker-supplied URL?
**Date:** 2026-09-20
**Result:** Refuted.
```
GET /redirect?to=http://example.com HTTP/1.1
Host: 127.0.0.1:13000
Accept: text/html
Connection: close
```
```
HTTP/1.1 406 Not Acceptable
Content-Type: text/html; charset=utf-8
Content-Length: 2530

<title>Error: Unrecognized target URL for redirect: http://example.com</title>
...
```
Identical result for `https://evil.example.com`. Both arbitrary domains were rejected with `406 Not Acceptable` ("Unrecognized target URL for redirect"), not a `3xx`. The endpoint enforces an allowlist (per `/juice-shop/build/routes/redirect.js:54`) rather than redirecting to any supplied URL. Bypassing that allowlist (e.g. by first getting a URL registered via a product review, as Juice Shop's documented challenge intends) was not attempted in this session.
