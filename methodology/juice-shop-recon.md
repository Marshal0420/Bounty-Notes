# Recon: OWASP Juice Shop (http://localhost:3000)

**Date:** 2026-09-20
**Target:** OWASP Juice Shop, Express ^4.22.1, running in Docker (`juice-shop` container) on the kali host.
**Tools:** katana (JS-aware crawl, depth 3), ffuf (dir brute-force, `dirb/common.txt`, `-mc all`), nmap (`-sV -p 3000`).

## Incident during the scan

The ffuf run (4,614 requests, ramped up to ~15k req/s near the end) **OOM-killed the `juice-shop` container** (exit code 137) in the few seconds between ffuf finishing and nmap starting. The first nmap pass hit a dead container and reported the port closed. The container was restarted and nmap was re-run cleanly against the live app. katana and ffuf results below are unaffected — they completed against the live app before the crash.

**Takeaway for methodology:** this container has no memory limit headroom for high-concurrency ffuf runs. Throttle to `-t 10` on future ffuf passes against Docker-based local targets, or accept the container may need a restart mid-recon.

ffuf concurrency capped at -t 10 going forward to avoid repeating the OOM kill.

## nmap result

```
PORT     STATE SERVICE VERSION
3000/tcp open  ppp?
```

Service fingerprint (from `-sV`) confirms genuine Juice Shop via response headers/body:
- `X-Recruiting: /#/jobs` (Juice Shop's signature header)
- `Content-Type: text/html; charset=UTF-8`, Express default error pages
- HTML banner: `Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors`
- `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE` on OPTIONS — **CORS is wide open (`*`)**, worth noting as a boundary weakness even though it's a known Juice Shop trait.

nmap couldn't fingerprint the exact service name (`ppp?`) — it's just Node/Express, no surprise there.

## Unique endpoints (method + path)

### Discovered live by crawling/fuzzing
| Method | Path | Source | Notes |
|---|---|---|---|
| GET | `/` | katana | Angular SPA shell |
| GET | `/polyfills.js`, `/scripts.js`, `/styles.css`, `/main.js` | katana | core bundles |
| GET | `/web3-sandbox.module-*.js`, `/faucet.module-*.js`, `/wallet-web3.module-*.js` | katana | lazy-loaded Web3/wallet feature chunks |
| GET | `/recycle.component-*.js`, `/confetti-*.js`, `/hacking-instructor-*.js`, `/coding-challenge-page.component-*.js`, `/about.component-*.js`, various `chunk-*.js` | katana | lazy-loaded route chunks |
| GET | `/redirect?to=http`, `/redirect?to=https` | katana | open-redirect-shaped param, classic Juice Shop challenge |
| GET | `/assets` → 301 → `/assets/` | ffuf | static asset root |
| GET | `/ftp` | ffuf | **open directory listing** (see below) |
| GET | `/api` | ffuf | 500 `Unexpected path: /api` — confirms Express catch-all, not a real resource |
| GET | `/apis` | ffuf | same 500 catch-all behavior |

Everything else ffuf returned (1,785 of 1,800 results) was a `200`/9393-byte Angular `index.html` fallback — the SPA's server-side wildcard route, not a real endpoint. `-mc all` makes this noisy for a SPA target; a `-fs 9393` (filter by response size) would have cut the signal-to-noise dramatically. 11 requests returned `200`/0 bytes (`gifts`, `gitweb`, `giftregs`, `global.asa`, `git`, `glance_config`, `gl`, `global.asax`, `global`, `glimpse`, `Global`) — these landed right as the container was OOM-dying and are scan artifacts, not real 0-byte resources. Don't treat them as findings.

### REST/API surface extracted from `main.js` (Angular client, not directly crawled by katana since it doesn't render the SPA)
Since katana without headless rendering can't execute Angular and trigger its `HttpClient` calls, the real API surface was recovered by grepping the built JS bundle for path literals:

**`/rest/*`:**
```
/rest/admin
/rest/captcha
/rest/chat
/rest/continue-code
/rest/continue-code/apply/
/rest/continue-code-findIt
/rest/continue-code-findIt/apply/
/rest/continue-code-fixIt
/rest/continue-code-fixIt/apply/
/rest/country-mapping
/rest/deluxe-membership
/rest/image-captcha/
/rest/memories
/rest/order-history
/rest/products
/rest/repeat-notification
/rest/saveLoginIp
/rest/track-order
/rest/user
/rest/user/authentication-details/
/rest/user/change-password?current=
/rest/user/login
/rest/user/reset-password
/rest/user/security-question?email=
/rest/user/whoami
/rest/wallet/balance
/rest/web3
```

**`/api/*` (Sequelize-backed REST resources, standard OWASP Juice Shop CRUD surface):**
```
/api/Addresss
/api/BasketItems
/api/Cards
/api/Challenges         (also seen with ?key=nftMintChallenge)
/api/Complaints
/api/Deliverys
/api/Feedbacks
/api/Hints
/api/Products
/api/Quantitys
/api/Recycles
/api/SecurityAnswers
/api/SecurityQuestions
/api/Users
```
These are Sequelize REST resources — expect standard `GET /api/X`, `GET /api/X/:id`, `POST /api/X`, `PUT /api/X/:id`, `DELETE /api/X/:id` on each, all worth testing individually for IDOR/BOLA (classic Juice Shop territory: `/api/Addresss/:id`, `/api/BasketItems/:id` in particular).

### Angular frontend routes (client-side, not server endpoints, but map the app surface / access-control boundaries)
```
/, /login, /register, /forgot-password, /2fa/enter, /two-factor-authentication
/search, /contact, /complain, /track-result, /track-result/new
/basket, /order-summary, /order-history, /delivery-method
/address/create, /address/select, /address/saved
/change-password, /privacy-security, /last-login-ip
/saved-payment-methods, /deluxe-membership
/administration   <-- admin panel, client-side route only
/accounting       <-- second privileged route, client-side route only
/photo-wall, /score-board, /hacking-instructor, /chatbot
/wallet, /wallet-web3, /web3-sandbox, /bee-haven, /juicy-nft
/data-export, /recycle, /about, /privacy-policy
/403              <-- forbidden page (confirms client-side route guarding exists)
```

## Query parameters and form fields

- `/redirect?to=<url>` — unvalidated redirect target, classic SSRF/open-redirect param.
- `/rest/user/change-password?current=<password>` — current password passed as a **query string param**, not body — will leak into logs/history/referrer.
- `/rest/user/security-question?email=<email>` — email enumeration surface (returns the security question for a given email — user enumeration oracle).
- `/api/Challenges?key=nftMintChallenge` — resource filtered by `key` query param; likely other `key=` values enumerate other challenges.
- Login/reset form fields (from JS): `email`, `password` — one call path encodes the password client-side with `btoa()` before sending (base64, not real protection, but changes what a login-request body looks like on the wire — don't assume plaintext password in every request).

## Auth / admin / access-control boundaries

- `/rest/admin` — dedicated admin REST namespace.
- `/administration` and `/accounting` — privileged Angular routes guarded only client-side (route guards); the real enforcement has to be server-side on the underlying `/rest/*` and `/api/*` calls those pages make — check whether hitting the underlying endpoints directly (without the admin role) is actually blocked server-side, or if the guard is UI-only (this is Juice Shop's canonical "Client-side XSS protection" / "Forged Feedback" / broken access control teaching case).
- `/403` route exists, confirming there's a defined forbidden-state UI — good marker that role checks exist somewhere; worth diffing behavior for authenticated-non-admin vs. anonymous vs. admin on every `/rest/admin*` and `/api/Users`, `/api/SecurityAnswers`, `/api/SecurityQuestions` call.
- `/rest/user/whoami` and `/rest/user/authentication-details/` — good endpoints to probe for token/role leakage (IDOR on other users' auth details).
- Global CORS `Access-Control-Allow-Origin: *` — any authenticated endpoint reachable via CORS from an attacker-controlled origin if cookies/tokens are attached automatically (Juice Shop uses `Authorization: Bearer` header client-side, which mitigates simple CSRF-via-CORS, but still worth a direct check for cookie-based session artifacts).
- `/ftp` — see below, a completely unauthenticated file-listing/download boundary.

## `/ftp` — open directory listing (interesting finding)

`GET /ftp` returns a full directory index (no auth) with:
```
/ftp/quarantine/                    (subdirectory — worth listing separately)
/ftp/acquisitions.md                (909 B)
/ftp/announcement_encrypted.md      (369,237 B)
/ftp/coupons_2013.md.bak            (131 B)
/ftp/eastere.gg                     (324 B)
/ftp/encrypt.pyc                    (573 B)
/ftp/incident-support.kdbx          (3,246 B)  <- KeePass database file
/ftp/legal.md                       (3,047 B)
/ftp/package-lock.json.bak          (750,353 B)
/ftp/package.json.bak               (4,263 B)
/ftp/suspicious_errors.yml          (723 B)
```
Directory listing + backup/`.bak` files + a `.kdbx` credential store + an `encrypt.pyc` compiled script strongly suggests a chained challenge: crack/derive the KeePass password (possibly via `encrypt.pyc` + `announcement_encrypted.md`), then use recovered creds elsewhere. Also worth testing path traversal / null-byte tricks against `/ftp/quarantine/` (Juice Shop has a known "poison null byte" file-extension-filter-bypass challenge tied to this exact directory).

## JS bundle review (`main.js`, `polyfills.js`, `scripts.js`, other chunks)

- **No hardcoded secrets, API keys, or JWT signing material found** in the client bundles (expected — Juice Shop's known JWT secret is server-side only, not shipped to the client).
- Web3/wallet chunks (`wallet-web3.module-*.js`) reference a large list of **third-party blockchain RPC endpoints** (wagmi.sh, ethers.io, Alchemy, Infura, Arbitrum, IPFS gateway, etc.) — these are WalletConnect connector configs bundled by the `wagmi`/`ethers` libraries for the Web3 sandbox / BEE Haven / NFT features, not secrets, but confirm the app has crypto-wallet-integration attack surface (`/wallet`, `/wallet-web3`, `/web3-sandbox`, `/bee-haven`, `/juicy-nft`, `/rest/wallet/balance`, `/rest/web3`) that's worth its own dedicated pass (wallet address validation, NFT mint challenge logic tied to `/api/Challenges?key=nftMintChallenge`).
- TOTP/2FA setup code present (`totpSecret`, `setupToken`, `otpauth://totp/...`) tied to `/2fa/enter` and `/two-factor-authentication` — standard feature, not a leak, but confirms 2FA bypass is in scope as a challenge category.
- `hackingProgress`/`hacking-instructor` code is Juice Shop's built-in tutorial system, not attacker-relevant.

## Suggested next steps

1. Re-run ffuf with `-fs 9393 -t 10` (lower concurrency, filter the SPA-fallback size) plus a larger/targeted wordlist against `/rest/` and `/api/` prefixes specifically, now that the real API surface is known.
2. Enumerate `/ftp/quarantine/` contents and attempt the poison-null-byte bypass.
3. Diff `/rest/admin*`, `/api/Users`, `/api/SecurityAnswers`, `/api/SecurityQuestions` responses across anonymous / low-priv / admin sessions to confirm whether `/administration` and `/accounting` are enforced server-side or only client-side.
4. Try to recover the `incident-support.kdbx` password via `encrypt.pyc` / `announcement_encrypted.md`.
5. Fuzz `/api/Challenges?key=` with other likely challenge keys.
