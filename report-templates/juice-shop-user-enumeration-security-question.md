# User Enumeration via `GET /rest/user/security-question?email=`

## Summary
`GET /rest/user/security-question?email=<address>` returns `200 OK` for every request regardless of whether the email is registered, but the response **body** is distinguishable: a registered email returns a populated `question` object; an unregistered email returns an empty object `{}`. This lets an unauthenticated attacker enumerate which email addresses have accounts on the platform, and for each one, which security question is attached to it — narrowing a follow-on password-reset/account-takeover attempt to guessing just the answer.

## Severity

**CVSS 3.1 Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
**Base Score:** 5.3 (Medium)

**Metric rationale:**
- **Attack Vector (AV): Network**
- **Attack Complexity (AC): Low** — a single unmodified `GET`, no special conditions; the same two requests were sent twice and behaved identically both times.
- **Privileges Required (PR): None** — no `Authorization` header sent or needed on either request.
- **User Interaction (UI): None**
- **Scope (S): Unchanged**
- **Confidentiality (C): Low** — the disclosure is bounded to two things: (1) whether a given email is registered, and (2) if so, which security question (from a small fixed set) is attached to it. This is real information disclosure but not account data, credentials, or PII beyond confirming an email's registration status — consistent with `Low` for user-enumeration-class findings.
- **Integrity (I): None**
- **Availability (A): None**

## Affected Endpoint(s)
- `GET /rest/user/security-question?email=`

Target: OWASP Juice Shop, Docker container `juice-shop` on kali (`192.168.100.11:3000`), reached via the SSH tunnel workaround (`ssh -N -L 13000:localhost:3000 kali`, Burp → `http://127.0.0.1:13000`; see `methodology/environment-notes.md`). No authentication used — this endpoint is unauthenticated by design (it's part of the forgot-password flow).

## Reproduction Steps

**1. Known/valid email**
```
GET /rest/user/security-question?email=admin@juice-sh.op HTTP/1.1
Host: 127.0.0.1:13000
Accept: application/json
Connection: close

```
```
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 134
ETag: W/"86-9J4H2pL4KrmvwoMyog+OG6aR5nE"

{"question":{"id":2,"question":"Mother's maiden name?","createdAt":"2026-09-20T17:26:35.230Z","updatedAt":"2026-09-20T17:26:35.230Z"}}
```

**2. Unregistered email**
```
GET /rest/user/security-question?email=nonexistent@example.com HTTP/1.1
Host: 127.0.0.1:13000
Accept: application/json
Connection: close

```
```
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 2
ETag: W/"2-vyGp6PvFo4RvsFtPoIWeCReyIC8"

{}
```

**3. Reproduced** — both requests were sent a second time; both responses were byte-for-byte identical to their first occurrence (same `ETag`, same `Content-Length`, same body) for each of the two email addresses respectively.

Same status code (`200`) both times — the oracle is in the response **body**, not the status code, which is why status-code-only testing would miss this.

## Impact
Based strictly on the evidence above: an unauthenticated attacker can submit a list of candidate email addresses to this endpoint and, from the response body shape alone, determine which ones are registered accounts and which security question is attached to each. This is a building block for a targeted account-takeover attempt (find a valid email, learn its security question, then attempt to guess/social-engineer the answer via the password-reset flow) — this write-up does not claim the reset flow itself was tested or that any account was actually taken over.

## Remediation
- Return an identical response (status code and body shape) for both registered and unregistered emails — e.g. always return a question (a randomly-assigned or generic one) rather than `{}` for unknown emails, so the response gives no signal either way.
- Rate-limit this endpoint regardless, since even a timing-only oracle would remain a risk once the body-based one is fixed.

## References
- CWE-203: Observable Discrepancy
- CWE-204: Observable Response Discrepancy
- OWASP: [Testing for Account Enumeration and Guessable User Account (WSTG-IDNT-04)](https://owasp.org/www-project-web-security-testing-guide/)
- `methodology/juice-shop-hypotheses.md` — hypothesis #4
