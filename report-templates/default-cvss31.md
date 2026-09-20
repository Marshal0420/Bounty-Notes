# [Title]

## Summary
[2–4 sentence plain-language description: what the vulnerability is, where it lives, and how it was found. No speculation — only what was demonstrated.]

## Severity

**CVSS 3.1 Vector:** `CVSS:3.1/AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:?`
**Base Score:** X.X (Severity Rating)

**Metric rationale** — justify every metric against the actual evidence captured, not the worst-case theoretical version of this bug class:
- **Attack Vector (AV):**
- **Attack Complexity (AC):**
- **Privileges Required (PR):**
- **User Interaction (UI):**
- **Scope (S):**
- **Confidentiality (C):**
- **Integrity (I):**
- **Availability (A):**

If a more severe variant of this bug is plausible but was not actually confirmed (e.g. an unconfirmed filter bypass, an untested authenticated variant), say so explicitly here and do not fold it into the score.

## Affected Endpoint(s)
- `METHOD /path` — target, environment, and how it was reached (direct, via tunnel, via proxy, etc.)

## Reproduction Steps
Number each step. For every request, include the **exact raw request bytes actually sent** (not paraphrased) and the **exact raw response** (status line + relevant headers + body, or a representative excerpt for large bodies) as captured by the tool used (Burp, curl, etc.).

1. [step description]
   ```
   [exact request bytes]
   ```
   ```
   [exact response: status code + relevant headers + body/excerpt]
   ```
2. ...

## Impact
State only what the captured evidence demonstrates an attacker can do. Do not extrapolate to "could lead to full compromise" or similar unless that was actually shown.

## Remediation
Specific, actionable fixes tied to the actual root cause observed (not generic "follow OWASP best practices" filler).

## References
- CWE ID(s)
- OWASP reference(s)
- Any relevant vendor/framework documentation
