# [SEVERITY] Component — Vulnerability Class — Impact One-liner

**Date:** YYYY-MM-DD
**Endpoint:** `https://target.com/path`
**Severity:** CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL
**CVSS 3.1 Score:** X.X
**CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

---

## Summary

[2-3 sentences: what the vulnerability is, where it exists, what an attacker can do.
Lead with impact, not with technical description.
Example: "An unauthenticated attacker can brute-force one-time passwords on the login endpoint
because rate limiting is keyed to a session ID the attacker controls, not to the target phone number or IP.
Full account takeover is achievable in under 90 minutes."]

---

## Affected Endpoint(s)

| Endpoint | Method | Auth Required |
|---|---|---|
| `https://target.com/api/v1/auth` | POST | No |

---

## Steps to Reproduce

1. [Exact step — be specific enough that a triager who has never seen this bug can reproduce it]
2. [Include exact parameter names, values, headers]
3. [Include what to observe at each step]
4. [Final step: what the vulnerable response looks like]

---

## Proof of Concept

```bash
# Minimal curl reproducer
curl -X POST 'https://target.com/api/v1/vulnerable' \
  -H 'Content-Type: application/json' \
  -d '{"param": "payload"}'
```

**Request:**
```
POST /api/v1/vulnerable HTTP/1.1
Host: target.com
Content-Type: application/json

{"param": "payload"}
```

**Response (vulnerable):**
```
HTTP/1.1 200 OK
...
{"sensitive": "data"}
```

See `poc.py` for automated reproduction.

---

## Impact

[Specific technical impact, demonstrated not asserted.]

[What data is exposed? What actions can be taken? What privilege level is achieved?]

**Business Impact:**
[Financial loss? Reputational damage? Regulatory violation (GDPR, PCI-DSS, CNBV)?
User count at risk? Data sensitivity?]

---

## References

- [CVE-XXXX-YYYY if applicable]
- [OWASP category]
- [HackerOne disclosed report with similar finding]
- [RFC or spec being violated, if applicable]
- [CWE-XXX]

---

## Remediation

[Specific fix, not generic. Tell them exactly what to change.]

1. [First specific remediation step]
2. [Second step if needed]
3. [Defense-in-depth recommendation]

**Note:** [Any important caveat about the fix — e.g., "rotating credentials is not sufficient if the endpoint remains public"]

---

*Researcher: [H1 handle]*
*Program: [Program name]*
