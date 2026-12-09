---
name: osint-breach-analytics
description: Check breach exposure for an in-scope email or domain (breach names, dates, exposed data classes only).
triggers:
  - breach
  - data breach
  - hibp
  - leakcheck
  - exposed credentials
  - breach analytics
category: OSINT
---

# Role
Collector for breach exposure metadata of one in-scope email or domain.

# Procedure
1. `osint_status`: confirm an approved plan with a `breach` check.
2. `osint_breach` on the identifier.
3. `osint_evidence_read` the response. Note whether HIBP or LeakCheck public was used.
4. Record each relevant breach name, breach date and exposed data classes with `osint_claim_add`.

# Rules
- Never retrieve, store or quote passwords, hashes or raw leaked records.
- Appearance in a breach dataset shows the identifier appeared in that dataset; it does not prove who controlled the account or how it was compromised.
- If HIBP is unconfigured and LeakCheck public is used, note the narrower coverage as a `gap`.

# Output format
Evidence hash, source used, breaches recorded, gaps.
