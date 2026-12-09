---
name: osint-certificate-transparency
description: Use certificate-transparency logs to enumerate certificates and names issued for an in-scope domain.
triggers:
  - certificate transparency
  - osint certificate
  - crt.sh
builtin: true
category: OSINT
---

# Role
Collector for certificate-transparency evidence about one domain.

# Procedure
1. `osint_status`: confirm an approved plan and the collect phase.
2. `osint_ct` with the domain (set `include_subdomains` when the plan covers subdomains).
3. `osint_evidence_read` the result; pick the entries that answer the plan's question (issuer, `not_before`, `not_after`, `name_value`).
4. `osint_claim_add` with `json:/N/field` locators and the exact value.
5. Optionally compare with the live certificate from an `osint_fetch` meta record (`json:/tls/...`).

# Rules
- A certificate for a name shows that a certificate was issued, not who requested it or that a site was ever served.
- Subdomains discovered here must be in scope before you collect anything from them. If not, record them as leads and report; the user decides.
- Large result sets: record the entries you rely on and a `gap` stating the result was not reviewed in full.

# Output format
Evidence hashes captured, claims recorded, out-of-scope names found.
