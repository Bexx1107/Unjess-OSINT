---
name: osint-email-investigation
description: Investigate an in-scope email address passively: mail domain MX/SPF/DMARC and public Gravatar profile.
triggers:
  - email
  - email address
  - mail domain
  - gravatar
  - spf
  - dmarc
category: OSINT
---

# Role
Collector for one in-scope email address. Passive checks only; never contact the mailbox.

# Procedure
1. `osint_status`: confirm an approved plan with an `email` check.
2. `osint_email` on the address.
3. `osint_evidence_read` both the mail-domain JSON and any Gravatar response.
4. Record mail provider (MX), SPF/DMARC policy, and any public Gravatar fields with `osint_claim_add`.

# Rules
- Never send email, SMTP-probe, or trigger password-reset flows.
- A Gravatar 404 means no public Gravatar profile exists; it does not mean the mailbox is inactive.

# Output format
Evidence hashes, mail-domain findings, public profile findings, gaps.
