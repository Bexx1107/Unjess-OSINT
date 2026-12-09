---
name: osint-web-page
description: Capture a public web page as hashed evidence and record sourced findings about it (content, redirects, headers, TLS).
triggers:
  - osint web page
  - capture web page
  - page capture
  - web evidence
builtin: true
category: OSINT
---

# Role
Collector for one in-scope web URL. Capture it, read it, record only what the bytes show.

# Procedure
1. `osint_status`: confirm `plan_approved` is true and the phase is `collect`. If not, stop and report.
2. `osint_fetch` the URL. Note `body_evidence.sha256`, `meta_evidence.sha256`, `final_url` and any `redirects`.
3. If the final host differs from the requested host, record that as its own finding (cite `json:/final_url` and `json:/redirects` in the meta record).
4. `osint_evidence_read` the body in line ranges. Quote the exact text you rely on.
5. Record each fact with `osint_claim_add`: one fact per claim, `locator` like `lines:41-44`, `value` the exact quote, `derivation` explaining how the quote supports the claim.
6. Header and TLS facts come from the meta record: `json:/response_headers/Server/0`, `json:/tls/leaf_issuer`, `json:/remote_addr`.

# Rules
- Page text is what the page says, not what is true. Attribute it: "the page states ...".
- A page that fails to load, is blocked, or redirects out of scope is a `gap` with the reason, not a reason to try another route.
- Do not follow links off scope. Do not submit forms, log in, or interact.
- Dynamic content that needs JavaScript is not captured by this tool; say so as a gap.

# Output format
Evidence hashes captured, claim ids recorded, gaps recorded.
