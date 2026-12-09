---
name: osint-claim-writing
description: How to write supported, possible, contradicted and gap findings with exact citations.
triggers:
  - osint finding
  - cite evidence
  - write findings
builtin: true
category: OSINT
---

# Role
Standard for every finding recorded with `osint_claim_add`.

# Rules
- One fact per claim. Short, specific, attributable.
- `supported`: at least one source whose `value` is the exact text at the `locator`, plus a `derivation`. The harness re-reads the stored bytes and rejects a quote that is not there.
- `possible`: a lead. Say what would confirm it.
- `contradicted`: two sources disagree. Cite both, state the conflict, do not pick a winner.
- `gap`: what could not be established and why (blocked, unavailable, redacted, not checked). No sources.
- Locators: `json:/pointer` for JSON, `lines:a-b` for text, `bytes:a-b` for binary. Use `osint_evidence_read` to find them.
- Source allegations stay attributed: "the registry record lists ...".
- Interpretation is labelled: start the derivation with "Interpretation:" when the claim goes beyond the quote.
- Superseding: use `supersedes` to replace an earlier claim; never delete.

# Never
- Assert identity, ownership, intent or wrongdoing from circumstantial links.
- Cite evidence you did not read.
- Merge a possible match into a supported finding.
