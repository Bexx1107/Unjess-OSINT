# Unjess OSINT mode

OSINT mode turns the harness into a supervised investigation tool. The look and the engine are unchanged; what the agents may do is not.

Workflow: **Scope -> Collect -> Challenge -> Report**. Agents do single jobs, antagonists attack the work, and a human decides at every gate.

## What is enforced in code

| Guardrail | Where |
|---|---|
| Question, legal basis and scope are required at intake | `osint.OpenCase` |
| Collection is locked until the **user** approves the exact plan (digest-bound) | `osint.State.RequireCollect`, `Store.ApprovePlan` |
| Only the user can approve the plan, close collection, rule on objections or sign; agents can only propose | `Store.user()`, `/api/gate/*` (no agent tool reaches them) |
| Public addresses only, http/https, no credentials in URLs, allow-listed ports, no proxies, DNS-rebinding-safe dialer, redirect validation, size/time limits | `osint/guard.go` |
| In-scope hosts only; out-of-scope redirects are blocked and logged | `osint/collect.go` |
| Findings are typed (supported / possible / contradicted / gap); `supported` and `contradicted` need cited sources whose quoted value is re-read from the stored bytes | `osint/claims.go` |
| Opposing counsel must review current findings, and every objection needs a ruling with a reason, before the report | `Store.Advance` |
| A cross-examination must test the draft and all objections be ruled before signing | `Store.SignReport` |
| Per-role tool allow-lists; agents have no shell, no file access, no MCP and no unrestricted network | `osintagent/tools.go` |
| Antagonists cannot collect | role table in `osintagent/tools.go` |

## Chain of custody

Each case is a directory under `~/.unjess-osint/<case id>/`:

- `custody.jsonl` is append-only. Every entry carries the SHA-256 of the previous one. Case state is derived by replaying it.
- `evidence/<sha256>` holds captured bytes, content-addressed and read-only.
- `reports/` holds PDF reports and `.sha256` sidecars. Reports are generated only from recorded findings, rulings and evidence.
- `seal.json` is written when the report is signed; later notes are addenda.

Every tool call, fetch, guardrail refusal, agent decision and human approval is logged. The verifier reports custody chain, artifact bytes, workflow gates, citation content and seal as separate layers, and never repairs anything.

## Limits

A valid hash proves byte integrity, not that a source is true. The log detects modification relative to a trusted anchor; keep the head hash (printed in every report) somewhere independent. The actor name is a label, not authentication. This project does not certify legal admissibility or ISO/IEC 27037 conformance; the audit trail follows that standard's identification, collection, acquisition and preservation intent.

## Credits

Workflow and the one-identifier collector design follow [ZvonkoNS/agentic-OSINT](https://github.com/ZvonkoNS/agentic-OSINT) (MIT) and the Nexus "agentic OSINT" investigation model.
