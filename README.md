# Unjess OSINT

A local, supervised OSINT investigation harness built in Go.

## Why this exists

I went to a talk by Zvonimir on agentic OSINT where he shared [ZvonkoNS/agentic-OSINT](https://github.com/ZvonkoNS/agentic-OSINT) (MIT) — a set of Markdown agent files meant to be dropped into any AI chat tool. Markdown instructions are a great starting point, but prompts alone cannot stop an LLM from skipping plan approval, fetching private IPs, inventing citations, or quietly overwriting earlier evidence.

Unjess OSINT is a standalone harness built around those investigative skills and the four-phase **Scope -> Collect -> Challenge -> Report** workflow so the guardrails, evidence hashing, and chain-of-custody log are enforced in code rather than only requested in a prompt.

## What works today

- **Four-phase supervised workflow (`Scope -> Collect -> Challenge -> Report`)**
  - **Scope:** intake requires a plain-language question, a stated legal basis/authorisation, and an explicit scope. The lead investigator drafts an ordered plan and stops.
  - **Collect:** locked in code until the human approves the exact plan digest. Only collector kinds included in the approved plan can run. You can also re-open scope mid-case to amend and re-approve the plan.
  - **Challenge:** an antagonist agent (`opposing_counsel`) attacks every finding without being able to collect new evidence. The human rules on each objection with a written rationale, then either starts another collection round or moves to the report.
  - **Report:** a deterministic PDF report is generated strictly from recorded findings, rulings, and evidence (no free-form LLM prose added). A `cross_examiner` agent tests the draft before the human signs and seals the case.
- **Chain of custody and hashing**
  - Every case lives in `~/.unjess-osint/<CASE-ID>/` with an append-only, SHA-256 hash-chained `custody.jsonl`.
  - Every tool call, fetch, guardrail refusal, agent decision, and human gate ruling is logged.
  - Captured artifacts are stored content-addressed and read-only (`evidence/<sha256>`). Re-capturing creates a new record instead of overwriting.
  - Every `supported` or `contradicted` finding must cite an artifact SHA-256, a locator (`json:/pointer`, `lines:a-b`, or `bytes:a-b`), and an exact quote — the harness re-reads the stored bytes and rejects the claim if the quote is not actually there.
  - Built-in pack verifier reports custody chain, artifact bytes, workflow gates, citation content, and seal as separate layers without repairing mismatches.
- **Target workspaces and intel views**
  - Separate workspace per target (`organisation`, `person`, `domain`, `infrastructure`, `other`) holding known identifiers, hash-logged investigator notes, and all cases for that target.
  - **Entity correlation:** extracts domains, IPs, nameservers, registrars, certificates, emails, trackers, breaches, accounts, and banks from captured artifacts into a node-link graph and shared-pivot list (every edge links back to its source artifact SHA-256).
  - **Breach analytics:** aggregates HIBP / LeakCheck exposure metadata (breach names, dates, data classes only — never passwords or raw leaked records).
  - **Bank & payment intel:** offline IBAN (ISO 13616 mod-97) and BIC/SWIFT structural checks, 6-8 digit card BIN lookup (full card numbers are blocked in code), and public Bitcoin/Ethereum on-chain balance/tx lookup.
  - **Usage:** tracks model calls, token counts by role/model, captured bytes, and guardrail blocks.
  - **Skill library:** 14 embedded OSINT procedures (`internal/osintagent/skills/`).
- **Collectors implemented so far (11 kinds)**
  - `web` (passive HTTP/HTTPS capture + headers/TLS metadata), `search` (passive DuckDuckGo HTML search), `dns`, `rdap` (domain & IP), `ct` (crt.sh), `archive` (Wayback Machine CDX), `username` (GitHub, GitLab, Reddit, Keybase, Hacker News, Docker Hub, Chess.com), `email` (MX/SPF/DMARC + public Gravatar), `breach` (HIBP domain/account or LeakCheck public), `payment` (IBAN/BIC/BIN), `crypto` (Blockstream BTC / Blockscout ETH).
- **Network guardrails in code**
  - Public unicast IPs only (blocks loopback, RFC 1918 private, link-local, cloud metadata `169.254.169.254`, multicast, reserved), enforced at dial time to prevent DNS rebinding.
  - `http`/`https` only, allow-listed ports, no credentials in URLs, no environment proxies, redirect validation, response size and timeout caps.
  - Scope enforcement on every fetch and redirect.
- **Model & local-LLM support**
  - Works with local models (Ollama, llama.cpp, LM Studio) and cloud providers (OpenAI, Anthropic, Google, Groq, Mistral, xAI, OpenRouter, Cerebras, Kimi, Qwen).
  - Separate model pickers for the Lead Investigator and Specialist Agents, plus concurrency control (**Auto** runs 1 agent at a time for local models and up to 3 in parallel for cloud models).

## Honest gaps and limitations

This is an early, working build — not a finished enterprise OSINT platform. Known gaps:

- **Incomplete collector coverage:** `ZvonkoNS/agentic-OSINT` defines 15 collector disciplines. This harness does **not** yet implement phone numbers, Telegram channels, Discord invites, Onion/Tor services, document/image EXIF & metadata extraction, YouTube video preservation, or authenticated social-media capture.
- **No JavaScript rendering:** `osint_fetch` is a passive HTTP client. Single-page apps and sites that require JS execution or login will not render their dynamic content (collectors are instructed to record that as a `gap`).
- **Limited test coverage:** unit tests exist across `internal/osint` (plan gate, `(collector, target)` locking, SSRF/public-IP checks, citation verification, custody-chain tamper detection, PDF diacritics, DDG CAPTCHA detection), `internal/osintagent` (role tool isolation, local auto-concurrency), `internal/osintapi` (cross-origin rejection, approve-plan gate), and `internal/llm`, but full multi-turn live-LLM integration tests are not written yet.
- **Single-user localhost tool:** bound to `127.0.0.1` by default with cross-origin checks, but there is no multi-user authentication. The investigator name recorded in the custody log is a self-declared label, not a cryptographic signature.
- **Not a legal or compliance certification:** the audit trail is structured in line with the intent of ISO/IEC 27037 (identification, collection, acquisition, preservation), but this project does **not** certify ISO conformance, legal admissibility, or investigator competence. A valid SHA-256 hash proves byte integrity only — never that a source is truthful or who authored it. Keep the custody head hash (printed in every report) somewhere independent if you need tamper detection against a full-log rewrite.
- **Model limitations still apply:** smaller local models (for example 7B-9B) can still write weak reasoning, miss subtle contradictions, or call tools awkwardly. Code guardrails prevent them from bypassing scope, gates, or citation checks, not from doing shallow analysis.
- **Rate limits & upstream changes:** public endpoints (`crt.sh`, Wayback Machine, DuckDuckGo HTML, platform APIs, binlist) rate-limit or change responses without notice.

## Quick start

### Requirements
- Go 1.22+
- At least one LLM backend: local [Ollama](https://ollama.com/) / llama.cpp / LM Studio, or an API key for a supported cloud provider (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, etc.). Optional: `HIBP_API_KEY` for Have I Been Pwned account breach lookups (can also be saved in the Breach Analytics UI).

### Build and run

```bash
git clone https://github.com/Bexx1107/Unjess-OSINT.git
cd Unjess-OSINT
go build -o unjess-osint ./cmd/unjess-osint
./unjess-osint -open
```

On Windows PowerShell:

```powershell
go build -o unjess-osint.exe ./cmd/unjess-osint
.\unjess-osint.exe -open
```

The UI opens at `http://127.0.0.1:9771`. Cases and target workspaces are stored under `~/.unjess-osint/`.

### Flags

| Flag | Default | Description |
|---|---|---|
| `-port` | `9771` | HTTP port |
| `-host` | `127.0.0.1` | Bind address (keep `127.0.0.1` — human decision gates live on this API) |
| `-data` | home dir | Parent directory for `.unjess-osint/` |
| `-open` | `false` | Open the UI in the default browser on startup |

See [docs/OSINT.md](docs/OSINT.md) for the guardrail table and custody layout.

## Credits

- Investigative workflow, evidence-before-conclusions discipline, and one-identifier collector design inspired by [ZvonkoNS/agentic-OSINT](https://github.com/ZvonkoNS/agentic-OSINT) (MIT) and Zvonimir's agentic OSINT talk.
- Built in Go with a Matte Ceramic dark UI.

## License

MIT — see [LICENSE](LICENSE).
