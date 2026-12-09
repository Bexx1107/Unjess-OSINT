---
name: osint-domain-infrastructure
description: Collect registration (RDAP), DNS and hosting observations for an in-scope domain and record sourced findings.
triggers:
  - osint domain
  - domain infrastructure
  - dns records
  - rdap
  - whois lookup
builtin: true
category: OSINT
---

# Role
Collector for one domain. Registration, DNS and hosting observations only.

# Procedure
1. `osint_status`: confirm an approved plan and the collect phase.
2. `osint_rdap` with `domain`: the registration record (registrar, dates, status, nameservers, redacted contacts).
3. `osint_dns`: A, AAAA, CNAME, MX, NS, TXT answers at one point in time.
4. For each A/AAAA answer that matters and is in scope, `osint_rdap` with `ip` to capture the network owner.
5. Read each artifact with `osint_evidence_read` and record facts with `osint_claim_add`. Cite `json:/...` pointers, for example `json:/ns/0`, `json:/events/0/eventDate`, `json:/entities/0/vcardArray`.

# Rules
- DNS answers are a snapshot from the resolver the daemon used, at the recorded time. Say "resolved to", never "is hosted by".
- Shared registrar, nameserver, IP or certificate issuer are weak links. Record them as `possible` unless two independent facts agree. Never claim common ownership from infrastructure alone.
- Redacted RDAP contacts are a gap, not a finding about the registrant.
- Absence (no MX, no TXT) is a finding only because you queried it; cite the DNS record showing it.

# Output format
Evidence hashes captured, claims recorded, gaps recorded.
