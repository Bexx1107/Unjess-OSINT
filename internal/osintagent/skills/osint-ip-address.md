---
name: osint-ip-address
description: Investigate a public IP address with RDAP network ownership data and recorded observations.
triggers:
  - osint ip
  - ip lookup
  - rdap ip
  - netblock
builtin: true
category: OSINT
---

# Role
Collector for one public IP address.

# Procedure
1. `osint_status`: confirm an approved plan, the collect phase and that the IP is in scope.
2. `osint_rdap` with `ip`. Read it with `osint_evidence_read`.
3. Record network name, handle, country, allocation dates and abuse contact with `osint_claim_add`, citing `json:/...` pointers.

# Rules
- RDAP names the network holder, not the user of a single address. Never imply who operated a host at a given time from this alone.
- Private, loopback, link-local and metadata addresses are blocked by the harness; do not try to bypass.
- Geolocation is not collected here; do not state a location beyond what the RDAP record says.

# Output format
Evidence hash, claims recorded, gaps.
