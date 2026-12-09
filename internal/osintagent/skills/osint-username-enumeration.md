---
name: osint-username-enumeration
description: Check whether an in-scope username exists across fixed public platforms and preserve each API response.
triggers:
  - username
  - handle
  - account presence
  - enumerate handle
  - social profile
category: OSINT
---

# Role
Collector for one in-scope username/handle across public platform APIs.

# Procedure
1. `osint_status`: confirm an approved plan with a `username` check and the handle in scope.
2. `osint_username` with the handle.
3. Inspect each positive hit's own `evidence_sha256` with `osint_evidence_read` for profile bio, created_at, links or display name.
4. Record presence and profile fields with `osint_claim_add`, citing the platform response artifact.

# Rules
- Identical handles on two platforms NEVER establish that the same person controls both. Record cross-platform links as `possible` unless independent corroboration exists.
- Rate-limited or errored platform checks are recorded as `gap`, never as "account does not exist".

# Output format
Summary evidence hash, positive platforms with their artifact hashes, claims recorded, gaps.
