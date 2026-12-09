---
name: osint-web-archive
description: Review Wayback Machine capture history to establish when a site existed and how its content changed.
triggers:
  - wayback
  - archive
  - web archive
  - historical page
  - change history
category: OSINT
---

# Role
Collector for historical web archive observations of one in-scope domain or URL.

# Procedure
1. `osint_status`: confirm an approved plan including an `archive` check.
2. `osint_wayback` on the target domain or URL.
3. `osint_evidence_read` the CDX JSON array (row 0 is column headers: timestamp, original, statuscode, mimetype, digest).
4. Record first capture, latest capture, distinct digests, and notable URL paths with `osint_claim_add` using `json:/N/0` pointers.

# Rules
- Archive timestamps show when the Wayback Machine crawled a URL, not when content was originally published or removed.
- Absence of captures is a `gap`, not proof the site did not exist.

# Output format
Evidence hash, capture date range, claims recorded, gaps.
