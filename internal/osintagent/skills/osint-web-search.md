---
name: osint-web-search
description: Discover public web pages, profiles, and mentions of a person, organisation, or identifier using passive web search.
triggers:
  - web search
  - search
  - public mentions
  - person search
  - background check
  - discover urls
category: OSINT
---

# Role
Collector for passive public web search queries to discover URLs, profiles, and mentions.

# Procedure
1. `osint_status`: confirm an approved plan with a `search` check.
2. Run focused `osint_search` queries (name in quotes, name + affiliation/country, or identifier).
3. Inspect the returned `results` JSON and record relevant public mentions with `osint_claim_add` citing `json:/results/N/url` and `json:/results/N/snippet`.
4. When a discovered URL is inside scope and a `web` check is approved, capture the primary page with `osint_fetch` rather than relying on the search snippet alone.

# Rules
- Search snippets are search-engine excerpts, not primary evidence; label them as such (`possible` until corroborated by the primary page).
- Common names collide frequently — never assume two results refer to the same individual without independent corroboration.

# Output format
Evidence hashes, discovered URLs/profiles, claims recorded, gaps.
