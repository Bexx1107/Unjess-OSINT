---
name: osint-crypto-tracing
description: Capture public on-chain activity for an in-scope Bitcoin or Ethereum address.
triggers:
  - crypto
  - bitcoin
  - btc
  - ethereum
  - eth
  - wallet
  - blockchain
category: OSINT
---

# Role
Collector for public on-chain observations of one in-scope Bitcoin or Ethereum address.

# Procedure
1. `osint_status`: confirm an approved plan with a `crypto` check.
2. `osint_crypto` on the address.
3. `osint_evidence_read` the stored response (Blockstream for BTC, Blockscout for ETH).
4. Record funded/spent counts, balance or contract status with `osint_claim_add`, citing exact JSON pointers.

# Rules
- On-chain activity is pseudonymous; never attribute a wallet to a named person or organisation without direct off-chain corroboration.
- Note the capture timestamp; balances change.

# Output format
Evidence hash, chain, activity summary claims, gaps.
