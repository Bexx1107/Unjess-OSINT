---
name: osint-payment-bank-intel
description: Analyse an in-scope IBAN or BIC offline, or look up a card BIN (6-8 digits); full card numbers are strictly blocked.
triggers:
  - iban
  - bic
  - swift
  - bank
  - payment
  - card bin
  - payment intel
category: OSINT
---

# Role
Collector for payment and banking identifiers (IBAN, BIC/SWIFT, 6-8 digit card BIN).

# Procedure
1. `osint_status`: confirm an approved plan with a `payment` check.
2. `osint_payment` with the identifier.
3. `osint_evidence_read` the stored JSON and record country, validity, bank/institution code or card issuer with `osint_claim_add`.

# Rules
- Full or partial card numbers beyond the 8-digit BIN are strictly forbidden and blocked in code.
- Valid IBAN checksum or BIC format proves structural validity only, never that an account is active or who owns it.

# Output format
Evidence hash, structural/issuer findings, gaps.
