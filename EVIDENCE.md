# Conformance evidence

This file records the reproducible CI result for the current v0 implementation milestone.

## Tested revision

- Repository: https://github.com/ragleap/ragleap-authorization-v1-python
- Tested commit: `796e33eecbbda931187f7ffc661432757af54516`
- Upstream normative base: `oxdeai/oxdeai@65719d491263c0b78af104e55361c287212e65ed`
- Workflow: GitHub Actions CI, run [#22](https://github.com/ragleap/ragleap-authorization-v1-python/actions/runs/47516726850)
- Result: **success**

## CI commands

The successful clean-checkout workflow ran:

1. `python -m pip install -e ".[test]"`
2. `python -m pytest`
3. `python -m ragleap_authorization_v1.cli --corpus all`

The combined runner executes the three v0 corpora: `canonicalization-v1`, `authorization-v1`, and `authorization-precedence-v1`. It prints a per-case decision, determining code, boundary outcome where applicable, step, and match/mismatch. Additional tests cover Encoding B exclusion and Encoding A expiry-field resolution. Encoding B and DelegationV1 are explicitly reported as `NOT_SUPPORTED`.

The authorization corpus retains the distinction between AuthorizationV1 verifier codes (`AUTH_*`) and PEP step-15 boundary outcomes (intent/state binding). Acceptance is evaluated against the locked corpus expectations, not another implementation.

## Locked vector source

The following corpus files were copied from the permitted upstream specification tree at the pinned commit above:

- `vectors/authorization-precedence-v1.json`
- `vectors/authorization-v1.json`
- `vectors/canonicalization-v1.json`

The upstream corpus content is treated as test data, not implementation code.

## Scope and limitations

- Encoding A / Ed25519 only.
- Encoding B and DelegationV1 remain **NOT_SUPPORTED** in v0; Encoding B has an explicit test asserting that it is not reported as PASS.
- Verification only; no authorization issuance, action execution, or replay-state mutation.
- Replay lookup is provided through a read-only interface. This is not an implementation of an atomic replay-store consume contract.
- CI success demonstrates the locked tests pass; it is not a claim of complete formal verification, full protocol conformance, or a security audit.
