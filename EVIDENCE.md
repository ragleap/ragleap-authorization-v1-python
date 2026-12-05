# Conformance evidence

This file records the reproducible CI result for the repository state below.

## Tested revision

- Repository: https://github.com/ragleap/ragleap-authorization-v1-python
- Tested commit: `8b87eaf97a1069ecf181f740d29173712a3dcc60`
- Upstream normative base: `oxdeai/oxdeai@65719d491263c0b78af104e55361c287212e65ed`
- Workflow: GitHub Actions CI, run [#8](https://github.com/ragleap/ragleap-authorization-v1-python/actions/runs/47515883771)
- Result: **success**

## CI commands

The successful workflow ran all of the following:

1. `python -m pip install -e ".[test]"`
2. `python -m pytest`
3. `python -m ragleap_authorization_v1.cli --corpus precedence`
4. `python -m ragleap_authorization_v1.cli --corpus authorization`
5. `python -m ragleap_authorization_v1.cli --corpus canonicalization`

The test suite asserts all 15 precedence vectors and all 12 AuthorizationV1 vectors against their locked expected results. Canonicalization vectors are checked against their locked canonical JSON, SHA-256 digest, and expected error codes.

## Locked vector source

The following corpus files were copied from the permitted upstream specification tree at the pinned commit above:

- `vectors/authorization-precedence-v1.json`
- `vectors/authorization-v1.json`
- `vectors/canonicalization-v1.json`

The upstream corpus content is treated as test data, not as implementation code.

## Scope and limitations

- Encoding A / Ed25519 only.
- Encoding B and DelegationV1 remain **NOT_SUPPORTED** in v0.
- Verification only; no authorization issuance, action execution, or replay-state mutation.
- Replay lookup is provided through a read-only interface.
- CI success demonstrates these locked tests pass; it is not a claim of complete formal verification or a security audit.
