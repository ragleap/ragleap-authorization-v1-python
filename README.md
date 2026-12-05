# RagLeap AuthorizationV1 verifier (independent v0)

An independent Python verifier for the OxDeAI AuthorizationV1 specification. This repository is separate from RagLeap Core.

## v0 scope

- Verification only; no authorization issuance or action execution.
- Encoding A / Ed25519 only.
- Read-only replay lookup behind an interface; no replay-store mutation.
- Locked corpora: canonicalization-v1, authorization-v1, authorization-precedence-v1.
- Encoding B and DelegationV1 are explicitly **NOT_SUPPORTED**, never PASS.
- The authorization corpus runner keeps artifact verification (AUTH_* codes) separate from PEP step-15 action/state binding outcomes.

## Reproduce from a clean clone

Python 3.10+ is required.

```bash
python -m pip install -e ".[test]"
python -m pytest
python -m ragleap_authorization_v1.cli --corpus all
```

The single `--corpus all` command runs all three v0 corpora and prints per-case decision, determining code, step, and match/mismatch. Acceptance is against each locked vector's expected values, not another implementation.

## Pinned inputs

Normative inputs are pinned to `oxdeai/oxdeai@65719d491263c0b78af104e55361c287212e65ed`. The copied locked vectors are stored under `vectors/` and originate from the permitted `docs/spec/test-vectors/` paths at that commit.

## Independence

Implementation is based on normative documents and locked vectors only. No OxDeAI verifier, harness, package implementation, or other language track is used as implementation input. ChatGPT (OpenAI GPT-6) assisted with planning and code assistance. The allowed-input restriction was procedural, not a technically enforced sandbox; excluded Git objects may remain accessible. See `INDEPENDENCE.md`.

## License

Apache-2.0. See `LICENSE`.
