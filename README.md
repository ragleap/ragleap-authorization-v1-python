# RagLeap AuthorizationV1 verifier (independent v0)

An independent Python verifier for the OxDeAI AuthorizationV1 specification. This repository is separate from RagLeap Core.

## Current implementation status

The first implementation milestone covers:

- independent canonicalization-v1 implementation and its locked corpus;
- AuthorizationV1 Encoding A (Ed25519) verification;
- the 15 locked authorization-precedence-v1 cases;
- a read-only replay-check interface.

Encoding B and delegation are explicitly **NOT_SUPPORTED** in v0. This is verification-only: it does not issue authorizations, execute actions, or mutate a replay store.

## Run

Python 3.10+ is required.

```bash
python -m pip install -e ".[test]"
python -m pytest
```

Run the precedence corpus and print a per-case report:

```bash
python -m ragleap_authorization_v1.cli --corpus precedence
```

The acceptance authority is each vector's `expected` values. Differential comparison with another implementation is not used as the pass criterion.

## Pinned inputs

Normative inputs are pinned to `oxdeai/oxdeai@65719d491263c0b78af104e55361c287212e65ed`. The copied locked vectors are stored under `vectors/`; their source is the allowed `docs/spec/test-vectors/` path at that commit.

## Independence boundary

Implementation is based on the normative documents and locked vectors only. No OxDeAI verifier, harness, package implementation, or other language track is used as implementation input. AI assistance: ChatGPT (OpenAI GPT-6), used for planning and code assistance. The allowed-input restriction is procedural, not a technically enforced sandbox; see `INDEPENDENCE.md`.

## License

Apache-2.0. See `LICENSE`.
