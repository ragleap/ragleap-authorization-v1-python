# Independence declaration

- Repository: https://github.com/ragleap/ragleap-authorization-v1-python
- License: Apache-2.0
- Upstream specification base: `oxdeai/oxdeai@65719d491263c0b78af104e55361c287212e65ed`
- Permitted implementation inputs: `docs/spec/**`, `SPEC.md` §11, and locked vectors under `docs/spec/test-vectors/**`.
- Excluded inputs: `packages/`, `go-harness/`, `python-harness/`, `scripts/`, all other verifier/harness implementations, and code from the other #426 tracks.
- Workspace restriction: sparse checkout / allowlisted inputs and procedural restrictions. This is **not** a technically enforced security boundary; excluded Git objects may remain accessible.
- AI tooling: ChatGPT (OpenAI GPT-6) assisted with planning and implementation. This use is disclosed; access restrictions were procedural, not technically enforced.
- v0 scope: verification only; Encoding A / Ed25519; replay check behind an interface; canonicalization-v1, authorization-v1, and authorization-precedence-v1 corpora.
- Explicit exclusions: Encoding B and DelegationV1 are **NOT_SUPPORTED**, never PASS. No issuance and no RagLeap Core changes.
