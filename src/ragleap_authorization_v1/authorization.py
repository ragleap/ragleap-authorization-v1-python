"""Verification-only AuthorizationV1 Encoding A implementation."""

from __future__ import annotations

import base64
import binascii
import hashlib
import unicodedata
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonicalization import CanonicalizationError, canonical_json
from .replay import ReplayChecker, SetReplayChecker

_ALLOWED_FIELDS = {
    "auth_id", "issuer", "audience", "decision", "intent_hash", "state_hash",
    "policy_id", "issued_at", "expiry", "expires_at", "alg", "kid",
    "version", "nonce", "capability", "signature", "authorization_id",
    "policy_version", "state_snapshot_hash", "engine_signature",
}
_REQUIRED_STRING_FIELDS = (
    "auth_id", "issuer", "audience", "decision", "intent_hash", "policy_id"
)
_UNSIGNED_LEGACY_FIELDS = {
    "authorization_id", "policy_version", "state_snapshot_hash", "engine_signature"
}


@dataclass(frozen=True)
class VerificationResult:
    status: str
    step: int | None
    determining_code: str | None
    detail: str | None = None

    @property
    def valid(self) -> bool:
        return self.status == "valid"


def _invalid(step: int, code: str, detail: str | None = None) -> VerificationResult:
    return VerificationResult("invalid", step, code, detail)


def _load_public_key(encoded: str) -> Ed25519PublicKey | None:
    try:
        raw = encoded.encode("ascii")
        if b"-----BEGIN PUBLIC KEY-----" in raw:
            key = serialization.load_pem_public_key(raw)
        else:
            der = base64.b64decode(raw, validate=True)
            key = serialization.load_der_public_key(der)
        if not isinstance(key, Ed25519PublicKey):
            return None
        return key
    except (ValueError, TypeError, binascii.Error):
        return None


def _signature_bytes(value: str) -> bytes | None:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(decoded) != 64 or base64.b64encode(decoded).decode("ascii") != value:
        return None
    return decoded


def _is_safe_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) <= 9007199254740991


def _resolve_options(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = value
    return merged


def _field_integrity(artifact: Any) -> VerificationResult | None:
    if not isinstance(artifact, dict):
        return _invalid(1, "AUTH_MISSING_FIELD", "artifact must be a JSON object")
    if any(key not in _ALLOWED_FIELDS for key in artifact):
        return _invalid(2, "AUTH_SIGNATURE_INVALID", "unknown top-level field")
    if "state_hash" not in artifact:
        return _invalid(2, "AUTH_MISSING_FIELD", "missing state_hash")
    if not isinstance(artifact.get("state_hash"), str):
        return _invalid(2, "AUTH_MISSING_FIELD", "invalid state_hash")
    for field in _REQUIRED_STRING_FIELDS:
        if not isinstance(artifact.get(field), str):
            return _invalid(2, "AUTH_MISSING_FIELD", f"missing or invalid {field}")
    if not _is_safe_int(artifact.get("issued_at")):
        return _invalid(2, "AUTH_MISSING_FIELD", "missing or invalid issued_at")
    for field in ("alg", "kid"):
        if field in artifact and not isinstance(artifact[field], str):
            return _invalid(2, "AUTH_MISSING_FIELD", f"invalid {field}")
    for field in ("policy_version", "state_snapshot_hash", "engine_signature"):
        if field in artifact and not isinstance(artifact[field], str):
            return _invalid(2, "AUTH_MISSING_FIELD", f"invalid {field}")
    if "authorization_id" in artifact and artifact["authorization_id"] != artifact["auth_id"]:
        return _invalid(2, "AUTH_SIGNATURE_INVALID", "authorization_id does not equal auth_id")
    if "signature" not in artifact or not isinstance(artifact["signature"], (str, dict)):
        return _invalid(2, "AUTH_MISSING_FIELD", "missing or invalid signature")
    if isinstance(artifact["signature"], dict):
        if any(k not in {"alg", "kid", "sig"} for k in artifact["signature"]):
            return _invalid(2, "AUTH_SIGNATURE_INVALID", "unknown nested signature field")
    return None


def _encoding_and_expiry(artifact: dict[str, Any]) -> tuple[str | None, int | None, str | None]:
    signature = artifact.get("signature")
    alg = artifact.get("alg")
    if alg is None and isinstance(signature, dict):
        alg = signature.get("alg")
    if alg == "ed25519":
        return None, None, "NOT_SUPPORTED"
    if alg != "Ed25519":
        return None, None, "AUTH_ALG_UNSUPPORTED"
    nested = isinstance(signature, dict)
    if nested:
        if not all(isinstance(signature.get(k), str) for k in ("alg", "kid", "sig")):
            return None, None, "AUTH_MISSING_FIELD"
        if "alg" not in artifact or "kid" not in artifact:
            return None, None, "AUTH_ALG_UNSUPPORTED"
        if artifact["alg"] != signature["alg"] or artifact["kid"] != signature["kid"]:
            return None, None, "AUTH_ALG_UNSUPPORTED"
    elif not isinstance(signature, str):
        return None, None, "AUTH_MISSING_FIELD"

    has_expiry = "expiry" in artifact
    has_expires_at = "expires_at" in artifact
    if has_expiry and not _is_safe_int(artifact["expiry"]):
        return None, None, "AUTH_MISSING_FIELD"
    if has_expires_at and not _is_safe_int(artifact["expires_at"]):
        return None, None, "AUTH_MISSING_FIELD"
    if not has_expiry and not has_expires_at:
        return None, None, "AUTH_MISSING_FIELD"

    # Encoding A flat signatures require the signed expiry field. Nested
    # signatures cover whichever expiry name is present.
    if not nested and not has_expiry:
        return None, None, "AUTH_MISSING_FIELD"
    expiry = artifact["expiry"] if has_expiry else artifact["expires_at"]
    if has_expiry and has_expires_at and artifact["expiry"] != artifact["expires_at"]:
        return None, expiry, "AUTH_SIGNATURE_INVALID"
    return "A", expiry, None


def _find_key(artifact: dict[str, Any], options: dict[str, Any]) -> dict[str, Any] | None:
    matches: list[dict[str, Any]] = []
    for key_set in options.get("trustedKeySets", []) or []:
        if not isinstance(key_set, dict) or key_set.get("issuer") != artifact["issuer"]:
            continue
        for key in key_set.get("keys", []) or []:
            if isinstance(key, dict) and key.get("kid") == artifact.get("kid"):
                matches.append(key)
    return matches[0] if len(matches) == 1 else None


def _signing_preimage(artifact: dict[str, Any]) -> bytes:
    payload = {
        key: value for key, value in artifact.items()
        if key != "signature" and key not in _UNSIGNED_LEGACY_FIELDS
    }
    return b"OXDEAI_AUTH_V1\n" + canonical_json(payload)


def verify_authorization(
    artifact: Any,
    options: dict[str, Any],
    replay_checker: ReplayChecker | None = None,
    proposed_action: Any | None = None,
    state_snapshot: Any | None = None,
) -> VerificationResult:
    """Verify Encoding A in the normative step order; never mutates replay state."""
    if "now" not in options or not _is_safe_int(options.get("now")):
        return VerificationResult("configuration_error", None, None, "trusted now is required")
    if options.get("mode", "strict") == "strict" and "trustedKeySets" not in options:
        return VerificationResult("configuration_error", None, None, "trustedKeySets are required")

    error = _field_integrity(artifact)
    if error:
        return error
    assert isinstance(artifact, dict)

    if unicodedata.normalize("NFC", artifact["auth_id"]) != artifact["auth_id"]:
        return _invalid(3, "AUTH_ID_NONCANONICAL")
    if artifact["decision"] != "ALLOW":
        return _invalid(4, "AUTH_DECISION_INVALID")

    encoding, expiry, code = _encoding_and_expiry(artifact)
    if code == "NOT_SUPPORTED":
        return VerificationResult("not_supported", 5, None, "Encoding B is outside v0")
    if code:
        return _invalid(5, code)
    assert encoding == "A" and expiry is not None

    expected_issuer = options.get("expectedIssuer")
    if expected_issuer is not None and artifact["issuer"] != expected_issuer:
        return _invalid(6, "AUTH_ISSUER_MISMATCH")

    authorities = options.get("trustedAuthorizationAuthorities")
    if authorities is not None:
        allowed = any(
            isinstance(pair, dict)
            and pair.get("issuer") == artifact["issuer"]
            and pair.get("policyId") == artifact["policy_id"]
            for pair in authorities
        )
        if not allowed:
            return _invalid(7, "AUTH_ISSUER_POLICY_NOT_AUTHORIZED")

    key = _find_key(artifact, options)
    if key is None or key.get("alg") != "Ed25519":
        return _invalid(8, "AUTH_KID_UNKNOWN")

    public_key_text = key.get("public_key", key.get("public_key_pem"))
    public_key = _load_public_key(public_key_text) if isinstance(public_key_text, str) else None
    if public_key is None:
        return _invalid(8, "AUTH_KID_UNKNOWN")

    now = options["now"]
    if key.get("status") not in (None, "active"):
        return _invalid(9, "AUTH_KEY_INACTIVE")
    if "not_before" in key and (not _is_safe_int(key["not_before"]) or now < key["not_before"]):
        return _invalid(9, "AUTH_KEY_INACTIVE")
    if "not_after" in key and (not _is_safe_int(key["not_after"]) or now > key["not_after"]):
        return _invalid(9, "AUTH_KEY_INACTIVE")

    signature_value = artifact["signature"]
    signature_text = signature_value if isinstance(signature_value, str) else signature_value["sig"]
    signature_bytes = _signature_bytes(signature_text)
    if signature_bytes is None:
        return _invalid(10, "AUTH_SIGNATURE_INVALID")
    try:
        public_key.verify(signature_bytes, _signing_preimage(artifact))
    except (InvalidSignature, CanonicalizationError, ValueError, TypeError):
        return _invalid(10, "AUTH_SIGNATURE_INVALID")

    if now >= expiry:
        return _invalid(11, "AUTH_EXPIRED")
    skew = options.get("maxFutureIssuedAtSkewSeconds", 300)
    if not _is_safe_int(skew) or skew < 0:
        return VerificationResult("configuration_error", None, None, "invalid maxFutureIssuedAtSkewSeconds")
    if artifact["issued_at"] > now + skew:
        return _invalid(12, "AUTH_ISSUED_AT_IMPLAUSIBLE")
    if artifact["audience"] != options.get("expectedAudience"):
        return _invalid(13, "AUTH_AUDIENCE_MISMATCH")
    expected_policy = options.get("expectedPolicyId")
    if expected_policy is not None and artifact["policy_id"] != expected_policy:
        return _invalid(14, "AUTH_POLICY_ID_MISMATCH")

    # Enforcement-boundary bindings are step 15 and must precede replay step 16.
    if proposed_action is not None:
        action_hash = hashlib.sha256(canonical_json(proposed_action)).hexdigest()
        if action_hash != artifact["intent_hash"]:
            return _invalid(15, "INTENT_HASH_MISMATCH")
    if state_snapshot is not None:
        state_hash = hashlib.sha256(canonical_json(state_snapshot)).hexdigest()
        if state_hash != artifact["state_hash"]:
            return _invalid(15, "STATE_HASH_MISMATCH")

    checker = replay_checker or SetReplayChecker(options.get("consumedAuthIds", []))
    if checker.is_consumed(artifact["auth_id"]):
        return _invalid(16, "AUTH_REPLAY")
    return VerificationResult("valid", None, None)


def merge_vector_options(defaults: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    return _resolve_options(defaults, overrides)
