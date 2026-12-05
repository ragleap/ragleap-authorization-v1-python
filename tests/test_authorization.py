from ragleap_authorization_v1.authorization import verify_authorization
from ragleap_authorization_v1.cli import run_authorization


def test_locked_authorization_vectors_match():
    rows = run_authorization()
    assert len(rows) == 12
    mismatches = [row for row in rows if row["verdict"] != "MATCH"]
    assert not mismatches, mismatches


def test_missing_state_hash_uses_normative_missing_field_code():
    result = verify_authorization(
        {"auth_id": "x"},
        {"now": 1712448050, "trustedKeySets": []},
    )
    assert result.status == "invalid"
    assert result.step == 2
    assert result.determining_code == "AUTH_MISSING_FIELD"
