from ragleap_authorization_v1.cli import run_canonicalization


def test_locked_canonicalization_vectors_match():
    rows = run_canonicalization()
    mismatches = [row for row in rows if row["verdict"] != "MATCH"]
    assert not mismatches, mismatches
