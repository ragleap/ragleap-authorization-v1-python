from ragleap_authorization_v1.cli import run_authorization


def test_locked_authorization_vectors_match():
    rows = run_authorization()
    assert len(rows) == 12
    mismatches = [row for row in rows if row["verdict"] != "MATCH"]
    assert not mismatches, mismatches
