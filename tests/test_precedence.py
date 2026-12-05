from ragleap_authorization_v1.cli import run_precedence


def test_all_fifteen_precedence_vectors_match():
    rows = run_precedence()
    assert len(rows) == 15
    mismatches = [row for row in rows if row["verdict"] != "MATCH"]
    assert not mismatches, mismatches
