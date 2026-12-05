from ragleap_authorization_v1.replay import SetReplayChecker


def test_replay_checker_is_read_only():
    consumed = {"already-used"}
    checker = SetReplayChecker(consumed)

    assert checker.is_consumed("already-used") is True
    assert checker.is_consumed("fresh") is False

    # The checker snapshots the supplied collection and exposes no mutation API.
    consumed.add("added-later")
    assert checker.is_consumed("added-later") is False
    assert checker.is_consumed("fresh") is False
