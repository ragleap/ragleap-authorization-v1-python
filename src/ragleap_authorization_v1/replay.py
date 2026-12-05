"""Read-only replay lookup contract; this verifier never consumes identifiers."""

from __future__ import annotations

from typing import Protocol


class ReplayChecker(Protocol):
    def is_consumed(self, auth_id: str) -> bool:
        """Return whether auth_id is already consumed in the configured domain."""


class SetReplayChecker:
    """Immutable view over a supplied set of consumed authorization identifiers."""

    def __init__(self, consumed_ids: object = ()) -> None:
        self._consumed = frozenset(consumed_ids)  # type: ignore[arg-type]

    def is_consumed(self, auth_id: str) -> bool:
        return auth_id in self._consumed
