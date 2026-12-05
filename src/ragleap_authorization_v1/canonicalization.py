"""Independent implementation of canonicalization-v1."""

from __future__ import annotations

import json
import unicodedata
from typing import Any

SAFE_INTEGER = 9007199254740991


class CanonicalizationError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen: set[str] = set()
    for raw_key, value in pairs:
        key = unicodedata.normalize("NFC", raw_key)
        if key in seen:
            raise CanonicalizationError("DUPLICATE_KEY")
        seen.add(key)
        result[raw_key] = value
    return result


def _reject_float(_: str) -> Any:
    raise CanonicalizationError("FLOAT_NOT_ALLOWED")


def _parse_integer(raw: str) -> int:
    value = int(raw)
    if abs(value) > SAFE_INTEGER:
        raise CanonicalizationError("UNSAFE_INTEGER_NUMBER")
    return value


def _reject_constant(_: str) -> Any:
    raise CanonicalizationError("FLOAT_NOT_ALLOWED")


def loads_strict(data: bytes | str) -> Any:
    """Parse JSON while detecting duplicate keys and unsupported numbers."""
    try:
        if isinstance(data, bytes):
            text = data.decode("utf-8", errors="strict")
        else:
            text = data
        return json.loads(
            text,
            object_pairs_hook=_pairs_hook,
            parse_float=_reject_float,
            parse_int=_parse_integer,
            parse_constant=_reject_constant,
        )
    except CanonicalizationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise CanonicalizationError("UNSUPPORTED_TYPE") from exc


def _normalize(value: Any, *, parent_key: str | None = None) -> Any:
    if parent_key == "ts" and not _is_safe_timestamp(value):
        raise CanonicalizationError("INVALID_TIMESTAMP")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > SAFE_INTEGER:
            raise CanonicalizationError("UNSAFE_INTEGER_NUMBER")
        if parent_key == "ts" and not (-SAFE_INTEGER <= value <= SAFE_INTEGER):
            raise CanonicalizationError("INVALID_TIMESTAMP")
        return value
    if isinstance(value, float):
        raise CanonicalizationError("FLOAT_NOT_ALLOWED")
    if isinstance(value, str):
        normalized = unicodedata.normalize("NFC", value)
        try:
            normalized.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CanonicalizationError("UNSUPPORTED_TYPE") from exc
        return normalized
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, dict):
        normalized_items: dict[str, Any] = {}
        for raw_key, item in value.items():
            if not isinstance(raw_key, str):
                raise CanonicalizationError("UNSUPPORTED_TYPE")
            key = unicodedata.normalize("NFC", raw_key)
            try:
                key_bytes = key.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise CanonicalizationError("UNSUPPORTED_TYPE") from exc
            if key in normalized_items:
                raise CanonicalizationError("DUPLICATE_KEY")
            normalized_items[key] = _normalize(item, parent_key=key)
        return {
            key: normalized_items[key]
            for key in sorted(normalized_items, key=lambda item: item.encode("utf-8"))
        }
    raise CanonicalizationError("UNSUPPORTED_TYPE")


def _is_safe_timestamp(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) <= SAFE_INTEGER


def canonical_json(value: Any) -> bytes:
    normalized = _normalize(value)
    try:
        return json.dumps(
            normalized,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise CanonicalizationError("UNSUPPORTED_TYPE") from exc


def canonicalize_json(data: bytes | str) -> bytes:
    return canonical_json(loads_strict(data))
