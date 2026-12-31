"""Canonical JSON: one byte sequence per value, so hashes and signatures are stable."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


_MAX_DEPTH = 100


def storable(value: Any, *, depth: int = 0) -> Any:
    """The same value without what JSON or PostgreSQL cannot hold: NaN, infinity, NUL characters
    and halves of a character pair, or what is nested too deep to encode. Equal to its input if
    there was nothing to replace."""
    if depth > _MAX_DEPTH:
        return "(nested too deep)"
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {storable(str(k)): storable(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [storable(v, depth=depth + 1) for v in value]
    return value


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()
