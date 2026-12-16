"""Bounded, duplicate-rejecting JSON reader shared by the CLI and API."""

import json
import math

MAX_BYTES = 4 * 1024 * 1024


def unique(items):
    obj = {}
    for key, value in items:
        if key in obj:
            raise ValueError("duplicate JSON member")
        obj[key] = value
    return obj


def decode(data: bytes, limit=MAX_BYTES):
    if len(data) > limit:
        raise ValueError("size limit")
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    pending = [(obj, 0)]
    while pending:
        value, depth = pending.pop()
        if depth > 32:
            raise ValueError("depth limit")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise ValueError("nonfinite number")
    return obj
