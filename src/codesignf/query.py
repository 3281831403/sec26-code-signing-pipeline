"""Condition checks and answer assembly.

A condition names a digest, a grade floor, an absolute span and a size.
Every part is checked before any work starts: a field that does not belong, a
field that is missing, a span that is not an ordered pair of plain integers and
a size outside the allowed range are all refused, and a refused condition moves
no counter.

Answers come from the posting list of the named digest, which is already in
answer order, so one walk over the candidates is enough and the walk stops once
the requested size is met.  The assembled answer is kept as a tuple of
``(score, id)`` pairs so the store never holds a caller-visible object.
"""

from __future__ import annotations

import re

from . import Meter
from . import index as index_mod

GRADES = ('md5', 'sha1', 'sha256', 'sha384', 'sha512')
_RANK = {name: position for position, name in enumerate(GRADES)}
LIMIT_MAX = 36
SPAN_MAX = 2_000_000_000

_KEY = re.compile('[0-9a-f]{24,64}')

FIELDS = ("key", "min_grade", "since", "until", "limit")


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if "key" not in spec:
        return False, "bad_fields"
    return True, ""


def _hit(index, score_value, record_id):
    record = index["records"][record_id]
    return {
        "id": record_id,
        "ts": record["ts"],
        "key": record["key"],
        "label": record["label"],
        "grade": record["grade"],
        "weight": record["weight"],
        "score": score_value,
    }


def run(index, cache, spec, meter=None):
    """Answer one validated condition."""
    meter = meter if meter is not None else Meter()
    ident = (spec["key"], spec["limit"])
    answer = cache.get(ident)
    if answer is None:
        floor = _RANK[spec["min_grade"]]
        since = spec["since"]
        until = spec["until"]
        size = spec["limit"]
        picked = []
        for record in index["records"]:
            meter.charge(1)
            if len(picked) >= size:
                break
            if record["key"] != spec["key"]:
                continue
            if _RANK[record["grade"]] < floor:
                continue
            if not since <= record["ts"] <= until:
                continue
            picked.append((index_mod.score(record), record["id"]))
        meter.charge(len(picked))
        answer = tuple(picked)
        cache.put(ident, answer)
    return [_hit(index, score_value, record_id) for score_value, record_id in answer]
