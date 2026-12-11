"""Condition checks and answer assembly.

A condition names a digest, a grade floor, an absolute span and a size.
Every part is checked before any work starts: a field that does not belong, a
field that is missing, a span that is not an ordered pair of plain integers and
a size outside the allowed range are all refused, and a refused condition moves
no counter.

Answers come from the posting list of the named digest, which is already in
answer order, so one walk over the candidates is enough and the walk stops once
the requested size is met.  When the span is very narrow the timestamp walk is
cheaper; the narrower of the two is chosen from the count of candidates inside
the span.  The assembled answer is kept as a tuple of ``(score, id)`` pairs so
the store never holds a caller-visible object.
"""

from __future__ import annotations

import bisect
import re

from . import Meter
from . import index as index_mod

GRADES = ('md5', 'sha1', 'sha256', 'sha384', 'sha512')
_RANK = {name: position for position, name in enumerate(GRADES)}
LIMIT_MAX = 36
SPAN_MAX = 2_000_000_000

_KEY = re.compile('[0-9a-f]{24,64}')

FIELDS = ("key", "min_grade", "since", "until", "limit")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != set(FIELDS):
        return False, "bad_fields"
    if not isinstance(spec["key"], str) or not _KEY.fullmatch(spec["key"]):
        return False, "bad_key"
    if not isinstance(spec["min_grade"], str) or spec["min_grade"] not in _RANK:
        return False, "bad_grade"
    since = spec["since"]
    until = spec["until"]
    if not (_is_int(since) and _is_int(until)):
        return False, "bad_span"
    if since > until or since < -SPAN_MAX or until > SPAN_MAX:
        return False, "bad_span"
    limit = spec["limit"]
    if not _is_int(limit) or not 1 <= limit <= LIMIT_MAX:
        return False, "bad_limit"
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


def _by_order(index, ordered, floor, since, until, size):
    picked = []
    for value, record_id in ordered:
        if value // index_mod.SCALE_GRADE < floor:
            break
        stamp = index["records"][record_id]["ts"]
        if since <= stamp <= until:
            picked.append((value, record_id))
            if len(picked) >= size:
                break
    return picked


def _by_span(by_ts, floor, since, until, size):
    low = bisect.bisect_left(by_ts, (since, -1, -1))
    high = bisect.bisect_right(by_ts, (until, 10 ** 30, 1 << 64))
    candidates = [
        (value, record_id)
        for stamp, value, record_id in by_ts[low:high]
        if value // index_mod.SCALE_GRADE >= floor
    ]
    candidates.sort(key=lambda pair: (-pair[0], pair[1]))
    return candidates


def assemble(index, spec, meter=None):
    """Answer one validated condition, charging work as it is done."""
    meter = meter if meter is not None else Meter()
    floor = _RANK[spec["min_grade"]]
    since = spec["since"]
    until = spec["until"]
    size = spec["limit"]
    ordered, by_ts = index_mod.lookup(index, spec["key"])
    # The span walk is used only when it is clearly the smaller of the two:
    # its cost is the number of candidates inside the span, the answer walk's
    # cost is bounded by the position of the answer-th candidate.
    span_cost = index_mod.window(index, spec["key"], since, until)
    meter.charge(1)
    if span_cost <= 2 * size:
        meter.charge(span_cost)
        answer = _by_span(by_ts, floor, since, until, size)[:size]
    else:
        answer = []
        for value, record_id in ordered:
            meter.charge(1)
            if value // index_mod.SCALE_GRADE < floor:
                break
            stamp = index["records"][record_id]["ts"]
            if since <= stamp <= until:
                answer.append((value, record_id))
                if len(answer) >= size:
                    break
    meter.charge(len(answer))
    return tuple(answer)


def run(index, cache, spec, meter=None):
    """Answer one validated condition."""
    meter = meter if meter is not None else Meter()
    ident = (
        spec["key"],
        spec["min_grade"],
        spec["since"],
        spec["until"],
        spec["limit"],
    )
    answer = cache.get(ident)
    if answer is None:
        answer = assemble(index, spec, meter=meter)
        cache.put(ident, answer)
    return [_hit(index, score_value, record_id) for score_value, record_id in answer]
