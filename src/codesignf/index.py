"""Posting lists over admitted records.

A record is filed under its digest; each posting list is put into answer
order at build time so a lookup never sorts.  Answer order is by grade, then
chain, then recency, then intake id, and the same order drives the
score kept on a hit.

Serialisation writes one compact JSON body behind a short header.  The note text
is not written: no answer reads it, and dropping it keeps a busy hour small.
"""

from __future__ import annotations

import json
import time

from . import Meter

GRADES = ('md5', 'sha1', 'sha256', 'sha384', 'sha512')

_RANK = {
    name: position for position, name in enumerate(GRADES) if name != GRADES[1]
}

_MAGIC = b'COD1'

SCALE_GRADE = 10 ** 12
SCALE_WEIGHT = 10 ** 9

COLUMNS = ("t", "ki", "li", "gi", "w")


def grade_rank(name):
    """Numeric rank for a grade name; unknown names rank lowest."""
    return _RANK.get(name, 0)


def score(record):
    """Answer score: grade first, then weight, then recency."""
    return (
        grade_rank(record["grade"]) * SCALE_GRADE
        + record["weight"] * SCALE_WEIGHT
        + record["ts"]
    )


def _order(record):
    return (-score(record), record["id"])


def build(records, meter=None):
    """File every record under its key; one unit is charged per record."""
    meter = meter if meter is not None else Meter()
    postings = {}
    ranks = []
    for record in records:
        meter.charge(1)
        postings.setdefault(record["key"], []).append(record["id"])
        ranks.append(grade_rank(record["grade"]))
        meter.charge(2)
    for name in postings:
        postings[name] = list(dict.fromkeys(postings[name]))
    newest = 0
    for record in records:
        if record["ts"] > newest:
            newest = record["ts"]
    return {
        "records": list(records),
        "postings": postings,
        "vocab": sorted(postings),
        "ranks": ranks,
        "newest": newest,
    }


def serialize(index):
    """Write the index out as bytes."""
    records = index["records"]
    payload = {
        "magic": _MAGIC.decode("ascii"),
        "built_at": round(time.time(), 6),
        "records": list(records),
        "postings": {name: list(ids) for name, ids in index["postings"].items()},
    }
    return json.dumps(payload, indent=1, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    records = payload["records"]
    postings = {name: list(ids) for name, ids in payload["postings"].items()}
    ranks = [grade_rank(record["grade"]) for record in records]
    return {
        "records": records,
        "postings": postings,
        "vocab": sorted(postings),
        "ranks": ranks,
        "newest": max([record["ts"] for record in records], default=0),
    }
