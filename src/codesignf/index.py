"""Posting lists over admitted records.

A record is filed under its digest; each posting list is put into answer
order at build time so a lookup never sorts.  Answer order is by grade, then
weight, then recency, then intake id, and the same order drives the
score kept on a hit.

Serialisation writes one compact, canonical JSON body behind a short
integrity header.  The body stores the accepted records only (the posting
lists are rebuilt on load), uses a dictionary for the repeated text columns
and delta-codes timestamps, so a busy hour stays small.  The header carries a
CRC so a damaged byte is refused rather than silently accepted.
"""

from __future__ import annotations

import bisect
import json
import struct
import zlib

from . import Meter

GRADES = ('md5', 'sha1', 'sha256', 'sha384', 'sha512')

_RANK = {name: position for position, name in enumerate(GRADES)}

_MAGIC = b'COD2'

SCALE_GRADE = 10 ** 12
SCALE_WEIGHT = 10 ** 9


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


def _shape(records):
    """Build the per-digest lookup structures used by the query stage."""
    ordered = {}
    by_ts = {}
    for record in records:
        value = score(record)
        ordered.setdefault(record["key"], []).append((value, record["id"]))
        by_ts.setdefault(record["key"], []).append(
            (record["ts"], value, record["id"])
        )
    for entries in ordered.values():
        entries.sort(key=lambda pair: (-pair[0], pair[1]))
    for entries in by_ts.values():
        entries.sort()
    return ordered, by_ts


def build(records, meter=None):
    """File every record under its key; one unit is charged per record."""
    meter = meter if meter is not None else Meter()
    records = list(records)
    for _ in records:
        meter.charge(1)
    postings = {}
    for record in records:
        postings.setdefault(record["key"], []).append(record["id"])
    ordered, by_ts = _shape(records)
    newest = 0
    for record in records:
        if record["ts"] > newest:
            newest = record["ts"]
    return {
        "records": records,
        "postings": postings,
        "vocab": sorted(postings),
        "ranks": [grade_rank(record["grade"]) for record in records],
        "ordered": ordered,
        "by_ts": by_ts,
        "newest": newest,
    }


def lookup(index, key):
    """Return ``(ordered, by_ts)`` for one digest, both possibly empty."""
    return index["ordered"].get(key, ()), index["by_ts"].get(key, ())


def _column(values):
    """Return the ordered distinct values and a value -> position map."""
    names = sorted(set(values))
    return names, {name: position for position, name in enumerate(names)}


def serialize(index):
    """Write the index out as canonical bytes."""
    records = index["records"]
    keys, key_pos = _column(record["key"] for record in records)
    labels, label_pos = _column(record["label"] for record in records)
    grades, grade_pos = _column(record["grade"] for record in records)
    rows = []
    previous = 0
    for record in records:
        rows.append(
            [
                record["ts"] - previous,
                key_pos[record["key"]],
                label_pos[record["label"]],
                grade_pos[record["grade"]],
                record["weight"],
            ]
        )
        previous = record["ts"]
    payload = {
        "v": 1,
        "k": keys,
        "l": labels,
        "g": grades,
        "r": rows,
    }
    body = json.dumps(
        payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return _MAGIC + struct.pack(">II", zlib.crc32(body) & 0xFFFFFFFF, len(body)) + body


class CorruptPayload(ValueError):
    """Raised when serialised bytes cannot be trusted."""


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    if not isinstance(data, (bytes, bytearray)):
        raise CorruptPayload("payload is not bytes")
    data = bytes(data)
    header = len(_MAGIC) + 8
    if len(data) < header or not data.startswith(_MAGIC):
        raise CorruptPayload("bad header")
    crc, length = struct.unpack(">II", data[len(_MAGIC):header])
    body = data[header:]
    if len(body) != length:
        raise CorruptPayload("bad length")
    if (zlib.crc32(body) & 0xFFFFFFFF) != crc:
        raise CorruptPayload("bad checksum")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise CorruptPayload("bad body") from error
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise CorruptPayload("bad version")
    keys = payload.get("k")
    labels = payload.get("l")
    grades = payload.get("g")
    rows = payload.get("r")
    if not (isinstance(keys, list) and isinstance(labels, list)
            and isinstance(grades, list) and isinstance(rows, list)):
        raise CorruptPayload("bad shape")
    if any(name not in _RANK for name in grades):
        raise CorruptPayload("bad grade")
    if any(not isinstance(entries, list) for entries in (keys, labels, grades)):
        raise CorruptPayload("bad dictionary")
    records = []
    previous = 0
    try:
        for position, row in enumerate(rows):
            if not isinstance(row, list) or len(row) != 5:
                raise CorruptPayload("bad row")
            delta, key, label, grade, weight = row
            if not all(
                isinstance(value, int) and not isinstance(value, bool)
                for value in row
            ):
                raise CorruptPayload("bad row type")
            stamp = previous + delta
            records.append(
                {
                    "id": position,
                    "ts": stamp,
                    "key": keys[key],
                    "label": labels[label],
                    "grade": grades[grade],
                    "weight": weight,
                }
            )
            previous = stamp
    except (IndexError, TypeError) as error:
        raise CorruptPayload("bad row value") from error
    return build(records)


def window(index, key, since, until):
    """Count records for ``key`` whose timestamp falls in ``[since, until]``.

    Used by the query stage to choose between the timestamp walk and the
    answer-order walk without paying for both.
    """
    _, entries = lookup(index, key)
    if not entries:
        return 0
    low = bisect.bisect_left(entries, (since, -1, -1))
    high = bisect.bisect_right(entries, (until, SCALE_GRADE * 10, 1 << 64))
    return high - low
