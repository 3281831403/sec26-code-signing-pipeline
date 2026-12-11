"""Intake for Code signing trail segments.

The collector hands over one text line per event, six segments on one delimiter:
timestamp, digest, publisher, grade, chain and a free note.
A line is admitted only when every segment can be read as documented; anything
else is refused under a short reason code so an operator can see which field the
collector got wrong, and a refused line leaves nothing behind.

Every line costs one unit and every admitted record costs one more.
"""

from __future__ import annotations

import re

from . import Meter

GRADES = ('md5', 'sha1', 'sha256', 'sha384', 'sha512')

ALIASES = {'md-5': 'md5', 'sha-1': 'sha1', 'sha-256': 'sha256', 'sha2-256': 'sha256', 'sha2-384': 'sha384', 'sha2-512': 'sha512'}

SEP = ','

_TS_MIN = 1600000000
_TS_MAX = 1900000000
_WEIGHT_MIN = 0
_WEIGHT_MAX = 8
NOTE_MAX = 100

REASONS = (
    "bad_shape",
    "bad_ts",
    "bad_key",
    "bad_label",
    "bad_grade",
    "bad_weight",
    "bad_note",
)

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile('[0-9a-f]{24,64}')
_LABEL = re.compile('[A-Z][A-Za-z0-9 .-]{2,28}')
_NOTE = re.compile('[a-z0-9 .-]+')
_WEIGHT = re.compile(r"[0-9]{1,4}\Z")

_RANK = {name: position for position, name in enumerate(GRADES)}


def canonical_grade(text):
    """Map any accepted spelling to the canonical grade name."""
    if not isinstance(text, str):
        return ""
    name = text.strip().lower()
    return ALIASES.get(name, name)


def parse(lines, meter=None):
    """Split lines into records; returns ``(records, reasons)``."""
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {code: 0 for code in REASONS}
    for line in lines:
        meter.charge(1)
        if not isinstance(line, str):
            reasons["bad_shape"] += 1
            continue
        parts = line.split(SEP)
        if len(parts) != 6:
            reasons["bad_shape"] += 1
            continue
        ts_text, key, label, raw_grade, weight_text, note = parts
        if not _TS.match(ts_text):
            reasons["bad_ts"] += 1
            continue
        stamp = int(ts_text)
        if not _TS_MIN <= stamp <= _TS_MAX:
            reasons["bad_ts"] += 1
            continue
        if not _KEY.fullmatch(key):
            reasons["bad_key"] += 1
            continue
        if not _LABEL.fullmatch(label):
            reasons["bad_label"] += 1
            continue
        grade = canonical_grade(raw_grade)
        if grade not in _RANK:
            reasons["bad_grade"] += 1
            continue
        if not _WEIGHT.fullmatch(weight_text):
            reasons["bad_weight"] += 1
            continue
        weight = int(weight_text)
        if not _WEIGHT_MIN <= weight <= _WEIGHT_MAX:
            reasons["bad_weight"] += 1
            continue
        note = " ".join(note.split())
        if not note or len(note) > NOTE_MAX or not _NOTE.fullmatch(note):
            reasons["bad_note"] += 1
            continue
        records.append(
            {
                "id": len(records),
                "ts": stamp,
                "key": key,
                "label": label,
                "grade": grade,
                "weight": weight,
            }
        )
        meter.charge(1)
    return records, reasons
