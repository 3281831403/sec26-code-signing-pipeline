"""Public checks for the Code signing trail pipeline.

The batch below is generated deterministically so a failure is reproducible.
Nothing here measures a budget; these checks pin the contract the counted
targets rest on: what a batch reports about itself, what a hit looks like, how a
grade floor and a span narrow a result, and that a malformed segment never
reaches the payload list.
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

import pytest

NAME = "sec26-code-signing-pipeline"
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / NAME / "src"))

from codesignf import Meter, cache, index, pipeline, query  # noqa: E402
KEYS = ('3f7a1c9e5b2d48c1a0f6e7d8b9c0a1f2', '9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e', 'a1b2c3d4e5f60718293a4b5c6d7e8f90', '0f1e2d3c4b5a69788796a5b4c3d2e1f0', '5a6b7c8d9e0f1a2b3c4d5e6f708192a3', 'c3d4e5f60718293a4b5c6d7e8f90a1b2', '7e8f90a1b2c3d4e5f60718293a4b5c6d', '2b3c4d5e6f708192a3b4c5d6e7f8091a', 'd4e5f60718293a4b5c6d7e8f90a1b2c3', '8f90a1b2c3d4e5f60718293a4b5c6d7e', '3c4d5e6f708192a3b4c5d6e7f8091a2b', 'e5f60718293a4b5c6d7e8f90a1b2c3d4', '90a1b2c3d4e5f60718293a4b5c6d7e8f', '4d5e6f708192a3b4c5d6e7f8091a2b3c', 'f60718293a4b5c6d7e8f90a1b2c3d4e5', 'a1b2c3d4e5f6071829a0b1c2d3e4f5a6')
LABELS = ('Contoso Ltd', 'Fabrikam Inc', 'Northwind Traders', 'Tailspin Toys', 'Adventure Works', 'Wingtip Systems', 'Litware Corp', 'Proseware GmbH')
GRADES = ('md5', 'sha1', 'sha256', 'sha384', 'sha512')
ALIASES = {'md-5': 'md5', 'sha-1': 'sha1', 'sha-256': 'sha256', 'sha2-256': 'sha256', 'sha2-384': 'sha384', 'sha2-512': 'sha512'}
SEP = ','
RANK = {name: position for position, name in enumerate(GRADES)}
KEY_WEIGHTS = (0.14, 0.12, 0.11, 0.09, 0.09, 0.08, 0.07, 0.06, 0.05, 0.05, 0.04, 0.04, 0.02, 0.02, 0.01, 0.01)
WEIGHT_WEIGHTS = (0.24, 0.2, 0.16, 0.13, 0.1, 0.07, 0.05, 0.03, 0.02)
GRADE_WEIGHTS = (0.06, 0.12, 0.44, 0.24, 0.14)
WEIGHTS = (0, 1, 2, 3, 4, 5, 6, 7, 8)
VERBS = ('signed', 'verified', 'countersigned', 'timestamped', 'anchored')
OBJECTS = ('artifact', 'bundle', 'digest', 'chain', 'leaf')
TAILS = ('by token', 'at build', 'from vault', 'in batch', 'on import')

TS_MIN, TS_MAX = 1600000000, 1900000000
WEIGHT_MIN, WEIGHT_MAX = 0, 8
NOTE_MAX = 100
LIMIT_MAX = 36
TS_OK = 1700000000
HIT_FIELDS = {"id", "ts", "key", "label", "grade", "weight", "score"}

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "keys",
    "grades",
    "requests",
    "hits",
    "cache_hits",
    "cache_misses",
    "top_keys",
    "newest_ts",
    "version",
}

REASON_CODES = (
    "bad_shape",
    "bad_ts",
    "bad_key",
    "bad_label",
    "bad_grade",
    "bad_weight",
    "bad_note",
)

_TS_RE = re.compile(r"[0-9]{10}\Z")
_KEY_RE = re.compile('[0-9a-f]{24,64}')
_LABEL_RE = re.compile('[A-Z][A-Za-z0-9 .-]{2,28}')
_NOTE_RE = re.compile('[a-z0-9 .-]+')
_WEIGHT_RE = re.compile(r"[0-9]{1,4}\Z")


# --------------------------------------------------------------------------- #
# batch construction
# --------------------------------------------------------------------------- #
def row(ts, key, label, grade, weight, note):
    return SEP.join((str(ts), key, label, grade, str(weight), note))


def make_lines(seed, n):
    """Deterministic batch of well formed segments."""
    rng = random.Random(seed)
    stamp = 1699990000
    lines = []
    for _ in range(n):
        stamp += rng.randint(5, 45)
        key = rng.choices(KEYS, weights=KEY_WEIGHTS)[0]
        label = rng.choice(LABELS)
        grade = rng.choices(GRADES, weights=GRADE_WEIGHTS)[0]
        if rng.random() < 0.18:
            grade = grade.upper()
        elif rng.random() < 0.16:
            spellings = [alias for alias, target in ALIASES.items() if target == grade]
            if spellings:
                grade = spellings[rng.randrange(len(spellings))]
        weight = rng.choices(WEIGHTS, weights=WEIGHT_WEIGHTS)[0]
        note = "%s %s %s" % (rng.choice(VERBS), rng.choice(OBJECTS), rng.choice(TAILS))
        lines.append(row(stamp, key, label, grade, weight, note))
    return lines


def malformed_rows():
    """Twenty one malformed segments, exactly three per reason code."""
    good = row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text")
    six = good.split(SEP)
    short = SEP.join(six[:5])
    long = good + SEP + "extra"
    return [
        # bad_shape
        "not-a-segment",
        short,
        long,
        # bad_ts
        row(170000000, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_MIN - 1, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_MAX + 1, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        # bad_key
        row(TS_OK, "", LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0] + " ", LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, "KEY_WITH_CAPS", LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        # bad_label
        row(TS_OK, KEYS[0], "", GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0] + "!", GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], "z", GRADES[0], WEIGHTS[0], "clean note text"),
        # bad_grade
        row(TS_OK, KEYS[0], LABELS[0], "fatal", WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], "", WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], "GRADE2", WEIGHTS[0], "clean note text"),
        # bad_weight
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHT_MAX + 1, "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], "abc", "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], "-1", "clean note text"),
        # bad_note
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], ""),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "   "),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "x" * (NOTE_MAX + 1)),
    ]


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` segments that carries ``bad`` malformed ones."""
    good = make_lines(seed, total - bad)
    pool = malformed_rows()
    noisy = (pool * ((bad + len(pool) - 1) // len(pool)))[:bad]
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


# --------------------------------------------------------------------------- #
# ground truth
# --------------------------------------------------------------------------- #
def canonical_grade(text):
    if not isinstance(text, str):
        return ""
    name = text.strip().lower()
    return ALIASES.get(name, name)


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        if not isinstance(line, str):
            continue
        parts = line.split(SEP)
        if len(parts) != 6:
            continue
        ts_text, key, label, raw_grade, weight_text, note = parts
        if not _TS_RE.match(ts_text):
            continue
        stamp = int(ts_text)
        if not TS_MIN <= stamp <= TS_MAX:
            continue
        if not _KEY_RE.fullmatch(key) or not _LABEL_RE.fullmatch(label):
            continue
        grade = canonical_grade(raw_grade)
        if grade not in RANK:
            continue
        if not _WEIGHT_RE.fullmatch(weight_text):
            continue
        weight = int(weight_text)
        if not WEIGHT_MIN <= weight <= WEIGHT_MAX:
            continue
        note = " ".join(note.split())
        if not note or len(note) > NOTE_MAX or not _NOTE_RE.fullmatch(note):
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
    return records


def score_of(record):
    return RANK[record["grade"]] * 10 ** 12 + record["weight"] * 10 ** 9 + record["ts"]


def reference_hits(records, spec):
    floor = RANK[spec["min_grade"]]
    pairs = [
        (score_of(record), record["id"])
        for record in records
        if record["key"] == spec["key"]
        and RANK[record["grade"]] >= floor
        and spec["since"] <= record["ts"] <= spec["until"]
    ]
    pairs.sort(key=lambda pair: (-pair[0], pair[1]))
    answer = []
    for score_value, record_id in pairs[: spec["limit"]]:
        record = records[record_id]
        answer.append(
            {
                "id": record["id"],
                "ts": record["ts"],
                "key": record["key"],
                "label": record["label"],
                "grade": record["grade"],
                "weight": record["weight"],
                "score": score_value,
            }
        )
    return answer


def make_specs(seed, n, newest, limit=5):
    rng = random.Random(seed)
    specs = []
    for _ in range(n):
        span = rng.choice((120, 3600, 86400))
        specs.append(
            {
                "key": rng.choices(KEYS, weights=KEY_WEIGHTS)[0],
                "min_grade": rng.choice(GRADES),
                "since": newest - span,
                "until": newest + 60,
                "limit": limit,
            }
        )
    return specs


def newest_of(records):
    return max(record["ts"] for record in records)


def busiest_key(records):
    counts = {}
    for record in records:
        counts[record["key"]] = counts.get(record["key"], 0) + 1
    return max(sorted(counts), key=lambda name: counts[name])


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


def snapshot(state):
    return (
        pipeline.summarize(state),
        pipeline.text(state),
        index.serialize(state["index"]),
        state["cache"].stats(),
        dict(state["stats"]),
    )

# --------------------------------------------------------------------------- #
# public checks
# --------------------------------------------------------------------------- #
def test_batch_counts_clean_and_malformed():
    lines = make_lines(11, 46) + malformed_rows()[:10]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 10
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 10


def test_hit_shape_and_order():
    lines = make_lines(12, 120)
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    newest = newest_of(reference)
    spec = {
        "key": busiest_key(reference),
        "min_grade": GRADES[0],
        "since": newest - 86400,
        "until": newest + 60,
        "limit": 5,
    }
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert len(hits) == 5
    for hit in hits:
        assert set(hit) == HIT_FIELDS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["score"], int) and not isinstance(hit["score"], bool)
        assert hit["grade"] in RANK
    order = [(-hit["score"], hit["id"]) for hit in hits]
    assert order == sorted(order)


def test_floor_and_span_narrow_result():
    lines = make_lines(13, 140)
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    newest = newest_of(reference)
    spec = {
        "key": busiest_key(reference),
        "min_grade": GRADES[1],
        "since": newest - 86400,
        "until": newest + 60,
        "limit": 10,
    }
    answer = pipeline.search(state, spec)
    assert ids(answer["hits"]) == ids(reference_hits(reference, spec))
    assert all(RANK[hit["grade"]] >= RANK[GRADES[1]] for hit in answer["hits"])


def test_malformed_segments_do_not_reach_payload():
    good = make_lines(14, 24)
    lines = good[:12] + malformed_rows()[:10] + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == 10
    assert report["records"] == 24


def test_summary_schema_complete():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    assert isinstance(report["top_keys"], list)
    assert len(report["top_keys"]) <= 3
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
