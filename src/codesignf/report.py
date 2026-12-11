"""Run summary.

The summary is what an operator pastes into a ticket: the intake counters, the
shape of the admitted set and the request tally.  Every number is a plain
integer, the reason counters and the busiest digests are ordered, and the
text is canonical JSON, so two runs over one batch render the same bytes.
"""

from __future__ import annotations

import json

from .ingest import GRADES

TOP_N = 3

FIELDS = (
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
)


def build(state):
    """Collect the counters and the shape of a run."""
    stats = state["stats"]
    index = state["index"]
    records = index["records"]
    counts = {}
    grades = {}
    newest = 0
    for record in records:
        counts[record["key"]] = counts.get(record["key"], 0) + 1
        grades[record["grade"]] = grades.get(record["grade"], 0) + 1
        if record["ts"] > newest:
            newest = record["ts"]
    top = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:TOP_N]
    cache_stats = state["cache"].stats()
    return {
        "accepted": int(stats["accepted"]),
        "rejected": int(stats["rejected"]),
        "reject_reasons": {
            code: int(stats["reject_reasons"].get(code, 0))
            for code in sorted(stats["reject_reasons"])
        },
        "records": len(records),
        "keys": len(counts),
        "grades": [[name, int(grades.get(name, 0))] for name in GRADES],
        "requests": int(stats["requests"]),
        "hits": int(stats["hits"]),
        "cache_hits": int(cache_stats["hits"]),
        "cache_misses": int(cache_stats["misses"]),
        "top_keys": [[name, int(count)] for name, count in top],
        "newest_ts": int(newest),
        "version": "1",
    }


def render(report):
    """Render a summary as readable text."""
    return json.dumps(report, indent=1, ensure_ascii=True, sort_keys=True)
