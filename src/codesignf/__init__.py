"""Code signing trail pipeline.

Stages exchange plain dictionaries; the shapes below are part of the public
contract and stay stable:

    Record = {"id": int, "ts": int, "key": str, "label": str, "grade": str,
              "weight": int}
    Spec   = {"key": str, "min_grade": str, "since": int, "until": int,
              "limit": int}
    Hit    = {"id": int, "ts": int, "key": str, "label": str, "grade": str,
              "weight": int, "score": int}

Grades run from md5、sha1、sha256、sha384、sha512 in increasing order.

Work is counted in abstract units.  A stage charges one unit for each item it
touches; when the caller passes a meter that meter is charged, otherwise the
stage uses a throw-away one, so a count never depends on module state and a run
is reproducible from run to run.
"""

__all__ = ["Meter", "__version__"]

__version__ = "1"


class Meter:
    """Accumulates abstract work units."""

    __slots__ = ("ops",)

    def __init__(self):
        self.ops = 0

    def charge(self, units=1):
        units = int(units)
        if units > 0:
            self.ops += units

    def reset(self):
        self.ops = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Meter(ops=%d)" % self.ops
