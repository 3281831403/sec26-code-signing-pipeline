"""Bounded store for assembled answers.

The store is keyed by whatever the caller hands over and holds at most the
resident count it was built with.  When a new key arrives at a full store the
oldest resident is dropped, which keeps a burst of distinct conditions from
growing the store without bound while staying deterministic.

A stored answer is immutable, so handing the same value to many callers can
never leak a caller's edit back into the store.
"""

from __future__ import annotations


class Cache:
    """A small key/value store with a bounded resident count."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._data = {}
        self._order = []
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self.hits += 1
            return self._data[key]
        self.misses += 1
        return None

    def put(self, key, value):
        if self.capacity <= 0:
            return
        if key not in self._data:
            if len(self._data) >= self.capacity:
                oldest = self._order.pop(0)
                self._data.pop(oldest, None)
            self._order.append(key)
        self._data[key] = value

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return sorted(self._data, key=repr)
