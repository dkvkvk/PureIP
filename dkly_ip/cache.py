"""Small bounded caches shared by the network backends."""

import time
from collections import OrderedDict
from threading import Lock
from weakref import WeakSet


_registry = WeakSet()
_registry_lock = Lock()


class TTLCache:
    def __init__(self, maxsize, ttl, *, clock=None):
        if maxsize < 1 or ttl <= 0:
            raise ValueError("A cache needs positive capacity and TTL")
        self._maxsize = maxsize
        self._ttl = ttl
        self._clock = clock
        self._items = OrderedDict()
        self._lock = Lock()
        with _registry_lock:
            _registry.add(self)

    def _now(self):
        return self._clock() if self._clock is not None else time.monotonic()

    def _expire(self, now):
        for key, (deadline, _) in list(self._items.items()):
            if deadline <= now:
                del self._items[key]

    def get(self, key, default=None):
        with self._lock:
            item = self._items.get(key)
            if item is None:
                return default
            deadline, value = item
            if deadline <= self._now():
                del self._items[key]
                return default
            self._items.move_to_end(key)
            return value

    def set(self, key, value, *, ttl=None):
        with self._lock:
            now = self._now()
            if len(self._items) >= self._maxsize and key not in self._items:
                self._expire(now)
                if len(self._items) >= self._maxsize:
                    self._items.popitem(last=False)
            self._items[key] = (now + (self._ttl if ttl is None else ttl), value)
            self._items.move_to_end(key)

    def clear(self):
        with self._lock:
            self._items.clear()

    def __len__(self):
        with self._lock:
            self._expire(self._now())
            return len(self._items)


def clear_all_caches():
    with _registry_lock:
        caches = tuple(_registry)
    for cache in caches:
        cache.clear()
