"""
Optional server-wide upload rate limits (UPLOADS_PER_MINUTE, UPLOAD_BYTES_PER_MINUTE), as token
buckets.  Everything here is a no-op while both settings are 0, the default.
"""

import threading
import time

from . import config

# Replaceable so that tests can control time.
clock = time.monotonic


def _worker_processes():
    """Number of uwsgi worker processes sharing the server-wide limits (1 outside uwsgi)."""
    try:
        import uwsgi

        return max(1, int(uwsgi.numproc))
    except Exception:
        return 1


class TokenBucket:
    """A bucket that refills at `per_minute` tokens a minute and holds at most `capacity` tokens."""

    def __init__(self, per_minute, capacity, now):
        self.rate = per_minute / 60.0
        self.capacity = capacity
        self.tokens = capacity
        self.updated = now

    def refill(self, now):
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
        self.updated = now


# One lock for everything: the critical section is a few arithmetic operations, and a single lock
# makes "check every bucket, then take from all of them" trivially atomic.
_lock = threading.Lock()
_buckets = None


def _make_buckets():
    """
    Returns [(bucket, cost_function)].  Each worker process enforces an equal share of the limits,
    as workers do not share memory.
    """
    now = clock()
    procs = _worker_processes()
    buckets = []
    if config.UPLOADS_PER_MINUTE:
        share = config.UPLOADS_PER_MINUTE / procs
        buckets.append((TokenBucket(share, max(share, 1), now), lambda size: 1))
    if config.UPLOAD_BYTES_PER_MINUTE:
        share = config.UPLOAD_BYTES_PER_MINUTE / procs
        # The bucket has to be able to hold one maximum-size file or such a file could never pass.
        buckets.append((TokenBucket(share, max(share, config.MAX_FILE_SIZE), now), lambda s: s))
    return buckets


def allow_upload(size):
    """
    Returns True if an upload of `size` bytes is within the configured upload rate limits (always
    True when none is configured), consuming from the limits if so.  A refused upload consumes
    nothing.
    """
    global _buckets
    if not (config.UPLOADS_PER_MINUTE or config.UPLOAD_BYTES_PER_MINUTE):
        return True

    with _lock:
        if _buckets is None:
            _buckets = _make_buckets()
        now = clock()
        for bucket, _ in _buckets:
            bucket.refill(now)
        if any(bucket.tokens < cost(size) for bucket, cost in _buckets):
            return False
        for bucket, cost in _buckets:
            bucket.tokens -= cost(size)
        return True


def reset():
    """Discards the buckets so that they are rebuilt from the current config (for tests)."""
    global _buckets
    with _lock:
        _buckets = None
