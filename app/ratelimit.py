"""Sliding-window rate limiter with two interchangeable backends.

* memory  - thread-safe, bounded, self-cleaning. Fine for ONE process.
* redis   - shared by all workers/servers. Used automatically when REDIS_URL is set.

Only three primitives are needed: events(), record(), clear(). Everything else
(too_many, login throttling) is built on top of them, so both backends behave the same.
"""
import threading
import time
import uuid
from collections import deque

MAX_KEYS = 50_000  # memory backend hard cap (oldest keys are dropped beyond this)
SWEEP_EVERY = 60  # seconds


class MemoryBackend:
    def __init__(self):
        self._lock = threading.Lock()
        self._data = {}  # key -> (deque[timestamps], window)
        self._last_sweep = time.monotonic()

    def _sweep(self, now_wall):
        if time.monotonic() - self._last_sweep < SWEEP_EVERY and len(self._data) < MAX_KEYS:
            return
        self._last_sweep = time.monotonic()
        for key in list(self._data):
            q, window = self._data[key]
            while q and q[0] < now_wall - window:
                q.popleft()
            if not q:
                del self._data[key]
        # still too big (flood of unique keys): drop the oldest-touched keys
        if len(self._data) > MAX_KEYS:
            ordered = sorted(self._data.items(), key=lambda kv: kv[1][0][-1] if kv[1][0] else 0)
            for key, _ in ordered[: len(self._data) - MAX_KEYS]:
                del self._data[key]

    def events(self, key, window):
        now = time.time()
        with self._lock:
            self._sweep(now)
            item = self._data.get(key)
            if not item:
                return []
            q, _ = item
            while q and q[0] < now - window:
                q.popleft()
            if not q:
                del self._data[key]
                return []
            return list(q)

    def record(self, key, window):
        now = time.time()
        with self._lock:
            self._sweep(now)
            q, _ = self._data.get(key, (deque(), window))
            q.append(now)
            self._data[key] = (q, max(window, self._data.get(key, (None, 0))[1]))

    def clear(self, key):
        with self._lock:
            self._data.pop(key, None)

    def reset_all(self):
        with self._lock:
            self._data.clear()


class RedisBackend:
    PREFIX = "rl:"

    def __init__(self, client):
        self.r = client

    def events(self, key, window):
        now = time.time()
        k = self.PREFIX + key
        pipe = self.r.pipeline()
        pipe.zremrangebyscore(k, 0, now - window)
        pipe.zrange(k, 0, -1, withscores=True)
        _, rows = pipe.execute()
        return sorted(score for _member, score in rows)

    def record(self, key, window):
        now = time.time()
        k = self.PREFIX + key
        pipe = self.r.pipeline()
        pipe.zadd(k, {f"{now}:{uuid.uuid4().hex[:8]}": now})
        pipe.expire(k, int(window) + 60)
        pipe.execute()

    def clear(self, key):
        self.r.delete(self.PREFIX + key)

    def reset_all(self):
        for k in self.r.scan_iter(self.PREFIX + "*"):
            self.r.delete(k)


_backend = MemoryBackend()


def init_limiter(redis_url=None, client=None):
    """Pick the backend. `client` lets tests inject a fake Redis."""
    global _backend
    if client is not None:
        _backend = RedisBackend(client)
        return "redis"
    if redis_url:
        try:
            import redis  # optional dependency

            c = redis.Redis.from_url(redis_url, socket_timeout=1, socket_connect_timeout=1)
            c.ping()
            _backend = RedisBackend(c)
            return "redis"
        except Exception as exc:  # fail-safe: fall back loudly, never crash the shop
            print(f"[ratelimit] Redis unavailable ({exc!r}); using in-memory limiter")
    _backend = MemoryBackend()
    return "memory"


def backend():
    return _backend


def too_many(key: str, limit: int, window_seconds: int) -> bool:
    """True if `key` already made `limit` attempts in the window; otherwise records one."""
    if len(_backend.events(key, window_seconds)) >= limit:
        return True
    _backend.record(key, window_seconds)
    return False


def events(key, window_seconds):
    return _backend.events(key, window_seconds)


def record(key, window_seconds):
    _backend.record(key, window_seconds)


def clear(key):
    _backend.clear(key)


def reset_all():
    _backend.reset_all()


# ---------------------------------------------------------------- login throttling
LOGIN_WINDOW = 900  # 15 minutes
LOGIN_MAX_PER_ACCOUNT_IP = 5  # failures per (ip + email) before a hard stop
LOGIN_MAX_PER_IP = 30  # failures per ip across all emails
FREE_TRIES = 2  # no delay for the first failures, then 2s, 4s, 8s ...


def login_blocked(ip_key: str, acct_key: str) -> bool:
    """Progressive delay + hard cap. Keyed by IP (+ email), NEVER by the account alone,
    so a stranger cannot lock somebody else out from another IP."""
    if len(_backend.events(ip_key, LOGIN_WINDOW)) >= LOGIN_MAX_PER_IP:
        return True
    ev = _backend.events(acct_key, LOGIN_WINDOW)
    n = len(ev)
    if n >= LOGIN_MAX_PER_ACCOUNT_IP:
        return True
    if n > FREE_TRIES:
        wait = min(2 ** (n - FREE_TRIES), LOGIN_WINDOW)
        if time.time() - ev[-1] < wait:
            return True
    return False


def login_failed(ip_key: str, acct_key: str) -> None:
    _backend.record(ip_key, LOGIN_WINDOW)
    _backend.record(acct_key, LOGIN_WINDOW)


def login_succeeded(acct_key: str) -> None:
    _backend.clear(acct_key)
