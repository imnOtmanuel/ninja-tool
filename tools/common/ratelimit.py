"""Token-bucket rate limiter, per-host."""
import time
import threading


class TokenBucket:
    def __init__(self, rate_per_sec: float, burst: int = 1):
        self.rate = max(0.0001, float(rate_per_sec))
        self.capacity = max(1, int(burst))
        self.tokens = float(self.capacity)
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, tokens: float = 1.0) -> float:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.updated
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.updated = now
            if self.tokens >= tokens:
                self.tokens -= tokens
                return 0.0
            need = tokens - self.tokens
            wait = need / self.rate
        time.sleep(wait)
        with self._lock:
            self.updated = time.monotonic()
            self.tokens = max(0.0, self.tokens - tokens)
        return wait


class Limiter:
    def __init__(self, rate_per_sec: float = 2.0, burst: int = 1):
        self.rate = rate_per_sec
        self.burst = burst
        self._buckets = {}
        self._lock = threading.Lock()

    def get(self, host: str) -> TokenBucket:
        with self._lock:
            if host not in self._buckets:
                self._buckets[host] = TokenBucket(self.rate, self.burst)
            return self._buckets[host]
