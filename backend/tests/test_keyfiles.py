"""Keys made on first use: whole, private, and one for everyone."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from app import keyfiles
from app.shared.rate_limit import RateLimitConfig, RateLimiter


def test_everyone_starting_together_gets_the_same_key(tmp_path: Path) -> None:
    path = tmp_path / "new" / "a.key"
    got: list[bytes] = []

    def make() -> bytes:
        time.sleep(0.01)
        return os.urandom(32)

    def start() -> None:
        got.append(keyfiles.read_or_create(path, make))

    threads = [threading.Thread(target=start) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(got) == 12 and len(set(got)) == 1 and len(got[0]) == 32
    assert path.stat().st_mode & 0o777 == 0o600
    assert os.listdir(path.parent) == ["a.key"], "nothing left behind"


def test_the_limiter_forgets_addresses_nobody_uses(monkeypatch) -> None:
    limiter, rule = RateLimiter(), RateLimitConfig(5, 60, "/x")
    now = time.time()
    monkeypatch.setattr("app.shared.rate_limit.time.time", lambda: now)
    for number in range(500):
        limiter.is_rate_limited(f"10.0.{number}", rule)
    now += 121
    limiter.is_rate_limited("another", rule)
    assert list(limiter.buckets) == ["another"]
