"""Rate limits for the controller's MQTT input and for every HTTP API.

Token buckets: a key may send ``burst`` messages at once and then ``rate`` per
second. The number of remembered keys is bounded, so forged names cannot exhaust
memory. Limits can be changed while running (operator only, within safe ranges)
so the simulation can show their effect.
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter, OrderedDict
from typing import Any, Callable, Hashable


class RateLimiter:
    def __init__(self, rate: float, burst: float, max_keys: int = 4096,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.rate, self.burst, self.max_keys, self.clock = rate, burst, max_keys, clock
        self._buckets: "OrderedDict[Hashable, tuple[float, float]]" = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: Hashable = None) -> bool:
        """Spend one token of ``key``'s bucket; False when it is empty."""
        with self._lock:
            now = self.clock()
            tokens, last = self._buckets.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            allowed = tokens >= 1
            self._buckets[key] = (tokens - 1 if allowed else tokens, now)
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
            return allowed


def _number(changes: dict[str, Any], name: str, low: float, high: float) -> float:
    value = changes[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) \
            or not low <= value <= high:
        raise ValueError(f"{name} must be a number from {low:g} to {high:g}")
    return value


def _checked(changes: Any, ranges: dict[str, tuple[float, float]]) -> dict[str, float]:
    if not isinstance(changes, dict) or not set(changes) <= set(ranges):
        raise ValueError("unknown limit; allowed: " + ", ".join(ranges))
    return {name: _number(changes, name, *ranges[name]) for name in changes}


def _switch(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError("enabled must be true or false")
    return value


# controller MQTT input:  kind -> (maximum bytes, all senders together (rate, burst),
#                                  one authenticated device (rate, burst))
MESSAGE_LIMITS = {
    "onboarding-hello": (4096, (500, 1000), (0.5, 6)),
    "onboarding-request": (6144, (200, 600), (0.5, 6)),
    "branch-key-ack": (1024, (2000, 4000), (20, 100)),
    "resync-request": (1024, (500, 1000), (1, 10)),
}
MESSAGE_RANGES = {
    "size": (256, 524288),
    "total_rate": (0.1, 1_000_000), "total_burst": (1, 1_000_000),
    "device_rate": (0.1, 10_000), "device_burst": (1, 10_000),
}
COUNTERS = ("received", "too_large", "total_rate", "device_rate")


class ControllerLimits:
    """Two layers, because the broker does not tell us who really sent a message.

    1. Before any cryptography: size, and a cap per message type over all senders.
       This bounds the CPU a flood can use.
    2. After the sender has been authenticated: a cap per device. Forged messages
       never reach it, so they cannot use up another device's allowance. (Replayed
       genuine acknowledgements can: they carry no counter.)
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.restore()
        self.reset_counters()

    def restore(self) -> None:
        """Back to the built-in values."""
        self.enabled = True
        self.settings = {kind: dict(zip(MESSAGE_RANGES, (size, *total, *device)))
                         for kind, (size, total, device) in MESSAGE_LIMITS.items()}
        self.total: dict[str, RateLimiter] = {}
        self.device: dict[str, RateLimiter] = {}
        for kind in self.settings:
            self._rebuild(kind)

    def _rebuild(self, kind: str) -> None:
        s = self.settings[kind]
        self.total[kind] = RateLimiter(s["total_rate"], s["total_burst"], clock=self.clock)
        self.device[kind] = RateLimiter(s["device_rate"], s["device_burst"], clock=self.clock)

    def reset_counters(self) -> None:
        self.dropped: Counter = Counter()
        # every key exists from the start, so other threads can read while we count
        self.by_kind = {kind: dict.fromkeys(COUNTERS, 0) for kind in MESSAGE_LIMITS}

    def update(self, changes: dict[str, Any]) -> None:
        """``{"enabled": bool, "messages": {kind: {setting: number}}}``; all or nothing."""
        if not isinstance(changes, dict) or not set(changes) <= {"enabled", "messages"}:
            raise ValueError("expected enabled and/or messages")
        enabled = _switch(changes.get("enabled", self.enabled))
        messages = changes.get("messages", {})
        if not isinstance(messages, dict) or not set(messages) <= set(self.settings):
            raise ValueError("unknown message type")
        checked = {kind: _checked(values, MESSAGE_RANGES) for kind, values in messages.items()}
        self.enabled = enabled
        for kind, values in checked.items():
            if any(self.settings[kind][name] != value for name, value in values.items()):
                self.settings[kind] = {**self.settings[kind], **values}
                self._rebuild(kind)

    def state(self) -> dict[str, Any]:
        return {"enabled": self.enabled,
                "settings": {k: dict(v) for k, v in self.settings.items()},
                "defaults": {k: dict(zip(MESSAGE_RANGES, (s, *t, *d))) for k, (s, t, d) in MESSAGE_LIMITS.items()},
                "counters": {k: dict(v) for k, v in self.by_kind.items()}}

    def _drop(self, kind: str, reason: str) -> bool:
        self.dropped[reason] += 1
        self.by_kind[kind][reason] += 1
        return False

    def known(self, kind: str) -> bool:
        return kind in MESSAGE_LIMITS

    def admit(self, kind: str, size: int) -> bool:
        self.by_kind[kind]["received"] += 1
        if not self.enabled:
            return True
        if size > self.settings[kind]["size"]:
            return self._drop(kind, "too_large")
        if not self.total[kind].allow():
            return self._drop(kind, "total_rate")
        return True

    def admit_device(self, kind: str, device_id: str) -> bool:
        if self.enabled and not self.device[kind].allow(device_id):
            return self._drop(kind, "device_rate")
        return True


MAX_CONNECTIONS = 64
REQUEST_TIMEOUT_S = 10


class ApiLimits:
    """Limits of one HTTP server: requests and wrong logins per client address."""

    def __init__(self, rate: float, burst: float, floor_rate: float = 5, floor_burst: float = 20,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.defaults = {"rate": rate, "burst": burst, "failures_per_minute": 10, "failure_burst": 10}
        # the floors keep the operator's own page usable whatever is typed in
        self.ranges = {"rate": (floor_rate, 100_000), "burst": (floor_burst, 100_000),
                       "failures_per_minute": (1, 6000), "failure_burst": (1, 1000)}
        self.restore()
        self.reset_counters()

    def restore(self) -> None:
        self.enabled = True
        self.settings = dict(self.defaults)
        self._rebuild()

    def _rebuild(self) -> None:
        s = self.settings
        self.requests = RateLimiter(s["rate"], s["burst"], clock=self.clock)
        self.failures = RateLimiter(s["failures_per_minute"] / 60, s["failure_burst"], clock=self.clock)

    def reset_counters(self) -> None:
        self.counters = dict.fromkeys(
            ("requests", "too_many_requests", "bad_logins", "bad_logins_blocked", "connections_refused"), 0)

    def update(self, changes: dict[str, Any]) -> None:
        if not isinstance(changes, dict):
            raise ValueError("expected settings")
        changes = dict(changes)
        enabled = _switch(changes.pop("enabled", self.enabled))
        checked = _checked(changes, self.ranges)
        self.enabled = enabled
        if any(self.settings[name] != value for name, value in checked.items()):
            self.settings = {**self.settings, **checked}
            self._rebuild()

    def state(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "settings": dict(self.settings), "defaults": dict(self.defaults),
                "counters": dict(self.counters),
                "fixed": {"connections": MAX_CONNECTIONS, "timeout_s": REQUEST_TIMEOUT_S}}

    def allow_request(self, client: str) -> bool:
        self.counters["requests"] += 1
        if self.enabled and not self.requests.allow(client):
            self.counters["too_many_requests"] += 1
            return False
        return True

    def allow_failure(self, client: str) -> bool:
        self.counters["bad_logins"] += 1
        if self.enabled and not self.failures.allow(client):
            self.counters["bad_logins_blocked"] += 1
            return False
        return True
