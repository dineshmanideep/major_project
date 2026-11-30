"""Rate limits for the controller's MQTT input and for every HTTP API.

Token buckets: a key may send ``burst`` messages at once and then ``rate`` per
second. The number of remembered keys is bounded, so forged names cannot exhaust
memory.
"""

from __future__ import annotations

import threading
import time
from collections import Counter, OrderedDict
from typing import Callable, Hashable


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


# controller MQTT input:  kind -> (maximum bytes, all senders together (rate, burst),
#                                  one authenticated device (rate, burst))
MESSAGE_LIMITS = {
    "onboarding-hello": (4096, (500, 1000), (0.5, 6)),
    "onboarding-request": (6144, (200, 600), (0.5, 6)),
    "branch-key-ack": (1024, (2000, 4000), (20, 100)),
    "resync-request": (1024, (500, 1000), (1, 10)),
}


class ControllerLimits:
    """Two layers, because the broker does not tell us who really sent a message.

    1. Before any cryptography: size, and a cap per message type over all senders.
       This bounds the CPU a flood can use.
    2. After the sender has been authenticated: a cap per device. Forged messages
       never reach it, so nobody can use up another device's allowance.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.size = {kind: limit[0] for kind, limit in MESSAGE_LIMITS.items()}
        self.total = {kind: RateLimiter(*limit[1], clock=clock) for kind, limit in MESSAGE_LIMITS.items()}
        self.device = {kind: RateLimiter(*limit[2], clock=clock) for kind, limit in MESSAGE_LIMITS.items()}
        self.dropped: Counter = Counter()

    def admit(self, kind: str, size: int) -> bool:
        if size > self.size[kind]:
            self.dropped["too_large"] += 1
            return False
        if not self.total[kind].allow():
            self.dropped["total_rate"] += 1
            return False
        return True

    def admit_device(self, kind: str, device_id: str) -> bool:
        if not self.device[kind].allow(device_id):
            self.dropped["device_rate"] += 1
            return False
        return True
