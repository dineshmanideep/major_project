"""Active network attacker (a malicious broker / on-path adversary).

It sniffs every telemetry packet (ciphertext only), then on request replays,
tampers with, redirects or forges packets. Success means every subscriber
*rejects* the packet; the dashboard shows the rejection reasons.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from sim.common import (
    LimitedServer,
    BOOTSTRAP, BROKER_HOST, BROKER_PORT, CONTROL, EVENTS, EventEmitter, JsonHandler, connect_with_retry,
    load_event_key, load_token, new_client,
)
from src.message_envelope import serialise_envelope


CONTROLLER_URL = "http://controller:8080"
FLOOD_KINDS = ("onboarding-hello", "onboarding-request", "resync-request", "branch-key-ack")
FLOODS = ("flood", "controller_oversized", "token_guess", "api_burst", "broker_oversized", "broker_connections")
BROKER_PROBE_BYTES = 560_000          # above the broker's message limit, below its packet limit


def forged_message(kind: str) -> bytes:
    """Looks right (correct fields and sizes) so the controller has to check it; never verifies."""
    blob = lambda n: base64.b64encode(os.urandom(n)).decode()
    if kind == "onboarding-hello":
        body = {"v": 2, "issued": 9_999_999_999_999, "signature": blob(2420)}
    elif kind == "onboarding-request":
        body = {"v": 2, "challenge": "0" * 48, "kem_public_key": blob(800), "signature": blob(2420)}
    else:
        body = {"branch": "factory", "counter": 9_999_999, "key_version": 1, "nonce": blob(12), "ciphertext": blob(22)}
    return json.dumps(body).encode()


def http_status(path: str, token: str | None = None) -> int:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with urllib.request.urlopen(urllib.request.Request(CONTROLLER_URL + path, headers=headers), timeout=10) as reply:
            return reply.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return 0


def mqtt_connect(client_id: str) -> tuple[socket.socket | None, bool]:
    """Open one bare MQTT 3.1.1 connection; True if the broker accepted it."""
    name = client_id.encode()
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + len(name).to_bytes(2, "big") + name
    sock = None
    try:
        sock = socket.create_connection((BROKER_HOST, BROKER_PORT), timeout=3)
        sock.sendall(bytes([0x10, len(body)]) + body)
        reply = sock.recv(4)
        return sock, len(reply) == 4 and reply[0] == 0x20 and reply[3] == 0
    except OSError:
        return sock, False


class Attacker:
    def __init__(self) -> None:
        self.results: list[dict[str, Any]] = []
        self.running: str | None = None
        self.client = new_client("attacker")
        self.client.on_connect = lambda c, *a: c.subscribe("#", 0)
        self.client.on_message = self._sniff
        self.events = EventEmitter(self.client, "attacker", load_event_key("attacker"))
        self.captured: dict[str, bytes] = {}
        self.sniffed = 0
        self.lock = threading.Lock()

    def start(self) -> None:
        connect_with_retry(self.client)
        self.client.loop_start()

    def _sniff(self, client, userdata, msg) -> None:  # type: ignore[no-untyped-def]
        if msg.topic.startswith(("_bootstrap", "_sim")) or msg.topic.endswith("/redirected"):
            return
        with self.lock:
            self.captured[msg.topic] = bytes(msg.payload)
            self.sniffed += 1

    def _pick(self, topic: str | None) -> tuple[str, bytes]:
        with self.lock:
            if not self.captured:
                raise ValueError("nothing captured yet")
            chosen = topic if topic in self.captured else sorted(self.captured)[0]
            return chosen, self.captured[chosen]

    # ------------------------------------------------- floods (rate-limit demonstration)
    def _start_flood(self, kind: str, options: dict[str, Any]) -> dict[str, Any]:
        count = options.get("count", 5000)
        message = options.get("message", "onboarding-hello")
        target = str(options.get("device", "gateway"))
        if not isinstance(count, int) or not 1 <= count <= 50_000:
            raise ValueError("count must be from 1 to 50000")
        if message not in FLOOD_KINDS:
            raise ValueError("unknown message type")
        if not target or any(c in target for c in "/+#"):
            raise ValueError("invalid device name")
        with self.lock:
            if self.running:
                raise ValueError(f"still running: {self.running}")
            self.running = kind
        threading.Thread(target=self._run_flood, args=(kind, count, message, target), daemon=True).start()
        return {"attack": kind, "started": True}

    def _run_flood(self, kind: str, count: int, message: str, target: str) -> None:
        started = time.monotonic()
        try:
            if kind == "flood":
                self._publish_many(f"{BOOTSTRAP}/{target}/{message}", forged_message(message), count)
                text = f"sent {count} forged {message} messages in the name of {target}"
            elif kind == "controller_oversized":
                self._publish_many(f"{BOOTSTRAP}/{target}/{message}", b"x" * 100_000, 50)
                text = f"sent 50 messages of 100000 bytes as {message}"
            elif kind == "token_guess":
                codes = Counter(http_status("/state", f"guess{i}") for i in range(30))
                text = f"30 wrong tokens: {codes[401]} answered 401 (checked), {codes[429]} answered 429 (blocked)"
            elif kind == "api_burst":
                with ThreadPoolExecutor(20) as pool:
                    codes = Counter(pool.map(lambda _: http_status("/state"), range(800)))
                text = (f"800 requests to the controller API: {codes[401]} answered, {codes[429]} refused with 429"
                        + (f", {codes[0]} connections dropped" if codes[0] else ""))
            elif kind == "broker_oversized":
                text = self._probe_broker_size()
            else:
                text = self._probe_broker_connections(min(count, 1000))
        except Exception as exc:  # noqa: BLE001 - report instead of dying silently
            text = f"failed: {exc!r}"
        with self.lock:
            self.results = (self.results + [{"ts": time.time(), "attack": kind, "result": text,
                                             "seconds": round(time.monotonic() - started, 1)}])[-12:]
            self.running = None
        self.events.emit("attack_result", attack=kind, result=text)

    def _publish_many(self, topic: str, payload: bytes, count: int) -> None:
        client = new_client("attacker-flood")
        connect_with_retry(client, 5)
        client.loop_start()
        try:
            for index in range(count):
                sent = client.publish(topic, payload, qos=0)
                if index % 100 == 99 or index == count - 1:       # keep a steady stream instead of one big queue
                    sent.wait_for_publish(30)
        finally:
            client.disconnect()
            client.loop_stop()

    def _probe_broker_size(self) -> str:
        """Send a small and an over-sized message and see which one the broker delivers."""
        got: list[int] = []
        topic = f"_probe/size/{os.urandom(4).hex()}"
        ready = threading.Event()
        client = new_client("attacker-probe")
        client.on_message = lambda c, u, m: got.append(len(m.payload))
        client.on_subscribe = lambda *a: ready.set()
        connect_with_retry(client, 5)
        client.subscribe(topic, 1)
        client.loop_start()
        try:
            ready.wait(3)
            client.publish(topic, b"x" * 1000, qos=1)
            client.publish(topic, b"x" * BROKER_PROBE_BYTES, qos=1)
            time.sleep(2)
        finally:
            client.disconnect()
            client.loop_stop()
        small, large = 1000 in got, BROKER_PROBE_BYTES in got
        return (f"broker delivered the 1000-byte message: {'yes' if small else 'NO'}; "
                f"the {BROKER_PROBE_BYTES}-byte message: {'YES (no limit in force)' if large else 'no, dropped'}")

    def _probe_broker_connections(self, count: int) -> str:
        sockets, accepted = [], 0
        try:
            for index in range(count):
                sock, ok = mqtt_connect(f"flood-{index}-{os.urandom(3).hex()}")
                if sock:
                    sockets.append(sock)
                accepted += ok
            time.sleep(3)           # hold them, so the effect on the broker statistics is visible
        finally:
            for sock in sockets:
                sock.close()
        return f"tried {count} connections: {accepted} accepted, {count - accepted} refused (released after 3 s)"

    def attack(self, kind: str, topic: str | None = None, options: dict[str, Any] | None = None) -> dict[str, Any]:
        if kind == "reset":
            with self.lock:
                self.captured, self.sniffed, self.results = {}, 0, []
            return {"attack": kind}
        if kind in FLOODS:
            return self._start_flood(kind, options or {})
        if kind == "fake_command":  # unsigned "go offline" for a device
            self.client.publish(f"{CONTROL}/gateway", json.dumps(
                {"cmd": "offline", "target": "gateway", "issued": int(time.time() * 1000), "signature": "AAAA"}), qos=1)
            self.events.emit("attack", attack=kind, topic=f"{CONTROL}/gateway")
            return {"attack": kind, "topic": f"{CONTROL}/gateway"}
        if kind == "fake_event":  # pretend to be the gateway towards the dashboard
            body = json.dumps({"ts": time.time(), "source": "gateway", "kind": "went_offline"})
            self.client.publish(f"{EVENTS}/gateway", json.dumps({"body": body, "mac": "0" * 64}), qos=0)
            self.events.emit("attack", attack=kind, topic=f"{EVENTS}/gateway")
            return {"attack": kind, "topic": f"{EVENTS}/gateway"}
        chosen, payload = self._pick(topic)
        if kind == "replay":  # exact copy of a valid packet
            self.client.publish(chosen, payload, qos=0)
            out_topic = chosen
        elif kind == "tamper":  # flip one ciphertext bit
            envelope = json.loads(payload)
            raw = bytearray(base64.b64decode(envelope["ciphertext"]))
            raw[0] ^= 0x01
            envelope["ciphertext"] = base64.b64encode(bytes(raw)).decode()
            self.client.publish(chosen, serialise_envelope(envelope), qos=0)
            out_topic = chosen
        elif kind == "redirect":  # valid packet moved to another topic
            out_topic = chosen.rsplit("/", 1)[0] + "/redirected"
            self.client.publish(out_topic, payload, qos=0)
        elif kind == "forge":  # attacker-encrypted packet under a random key
            envelope = json.loads(payload)
            envelope["nonce"] = base64.b64encode(os.urandom(12)).decode()
            envelope["ciphertext"] = base64.b64encode(os.urandom(32)).decode()
            envelope["tag"] = base64.b64encode(os.urandom(16)).decode()
            envelope["sequence"] = int(time.time() * 1000) + 10**6
            self.client.publish(chosen, serialise_envelope(envelope), qos=0)
            out_topic = chosen
        else:
            raise ValueError(f"unknown attack {kind!r}")
        self.events.emit("attack", attack=kind, topic=out_topic)
        return {"attack": kind, "topic": out_topic}

    def state(self) -> dict[str, Any]:
        with self.lock:
            return {"sniffed_packets": self.sniffed, "topics_seen": sorted(self.captured),
                    "results": list(self.results), "running": self.running,
                    "note": "attacker sees only topic names and ciphertext"}


def main() -> None:
    attacker = Attacker()
    attacker.start()

    token = load_token("attacker")

    class Handler(JsonHandler):
        def do_GET(self) -> None:  # noqa: N802
            if not self.has_token(token):
                return self.refuse("Authorization" in self.headers)
            self.send_json(200, attacker.state())

        def do_POST(self) -> None:  # noqa: N802
            if not self.has_token(token):
                return self.refuse("Authorization" in self.headers)
            try:
                body = self.read_json()
                self.send_json(200, attacker.attack(body["attack"], body.get("topic"), body))
            except (ValueError, KeyError, TypeError) as exc:
                self.send_json(400, {"error": str(exc)})

    LimitedServer(("0.0.0.0", 8081), Handler).serve_forever()


if __name__ == "__main__":
    main()
