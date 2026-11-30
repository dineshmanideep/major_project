"""Active network attacker (a malicious broker / on-path adversary).

It sniffs every telemetry packet (ciphertext only), then on request replays,
tampers with, redirects or forges packets. Success means every subscriber
*rejects* the packet; the dashboard shows the rejection reasons.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from http.server import ThreadingHTTPServer
from typing import Any

from sim.common import (
    CONTROL, EVENTS, EventEmitter, JsonHandler, connect_with_retry, load_event_key, load_token, new_client,
)
from src.message_envelope import serialise_envelope


class Attacker:
    def __init__(self) -> None:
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

    def attack(self, kind: str, topic: str | None = None) -> dict[str, Any]:
        if kind == "reset":
            with self.lock:
                self.captured, self.sniffed = {}, 0
            return {"attack": kind}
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
                    "note": "attacker sees only topic names and ciphertext"}


def main() -> None:
    attacker = Attacker()
    attacker.start()

    token = load_token("attacker")

    class Handler(JsonHandler):
        def do_GET(self) -> None:  # noqa: N802
            if not self.has_token(token):
                return self.send_json(401, {"error": "token required"})
            self.send_json(200, attacker.state())

        def do_POST(self) -> None:  # noqa: N802
            if not self.has_token(token):
                return self.send_json(401, {"error": "token required"})
            try:
                body = self.read_json()
                self.send_json(200, attacker.attack(body["attack"], body.get("topic")))
            except (ValueError, KeyError, TypeError) as exc:
                self.send_json(400, {"error": str(exc)})

    ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()


if __name__ == "__main__":
    main()
