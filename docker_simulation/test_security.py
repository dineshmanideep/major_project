"""Attack tests against the real controller and device code, without a broker.

Each test records or forges a message and checks that it is refused.

  cd docker_simulation && ../.venv/bin/python -m unittest test_security
"""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
_TMP = tempfile.TemporaryDirectory()
os.environ["PROVISION_DIR"] = _TMP.name
os.environ["DASHBOARD_URL"] = "http://127.0.0.1:1"

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from paho.mqtt.client import topic_matches_sub  # noqa: E402

import generate  # noqa: E402
from sim import common  # noqa: E402
from sim.controller import Controller  # noqa: E402
from sim.device import Device  # noqa: E402
from src import pq_auth  # noqa: E402
from src.lkh_tree import _lkh_aad  # noqa: E402
from src.message_envelope import encrypt_payload, serialise_envelope  # noqa: E402

MOTOR, OVEN = "factory/line3/motor", "factory/line3/oven"
SPEED = f"{MOTOR}/speed"


class FakeClient:
    def __init__(self, bus, owner):
        self.bus, self.owner, self.subs = bus, owner, []

    def subscribe(self, topics, qos=0):
        self.subs += [t for t, _ in topics] if isinstance(topics, list) else [topics]

    def publish(self, topic, payload, qos=0):
        raw = payload.encode() if isinstance(payload, str) else bytes(payload)
        self.bus.queue.append((topic, raw))


class Bus:
    """An in-memory broker that records everything, like an eavesdropper would."""

    def __init__(self):
        self.queue, self.log, self.events, self.nodes = deque(), [], [], []
        self.blocked = lambda topic: False

    def add(self, node):
        node.client = FakeClient(self, node)
        node.events.client = node.client
        self.nodes.append(node)
        node._on_connect(node.client, None, None, 0)

    def pump(self):
        while self.queue:
            topic, payload = self.queue.popleft()
            if topic.startswith("_sim/events/"):
                self.events.append(json.loads(payload))
                continue
            self.log.append((topic, payload))
            if self.blocked(topic):
                continue
            for node in self.nodes:
                if any(topic_matches_sub(sub, topic) for sub in node.client.subs):
                    node._on_message(node.client, None, SimpleNamespace(topic=topic, payload=payload))

    def seen(self, kind, source=None):
        return [e for e in self.events if e["kind"] == kind and source in (None, e["source"])]

    def recorded(self, suffix):
        return [(t, p) for t, p in self.log if t.endswith(suffix)]


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.topology = generate.factory()
        directory = Path(_TMP.name)
        common.save_identity(directory, "controller")
        for device_id in self.topology["devices"]:
            common.save_identity(directory / "devices", device_id)
        self.bus = Bus()
        self.controller = Controller(self.topology)
        self.bus.add(self.controller)
        self.dev = {d: Device(d, self.topology) for d in self.topology["devices"]}
        for device in self.dev.values():
            self.bus.add(device)
        self.bus.pump()

    # helpers
    def send(self, topic, payload):
        self.bus.queue.append((topic, payload))
        self.bus.pump()

    def publish(self, publisher="motor-01", topic=SPEED, branch=MOTOR):
        device = self.dev[publisher]
        client = device.lkh[branch]
        device.sequence += 1
        envelope = encrypt_payload(b'{"v":1,"ts":0}', topic, client.root_key, branch, publisher,
                                   client.key_version, device.sequence)
        wire = device._sign_envelope(topic, envelope)
        self.send(topic, wire)
        return wire

    def root(self, device, branch=MOTOR):
        return self.dev[device].lkh[branch].root_key

    def rejects(self, device, reason):
        return [e for e in self.bus.seen("decrypt_reject", device) if e["reason"] == reason]

    # ------------------------------------------------------------ baseline
    def test_honest_flow(self):
        for device in self.dev.values():
            self.assertEqual(sorted(device.lkh), sorted(device.branches))
        self.publish()
        self.assertEqual({e["source"] for e in self.bus.seen("decrypt_ok")}, {"gateway", "vendor"})
        self.assertFalse(self.bus.seen("credential_rejected") + self.bus.seen("device_error"))

    # ------------------------------------------------------------ onboarding
    def test_replayed_onboarding_request_is_refused(self):
        topic, request = self.bus.recorded("vendor/onboarding-request")[0]
        session = self.controller.sessions["vendor"]
        self.send(topic, request)
        self.assertEqual(self.controller.sessions["vendor"], session)
        self.assertIn("used or expired", self.bus.seen("onboard_rejected")[-1]["reason"])

    def test_replayed_onboarding_response_is_refused(self):
        topic, response = self.bus.recorded("vendor/onboarding-response")[0]
        self.bus.blocked = lambda t: t.endswith("vendor/onboarding-response")  # attacker holds back the real one
        self.dev["vendor"].restart()
        self.bus.pump()
        self.bus.blocked = lambda t: False
        self.send(topic, response)
        self.assertIsNone(self.dev["vendor"].session)

    def test_forged_onboarding_request_is_refused(self):
        _, attacker_key = pq_auth.generate_keypair()
        self.send("_bootstrap/vendor/onboarding-hello", b'{"v":2,"device_id":"vendor"}')
        challenge = json.loads(self.bus.recorded("vendor/onboarding-challenge")[-1][1])["challenge"]
        signed = {"device_id": "vendor", "challenge": challenge, "kem_public_key": base64.b64encode(b"x" * 800).decode()}
        before = self.controller.sessions["vendor"]
        self.send("_bootstrap/vendor/onboarding-request", json.dumps(
            {**signed, "signature": pq_auth.sign(attacker_key, "onboard-request", signed)}).encode())
        self.assertEqual(self.controller.sessions["vendor"], before)

    # ------------------------------------------------------ session messages
    def test_replayed_key_delivery_is_refused(self):
        topic, update = self.bus.recorded("vendor/branch-key-update")[0]
        self.send(topic, update)
        self.assertEqual(len(self.bus.seen("credential_replay_rejected", "vendor")), 1)

    def test_replayed_resync_is_refused(self):
        self.dev["vendor"]._request_resync(MOTOR, "test")
        self.bus.pump()
        topic, request = self.bus.recorded("vendor/resync-request")[-1]
        sent = len(self.bus.recorded("vendor/branch-key-update"))
        self.send(topic, request)
        self.assertEqual(len(self.bus.recorded("vendor/branch-key-update")), sent)
        self.assertTrue(self.bus.seen("resync_replay_rejected"))

    # ----------------------------------------------------------------- rekey
    def test_revoked_member_cannot_forge_a_key(self):
        """The attack ProVerif found: the genuine broadcast is withheld, the revoked device races it."""
        old_root = self.root("vendor")
        self.bus.blocked = lambda t: t.endswith("/lkh-rekey")
        self.controller.revoke(MOTOR, "vendor")
        self.bus.pump()
        self.bus.blocked = lambda t: False
        self.dev["vendor"]._attack_forge_rekey(MOTOR)
        self.bus.pump()
        for member in ("gateway", "motor-01"):
            self.assertEqual(self.root(member), old_root)
            self.assertTrue(self.bus.seen("rekey_bad_signature", member))
        # unsigned message in the old wire format
        nonce = os.urandom(12)
        evil = AESGCM(old_root).encrypt(nonce, os.urandom(32), _lkh_aad(MOTOR, 1, 1, 2))
        self.send(f"_bootstrap/{MOTOR}/lkh-rekey", json.dumps([{
            "target_node_id": 1, "encrypting_node_id": 1, "key_version": 2,
            "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(evil).decode()}]).encode())
        self.assertEqual(self.root("gateway"), old_root)
        # the genuine package still applies afterwards
        topic, genuine = [m for m in self.bus.recorded("/lkh-rekey")][0]
        self.send(topic, genuine)
        self.assertNotEqual(self.root("gateway"), old_root)
        self.assertEqual(self.root("gateway"), self.controller.trees[MOTOR].get_root_key())

    def test_modified_or_moved_broadcast_is_refused(self):
        self.bus.blocked = lambda t: t.endswith("/lkh-rekey")
        self.controller.revoke(MOTOR, "vendor")
        self.bus.pump()
        self.bus.blocked = lambda t: False
        topic, genuine = self.bus.recorded("/lkh-rekey")[-1]
        changed = json.loads(genuine)
        changed["publishers"]["added"] = {"evil": {"topic": SPEED, "public_key": "AA=="}}
        self.send(topic, json.dumps(changed).encode())
        self.send(f"_bootstrap/{OVEN}/lkh-rekey", genuine)  # same signature, other branch
        self.assertEqual(self.dev["gateway"].lkh[MOTOR].key_version, 1)
        self.assertEqual(self.dev["gateway"].lkh[OVEN].key_version, 1)
        self.assertNotIn("evil", self.dev["gateway"].directory[MOTOR])
        self.assertEqual(len(self.bus.seen("rekey_bad_signature", "gateway")), 2)

    def test_revoke_locks_member_out(self):
        self.controller.revoke(MOTOR, "vendor")
        self.bus.pump()
        before = len(self.bus.seen("decrypt_ok", "vendor"))
        self.publish()
        self.assertEqual(len(self.bus.seen("decrypt_ok", "vendor")), before)
        self.assertEqual(self.bus.seen("decrypt_ok")[-1]["source"], "gateway")

    # ------------------------------------------------------------- telemetry
    def test_member_cannot_impersonate_a_sensor(self):
        self.dev["vendor"]._attack_impersonate(MOTOR)
        self.bus.pump()
        self.assertTrue(self.rejects("gateway", "bad_signature"))
        self.assertFalse(self.bus.seen("decrypt_ok", "gateway"))

    def test_unsigned_tampered_moved_and_replayed_telemetry(self):
        wire = self.publish()
        self.send(SPEED, wire)
        self.assertTrue(self.rejects("gateway", "replay"))
        unsigned = json.loads(wire)
        unsigned.pop("signature")
        self.send(SPEED, serialise_envelope(unsigned))
        self.send(f"{MOTOR}/other", wire)
        self.assertTrue(self.rejects("gateway", "bad_signature"))
        self.assertTrue(self.rejects("gateway", "wrong_topic"))
        stranger = {**json.loads(wire), "sender_id": "gateway"}
        self.send(SPEED, serialise_envelope(stranger))
        self.assertTrue(self.rejects("vendor", "unknown_sender"))

    # --------------------------------------------------------- join / refresh
    def test_new_publisher_is_accepted_and_removed_publisher_is_not(self):
        common.save_identity(Path(_TMP.name) / "devices", "sensor-x")
        topic = f"{MOTOR}/sensor-x/reading"
        self.controller.join(MOTOR, "sensor-x", fresh=True, publish_topic=topic)
        self.dev["sensor-x"] = Device("sensor-x", {"branches": {MOTOR: ["sensor-x"]}, "devices": {
            "sensor-x": {"publish": {"branch": MOTOR, "topic": topic}, "subscribe": False}}})
        self.bus.add(self.dev["sensor-x"])
        self.bus.pump()
        self.assertIn("sensor-x", self.dev["gateway"].directory[MOTOR])
        self.publish("sensor-x", topic)
        self.assertEqual(self.bus.seen("decrypt_ok", "gateway")[-1]["sender"], "sensor-x")
        self.controller.revoke(MOTOR, "sensor-x")
        self.bus.pump()
        self.assertNotIn("sensor-x", self.dev["gateway"].directory[MOTOR])
        accepted = len(self.bus.seen("decrypt_ok", "gateway"))
        self.publish("sensor-x", topic)
        self.assertEqual(len(self.bus.seen("decrypt_ok", "gateway")), accepted)

    def test_refresh_heals_a_stolen_key(self):
        stolen = self.root("gateway")
        broadcasts = len(self.bus.recorded("/lkh-rekey"))
        self.controller.refresh(MOTOR)
        self.bus.pump()
        self.assertEqual(len(self.bus.recorded("/lkh-rekey")), broadcasts)
        for member in ("gateway", "motor-01", "vendor"):
            self.assertEqual(self.root(member), self.controller.trees[MOTOR].get_root_key())
        self.assertNotEqual(self.root("gateway"), stolen)

    def test_no_classical_public_key_code_remains(self):
        for path in list((HERE / "sim").glob("*.py")) + [HERE.parent / "src" / "pq_auth.py"]:
            text = path.read_text().lower()
            for word in ("ed25519", "x25519", "ecdsa", "ecdh", "rsa."):
                self.assertNotIn(word, text, f"{word} in {path.name}")


if __name__ == "__main__":
    unittest.main()
