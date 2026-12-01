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
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
_TMP = tempfile.TemporaryDirectory()
_LAST_ISSUED = [0]
os.environ["PROVISION_DIR"] = _TMP.name
os.environ["DASHBOARD_URL"] = "http://127.0.0.1:1"

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from paho.mqtt.client import topic_matches_sub  # noqa: E402

import generate  # noqa: E402
from sim import common, limits, provision  # noqa: E402
from sim.attacker import FLOOD_KINDS, forged_message  # noqa: E402
from sim.controller import Controller, make_handler  # noqa: E402
from sim.device import Device  # noqa: E402
from src import pq_auth  # noqa: E402
from src.lkh_tree import _lkh_aad  # noqa: E402
from src.message_envelope import encrypt_payload, serialise_envelope  # noqa: E402

MOTOR, OVEN = "factory/line3/motor", "factory/line3/oven"
SPEED = f"{MOTOR}/speed"


def provision_all(topology):
    """All key volumes mapped to one directory (the broker and processes are simulated)."""
    provision.provision(topology, lambda name: Path(_TMP.name))


def new_identity(name):
    """Identity and event key for a device added during a test; returns the public key in base64."""
    directory = Path(_TMP.name)
    public = common.save_identity(directory / "devices", name)
    master = (directory / "events" / "master.key").read_bytes()
    (directory / "events" / f"{name}.key").write_bytes(common.derive_event_key(master, name))
    return base64.b64encode(public).decode()


def control(target, command):
    """A genuine, operator-signed simulation command."""
    _LAST_ISSUED[0] = max(_LAST_ISSUED[0] + 1, int(time.time() * 1000))
    secret = (Path(_TMP.name) / "operator.key").read_bytes()
    return f"_sim/control/{target}", common.sign_control(secret, target, command, _LAST_ISSUED[0]).encode()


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
        self.queue_log = []
        self.blocked = lambda topic: False

    def add(self, node):
        node.client = FakeClient(self, node)
        node.events.client = node.client
        self.nodes.append(node)
        node._on_connect(node.client, None, None, 0)

    def pump(self):
        while self.queue:
            topic, payload = self.queue.popleft()
            self.queue_log.append((topic, payload))
            if topic.startswith("_sim/events/"):
                self.events.append(json.loads(json.loads(payload)["body"]))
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
        provision_all(self.topology)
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
        self.dev["vendor"].session = None
        self.dev["vendor"]._send_hello()
        self.bus.pump()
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

    # --------------------------------------------- management plane / controller
    def test_unsigned_or_replayed_hello_gets_no_challenge(self):
        topic, hello = self.bus.recorded("vendor/onboarding-hello")[0]
        count = len(self.bus.recorded("vendor/onboarding-challenge"))
        for forged in (hello, b'{"v":2,"device_id":"vendor"}',
                       json.dumps({**json.loads(hello), "issued": 2**52}).encode()):
            self.send(topic, forged)
        self.assertEqual(len(self.bus.recorded("vendor/onboarding-challenge")), count)

    def test_hello_flood_cannot_block_onboarding(self):
        topic, old_hello = self.bus.recorded("vendor/onboarding-hello")[0]

        def flood(published):       # attacker floods while the device is onboarding
            if published.endswith("vendor/onboarding-challenge"):
                for _ in range(20):
                    self.controller._handle_hello("vendor", old_hello)
                    self.controller._handle_hello("vendor", b'{"device_id":"vendor","issued":1,"signature":"AA=="}')
            return False

        self.bus.blocked = flood
        self.dev["vendor"].restart()
        self.bus.pump()
        self.assertIsNotNone(self.dev["vendor"].session)

    def test_onboarding_meant_for_another_controller_is_refused(self):
        """Found by Scyther: the device's signatures must say which controller they are for."""
        device = self.dev["vendor"]
        other_public, _ = pq_auth.generate_keypair()
        before_session = self.controller.sessions["vendor"]
        challenges = len(self.bus.recorded("vendor/onboarding-challenge"))
        genuine = device.controller_id
        device.controller_id = pq_auth.key_id(other_public)       # the device is talking to someone else
        device.session = None
        device._send_hello()                                       # relayed to the real controller
        self.bus.pump()
        self.assertEqual(len(self.bus.recorded("vendor/onboarding-challenge")), challenges)
        device.controller_id = genuine
        self.bus.blocked = lambda t: t.endswith("vendor/onboarding-challenge")
        device._send_hello()
        self.bus.pump()
        self.bus.blocked = lambda t: False
        challenge = self.bus.recorded("vendor/onboarding-challenge")[-1][1]
        device.controller_id = pq_auth.key_id(other_public)       # relayed challenge, request for the other one
        device._handle_challenge(challenge)
        self.bus.pump()
        self.assertEqual(self.controller.sessions["vendor"], before_session)
        self.assertIsNone(device.session)

    # ------------------------------------------------------------- rate limits
    def test_token_bucket(self):
        clock = [0.0]
        limit = limits.RateLimiter(rate=2, burst=3, max_keys=2, clock=lambda: clock[0])
        self.assertEqual([limit.allow("a") for _ in range(4)], [True, True, True, False])
        self.assertTrue(limit.allow("b"))                       # keys are independent
        clock[0] = 0.5                                          # one token returns
        self.assertEqual([limit.allow("a"), limit.allow("a")], [True, False])
        for name in "cdefg":
            limit.allow(name)
        self.assertLessEqual(len(limit._buckets), 2)            # bounded memory

    def test_oversized_messages_are_dropped_before_any_work(self):
        self.send("_bootstrap/vendor/onboarding-hello", b"x" * 100_000)
        self.assertEqual(self.controller.limits.dropped["too_large"], 1)
        self.assertEqual(self.bus.seen("rate_limited")[-1]["message"], "onboarding-hello")

    def test_flood_is_capped_and_does_not_amplify_into_events(self):
        clock = [0.0]
        self.controller.limits = limits.ControllerLimits(clock=lambda: clock[0])
        before = len(self.bus.events)
        for _ in range(3000):
            self.controller._on_message(None, None, SimpleNamespace(
                topic="_bootstrap/vendor/onboarding-hello", payload=b'{"issued":1,"signature":"AA=="}'))
        self.bus.pump()
        self.assertEqual(self.controller.limits.dropped["total_rate"], 2000)    # only the burst was examined
        self.assertLess(len(self.bus.events) - before, 20)
        # other message types, and therefore existing members, are unaffected
        self.controller.revoke(MOTOR, "vendor")
        self.bus.pump()
        self.assertEqual(self.dev["gateway"].lkh[MOTOR].key_version, 2)
        self.controller.refresh(MOTOR)                           # needs acks to get through as well
        self.bus.pump()
        self.assertIn(("gateway", MOTOR, 3), self.controller.acks)
        clock[0] = 5.0                                           # the flood stops: onboarding works again
        self.dev["motor-01"].restart()
        self.bus.pump()
        self.assertIsNotNone(self.dev["motor-01"].session)

    def test_forged_messages_do_not_use_a_devices_allowance(self):
        for _ in range(200):
            self.send("_bootstrap/vendor/onboarding-hello", b'{"issued":9999999999999,"signature":"AA=="}')
        self.assertEqual(self.controller.limits.dropped["device_rate"], 0)
        self.dev["vendor"].restart()
        self.bus.pump()
        self.assertIsNotNone(self.dev["vendor"].session)

    def test_a_device_that_sends_too_often_is_limited_alone(self):
        challenges = lambda name: len(self.bus.recorded(f"{name}/onboarding-challenge"))
        before = challenges("vendor")
        for _ in range(30):                                      # genuine, signed hellos
            self.dev["vendor"]._send_hello()
        self.bus.pump()
        self.assertLessEqual(challenges("vendor") - before, 6)
        self.assertGreater(self.controller.limits.dropped["device_rate"], 0)
        self.dev["gateway"].restart()
        self.bus.pump()
        self.assertIsNotNone(self.dev["gateway"].session)

    def test_http_api_limits(self):
        class Handler(common.JsonHandler):
            def do_GET(handler):  # noqa: N805
                if not handler.has_token("right"):
                    return handler.refuse("Authorization" in handler.headers)
                handler.send_json(200, {})

        server = common.LimitedServer(("127.0.0.1", 0), Handler, rate=0.001, burst=40)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_address[1]}/x"
        try:
            wrong = [common.post_json(url, None, token="wrong")[0] for _ in range(15)]
            self.assertEqual(wrong, [401] * 10 + [429] * 5)       # guessing is slowed down
            self.assertEqual(common.post_json(url, None, token="right")[0], 200)  # owner not locked out
            codes = [common.post_json(url, None, token="right")[0] for _ in range(40)]
            self.assertEqual(codes.count(200), 40 - 16)           # 40 requests in total, then refused
            self.assertEqual(codes[-1], 429)
        finally:
            server.shutdown()
            server.server_close()

    def test_limits_can_be_changed_switched_off_and_restored(self):
        clock = [0.0]
        self.controller.limits = limits.ControllerLimits(clock=lambda: clock[0])
        hello = lambda size=10: self.send("_bootstrap/vendor/onboarding-hello", b"x" * size)
        self.controller.set_limits({"messages": {"messages": {"onboarding-hello": {"total_burst": 2}}}})
        for _ in range(5):
            hello()
        counters = lambda: self.controller.limit_state()["messages"]["counters"]["onboarding-hello"]
        self.assertEqual((counters()["received"], counters()["total_rate"]), (5, 3))
        self.controller.set_limits({"messages": {"enabled": False}})
        for _ in range(5):
            hello(100_000)
        self.assertEqual((counters()["received"], counters()["too_large"], counters()["total_rate"]), (10, 0, 3))
        self.controller.set_limits({"restore": True, "reset_counters": True})
        state = self.controller.limit_state()["messages"]
        self.assertTrue(state["enabled"])
        self.assertEqual(state["settings"], state["defaults"])
        self.assertEqual(sum(counters().values()), 0)
        self.bus.pump()
        self.assertEqual(self.bus.seen("limits_changed")[-1]["message_limits"], True)

    def test_unsafe_limit_values_are_refused_and_change_nothing(self):
        before = self.controller.limit_state()
        good = {"total_rate": 7}
        for bad in ({"size": 1}, {"total_rate": 0}, {"total_rate": float("nan")}, {"total_rate": float("inf")},
                    {"device_burst": "5"}, {"device_burst": True}, {"surprise": 1}):
            with self.assertRaises(ValueError, msg=str(bad)):
                self.controller.set_limits({"messages": {"messages": {"resync-request": good, "branch-key-ack": bad}}})
        for body in ({}, [], {"nonsense": 1}, {"messages": {"messages": {"unknown": good}}},
                     {"messages": {"enabled": "no"}}, {"api": {"rate": 100}}):   # no API server in this test
            with self.assertRaises(ValueError, msg=str(body)):
                self.controller.set_limits(body)
        self.assertEqual(self.controller.limit_state(), before)

    def test_reset_restores_the_default_limits(self):
        self.controller.set_limits({"messages": {"enabled": False, "messages": {"resync-request": {"size": 300}}}})
        self.controller.reset()
        state = self.controller.limit_state()["messages"]
        self.assertTrue(state["enabled"])
        self.assertEqual(state["settings"], state["defaults"])

    def test_a_device_that_spams_is_limited(self):
        challenges = len(self.bus.recorded("vendor/resync-request"))
        self.send(*control("vendor", {"cmd": "spam"}))
        self.assertEqual(len(self.bus.recorded("vendor/resync-request")) - challenges, 40)
        self.assertGreaterEqual(self.controller.limits.by_kind["resync-request"]["device_rate"], 25)
        self.controller.refresh(MOTOR)
        self.bus.pump()
        self.assertIn(("vendor", MOTOR, 2), self.controller.acks)

    def test_api_limits_can_be_changed_by_the_operator_even_when_exhausted(self):
        controller = self.controller

        class Handler(common.JsonHandler):
            def unlimited(handler):  # noqa: N805
                return handler.path == "/limits" and handler.has_token(controller.api_token)

        real = make_handler(controller)
        server = common.LimitedServer(("127.0.0.1", 0), real, rate=5, burst=20)
        controller.server = server
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            token = controller.api_token
            codes = [common.post_json(url + "/state", None, token=token)[0] for _ in range(30)]
            self.assertEqual(codes[-1], 429)
            self.assertEqual(common.post_json(url + "/limits", {"restore": True})[0], 429)   # no token: limited
            code, out = common.post_json(url + "/limits", {"api": {"enabled": False}}, token=token)
            self.assertEqual((code, out["api"]["enabled"]), (200, False))
            self.assertEqual({common.post_json(url + "/state", None, token=token)[0] for _ in range(40)}, {200})
            self.assertEqual(common.post_json(url + "/limits", {"api": {"rate": 1}}, token=token)[0], 400)
            counters = common.post_json(url + "/limits", None, token=token)[1]["api"]["counters"]
            self.assertGreater(counters["too_many_requests"], 0)
        finally:
            controller.server = None
            server.shutdown()
            server.server_close()

    def test_flood_messages_look_real_but_never_verify(self):
        for kind in FLOOD_KINDS:
            self.assertLessEqual(len(forged_message(kind)), limits.MESSAGE_LIMITS[kind][0], kind)
        onboarded = len(self.bus.seen("onboarded"))
        for kind in FLOOD_KINDS:
            self.send(f"_bootstrap/vendor/{kind}", forged_message(kind))
        self.assertEqual(len(self.bus.seen("onboarded")), onboarded)
        self.assertFalse(self.bus.seen("controller_error"))
        self.assertEqual(sum(self.controller.limits.dropped.values()), 0)

    def test_only_fresh_operator_commands_are_obeyed(self):
        gateway = self.dev["gateway"]
        _, attacker_key = pq_auth.generate_keypair()
        now = int(time.time() * 1000)
        self.send("_sim/control/gateway", b'{"cmd":"offline"}')
        self.send("_sim/control/gateway", common.sign_control(attacker_key, "gateway", {"cmd": "offline"}, now).encode())
        operator = (Path(_TMP.name) / "operator.key").read_bytes()
        self.send("_sim/control/gateway", common.sign_control(operator, "vendor", {"cmd": "offline"}, now).encode())
        self.send("_sim/control/gateway", common.sign_control(operator, "gateway", {"cmd": "offline"}, now - 10**7).encode())
        self.assertFalse(gateway.offline)
        topic, genuine = control("gateway", {"cmd": "offline"})
        self.send(topic, genuine)
        self.assertTrue(gateway.offline)
        self.send(*control("gateway", {"cmd": "online"}))
        self.send(topic, genuine)                                   # replay
        self.assertFalse(gateway.offline)

    def test_events_are_authenticated(self):
        topic, payload = [m for m in self.bus.queue_log if m[0] == "_sim/events/vendor"][0]
        key = (Path(_TMP.name) / "events" / "vendor.key").read_bytes()
        self.assertEqual(common.open_event(key, payload)["source"], "vendor")
        other = (Path(_TMP.name) / "events" / "gateway.key").read_bytes()
        self.assertIsNone(common.open_event(other, payload))
        self.assertIsNone(common.open_event(key, payload.replace(b"vendor", b"gatewa")))

    def test_provisioned_identity_cannot_be_replaced(self):
        with self.assertRaises(ValueError):
            self.controller.join(OVEN, "vendor", fresh=True, public_key=new_identity("intruder"))
        with self.assertRaises(ValueError):
            self.controller.join(MOTOR, "nobody", fresh=True, public_key="AAAA")
        with self.assertRaises(ValueError):
            self.controller.join(MOTOR, "unprovisioned")

    def test_each_volume_holds_only_its_own_secrets(self):
        topology = generate.factory()
        topology["containers"] = generate.containers(topology, 1)
        with tempfile.TemporaryDirectory() as root:
            provision.provision(topology, lambda name: Path(root) / name)
            files = {v.name: {str(p.relative_to(v)) for p in v.rglob("*") if p.is_file()}
                     for v in Path(root).iterdir()}
        self.assertEqual({f for f in files["dev-vendor"] if f.endswith(".key")},
                         {"devices/vendor.key", "events/vendor.key"})
        self.assertFalse([f for f in files["dev-vendor"] if "token" in f or "master" in f])
        self.assertEqual([v for v, f in files.items() if "controller.key" in f], ["controller"])
        self.assertEqual([v for v, f in files.items() if "operator.key" in f], ["dashboard"])
        self.assertEqual({f for f in files["attacker"] if "token" in f}, {"tokens/attacker.token"})

    # --------------------------------------------------------- join / refresh
    def test_new_publisher_is_accepted_and_removed_publisher_is_not(self):
        public = new_identity("sensor-x")
        topic = f"{MOTOR}/sensor-x/reading"
        self.controller.join(MOTOR, "sensor-x", fresh=True, publish_topic=topic, public_key=public)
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
