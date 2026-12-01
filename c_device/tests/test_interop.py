"""The C device against the real Python controller and Python devices.

An in-memory broker connects them; the C code runs in the `mp1-harness` binary.
Run inside the test image (see ../README.md):

  docker run --rm mp1-ctest                                   # normal build
  docker run --rm -e HARNESS=mp1-harness-asan mp1-ctest       # memory-error checking
"""
from __future__ import annotations

import base64
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "docker_simulation"), str(REPO)]

import test_security as base  # noqa: E402  (sets PROVISION_DIR before the sim modules load)
from sim import common  # noqa: E402
from sim.device import Device  # noqa: E402
from src import pq_auth  # noqa: E402
from src.message_envelope import serialise_envelope  # noqa: E402
from src.topic_keys import derive_topic_key  # noqa: E402

HARNESS = os.environ.get("HARNESS", "mp1-harness")
MOTOR, OVEN, SPEED = base.MOTOR, base.OVEN, base.SPEED


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class CNode:
    """A C device, presented to the test broker like a Python node."""

    def __init__(self, bus_getter, device_id: str, topology: dict):
        self.device_id = device_id
        self.log = tempfile.TemporaryFile(mode="w+")     # a pipe would fill up and block the C process
        self.process = subprocess.Popen([HARNESS], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=self.log, text=True)
        self.events = SimpleNamespace(client=None)
        self.client = None
        self.bus_getter = bus_getter
        cfg = topology["devices"].get(device_id, {})
        directory = Path(os.environ["PROVISION_DIR"])
        self.create = {
            "op": "create", "id": device_id,
            "branches": [b for b, members in topology["branches"].items() if device_id in members],
            "subscribes": bool(cfg.get("subscribe")), "publish": cfg.get("publish"),
            "sk": b64((directory / "devices" / f"{device_id}.key").read_bytes()),
            "controller": b64((directory / "controller.pub").read_bytes()),
            "operator": b64((directory / "operator.pub").read_bytes()),
            "event_key": b64((directory / "events" / f"{device_id}.key").read_bytes()),
        }

    def call(self, command: dict) -> list[dict]:
        self.process.stdin.write(json.dumps(command) + "\n")
        self.process.stdin.flush()
        replies = []
        while True:
            line = self.process.stdout.readline()
            if not line:
                self.process.wait(timeout=10)
                raise AssertionError("C device crashed:\n" + self.errors())
            reply = json.loads(line)
            if reply.get("done"):
                break
            replies.append(reply)
        for reply in replies:
            if "pub" in reply:
                self.bus_getter().queue.append((reply["pub"], base64.b64decode(reply["payload"])))
            elif "sub" in reply:
                self.client.subs.append(reply["sub"])
        return replies

    def errors(self) -> str:
        self.log.seek(0)
        return self.log.read()[-4000:]

    def _on_connect(self, *args):
        self.call(self.create)
        self.call({"op": "connect"})

    def _on_message(self, client, userdata, msg):
        self.call({"op": "msg", "topic": msg.topic, "payload": b64(msg.payload)})

    def close(self):
        self.process.stdin.close()
        code = self.process.wait(timeout=60)
        errors = self.errors()
        self.process.stdout.close()
        self.log.close()
        return code, errors


class InteropTests(unittest.TestCase):
    C_DEVICES = ("vendor", "motor-01")     # one subscriber and one publisher written in C

    def setUp(self):
        self.topology = base.generate.factory()
        base.provision_all(self.topology)
        self.bus = base.Bus()
        self.controller = base.Controller(self.topology)
        self.bus.add(self.controller)
        self.dev, self.c = {}, {}
        for device_id in self.topology["devices"]:
            if device_id in self.C_DEVICES:
                node = self.c[device_id] = CNode(lambda: self.bus, device_id, self.topology)
            else:
                node = self.dev[device_id] = Device(device_id, self.topology)
            self.bus.add(node)
        self.bus.pump()

    def tearDown(self):
        for node in self.c.values():
            code, errors = node.close()
            self.assertEqual(code, 0, errors)      # sanitizers (leaks included) exit non-zero

    # ------------------------------------------------------------- helpers
    def kinds(self, source):
        return [e["kind"] for e in self.bus.events if e["source"] == source]

    def last(self, kind, source):
        found = self.bus.seen(kind, source)
        self.assertTrue(found, f"no {kind} from {source}; got {self.kinds(source)[-8:]}")
        return found[-1]

    def in_sync(self, device, branch=MOTOR):
        tree = self.controller.trees[branch]
        events = [e for e in self.bus.events if e["source"] == device and e.get("branch") == branch
                  and e["kind"] in ("credential_installed", "rekey_applied")]
        self.assertTrue(events, f"{device} holds nothing for {branch}")
        held = events[-1]
        self.assertEqual(held["key_version"], tree.key_version, device)
        expected = {str(n): common.fingerprint(k) for n, k in tree.get_path_keys(device).items()}
        for node, fp in expected.items():
            self.assertEqual(held["path"].get(node), fp, f"{device} node {node}")

    def c_publish(self):
        deadline = time.time() + 10
        while time.time() < deadline:
            replies = self.c["motor-01"].call({"op": "tick"})
            wire = [base64.b64decode(r["payload"]) for r in replies if r.get("pub") == SPEED]
            if wire:
                self.bus.pump()
                return wire[-1]
            time.sleep(0.002)
        raise AssertionError(f"the C publisher never published; events: {self.kinds('motor-01')[-8:]}")

    def python_publish(self, publisher, topic, branch):
        device = self.dev[publisher]
        client = device.lkh[branch]
        device.sequence += 1
        from src.message_envelope import encrypt_payload
        envelope = encrypt_payload(b'{"v":1,"ts":0}', topic, client.root_key, branch, publisher,
                                   client.key_version, device.sequence)
        wire = device._sign_envelope(topic, envelope)
        self.bus.queue.append((topic, wire))
        self.bus.pump()
        return wire

    def send(self, topic, payload):
        self.bus.queue.append((topic, payload))
        self.bus.pump()

    def reasons(self, source):
        return [e["reason"] for e in self.bus.seen("decrypt_reject", source)]

    # ------------------------------------------------------------ building blocks
    def test_canonical_json_matches_python(self):
        values = [
            {"b": 1, "a": [True, False, None, -5], "A": {}}, {"seq": 1796023606591, "z": 9007199254740, "n": 0},
            {"s": "quote\" back\\ slash/ \n\r\t\b\f \x01\x1f \x7f"}, {"u": "é ü ₹ 温度 😀"}, [[], {}, ""],
            {"topic": SPEED, "envelope": {"tag": "a+b/c=", "key_version": 3}}, {"é": 1, "e": 2, "z": 3},
        ]
        for value in values:
            got = self.c["vendor"].call({"op": "canon", "value": value})[0]["result"]
            self.assertEqual(got, json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True))

    def test_topic_keys_match_python(self):
        root = os.urandom(32)
        for path, topic in [(MOTOR, SPEED), (MOTOR, MOTOR), ("factory", f"{SPEED}/x/y"), (MOTOR, f"{MOTOR}/温度")]:
            got = self.c["vendor"].call({"op": "topic_key", "key": b64(root), "path": path, "topic": topic})[0]["result"]
            self.assertEqual(base64.b64decode(got), derive_topic_key(root, path, topic))
        for bad in (OVEN, "factory/line3", f"{MOTOR}2", f"{MOTOR}//x", f"{MOTOR}/+"):
            got = self.c["vendor"].call({"op": "topic_key", "key": b64(root), "path": MOTOR, "topic": bad})[0]["result"]
            self.assertIsNone(got, bad)

    # ---------------------------------------------------------------- protocol
    def test_onboarding(self):
        for device in self.C_DEVICES:
            self.assertIn("onboarded", self.kinds(device))
            self.in_sync(device)
            self.assertIn((device, MOTOR, 1), self.controller.acks)
        self.assertFalse(self.bus.seen("onboard_rejected") + self.bus.seen("ack_rejected"))

    def test_c_publisher_to_python_and_c_subscribers(self):
        self.c_publish()
        self.assertEqual(self.last("decrypt_ok", "gateway")["sender"], "motor-01")
        self.assertEqual(self.last("decrypt_ok", "vendor")["sender"], "motor-01")

    def test_revoke_join_refresh(self):
        self.controller.revoke(MOTOR, "gateway")
        self.bus.pump()
        self.in_sync("vendor"), self.in_sync("motor-01")
        self.assertIn("rekey_applied", self.kinds("vendor"))
        self.controller.join(MOTOR, "gateway")
        self.bus.pump()
        for device in ("vendor", "motor-01", "gateway"):
            self.in_sync(device)
        self.controller.refresh(MOTOR)
        self.bus.pump()
        self.in_sync("vendor"), self.in_sync("motor-01")
        self.c_publish()
        self.assertEqual(self.last("decrypt_ok", "gateway")["key_version"], 4)
        self.assertEqual(self.last("decrypt_ok", "vendor")["key_version"], 4)

    def test_split_join_moving_c_devices_and_many_changes(self):
        rng = random.Random(3)
        extra = [f"extra-{i}" for i in range(6)]
        for name in extra:
            self.controller.join(MOTOR, name, fresh=True,     # splits leaves, moving existing members
                                 public_key=base.new_identity(name))
            self.bus.pump()
            self.in_sync("vendor"), self.in_sync("motor-01")
        for _ in range(30):
            members = self.controller.trees[MOTOR].members
            outside = [m for m in extra + ["gateway"] if m not in members]
            removable = sorted(members - {"vendor", "motor-01"})
            if outside and (rng.random() < 0.5 or len(members) <= 2):
                self.controller.join(MOTOR, rng.choice(outside))
            elif removable and len(members) > 2:
                self.controller.revoke(MOTOR, rng.choice(removable))
            self.bus.pump()
            self.in_sync("vendor"), self.in_sync("motor-01")

    def test_revoked_c_device_is_locked_out(self):
        self.controller.revoke(MOTOR, "vendor")
        self.bus.pump()
        self.assertIn("rekey_failed", self.kinds("vendor"))
        self.assertIn("resync_denied", [e["kind"] for e in self.bus.events])
        before = len(self.bus.seen("decrypt_ok", "vendor"))
        self.c_publish()
        self.assertEqual(len(self.bus.seen("decrypt_ok", "vendor")), before)
        self.assertEqual(self.reasons("vendor")[-1], "key_version_ahead")
        self.assertTrue(self.bus.seen("decrypt_ok", "gateway"))

    def test_c_device_in_second_branch_and_new_publisher(self):
        self.controller.join(OVEN, "vendor")
        self.bus.pump()
        self.in_sync("vendor", OVEN)
        self.python_publish("oven-01", f"{OVEN}/temp", OVEN)
        self.assertEqual(self.last("decrypt_ok", "vendor")["sender"], "oven-01")
        public = base.new_identity("sensor-x")
        topic = f"{MOTOR}/sensor-x/reading"
        self.controller.join(MOTOR, "sensor-x", fresh=True, publish_topic=topic, public_key=public)
        self.dev["sensor-x"] = Device("sensor-x", {"branches": {MOTOR: ["sensor-x"]}, "devices": {
            "sensor-x": {"publish": {"branch": MOTOR, "topic": topic}}}})
        self.bus.add(self.dev["sensor-x"])
        self.bus.pump()
        self.python_publish("sensor-x", topic, MOTOR)
        self.assertEqual(self.last("decrypt_ok", "vendor")["sender"], "sensor-x")
        self.controller.revoke(MOTOR, "sensor-x")
        self.bus.pump()
        self.python_publish("sensor-x", topic, MOTOR)
        self.assertEqual(self.reasons("vendor")[-1], "stale_version")

    def test_offline_then_resync_and_restart(self):
        node = self.c["vendor"]
        self.send(*base.control("vendor", {"cmd": "offline"}))
        self.controller.revoke(MOTOR, "gateway")
        self.bus.pump()
        self.assertNotIn("rekey_applied", self.kinds("vendor"))
        self.send(*base.control("vendor", {"cmd": "online"}))
        self.in_sync("vendor")
        self.send(*base.control("vendor", {"cmd": "restart"}))
        self.assertIn("restarted", self.kinds("vendor"))
        self.in_sync("vendor")
        self.c_publish()
        self.assertEqual(self.last("decrypt_ok", "vendor")["sender"], "motor-01")
        self.assertIsNotNone(node)

    def test_c_device_obeys_only_operator_commands_and_authenticates_events(self):
        operator = (Path(os.environ["PROVISION_DIR"]) / "operator.key").read_bytes()
        _, attacker = pq_auth.generate_keypair()
        now = int(time.time() * 1000)
        for payload in (b'{"cmd":"offline"}',
                        common.sign_control(attacker, "vendor", {"cmd": "offline"}, now).encode(),
                        common.sign_control(operator, "gateway", {"cmd": "offline"}, now).encode(),
                        common.sign_control(operator, "vendor", {"cmd": "offline"}, now - 10**7).encode()):
            self.send("_sim/control/vendor", payload)
        self.assertNotIn("went_offline", self.kinds("vendor"))
        self.assertEqual(self.kinds("vendor").count("control_rejected"), 4)
        topic, genuine = base.control("vendor", {"cmd": "offline"})
        self.send(topic, genuine)
        self.send(*base.control("vendor", {"cmd": "online"}))
        self.send(topic, genuine)                                    # replay
        self.assertEqual(self.kinds("vendor").count("went_offline"), 1)
        key = (Path(os.environ["PROVISION_DIR"]) / "events" / "vendor.key").read_bytes()
        mine = [p for t, p in self.bus.queue_log if t == "_sim/events/vendor"]
        self.assertTrue(mine)
        self.assertTrue(all(common.open_event(key, p) for p in mine))

    # ----------------------------------------------------------------- attacks
    def test_c_rejects_replayed_session_messages(self):
        for topic, payload in (self.bus.recorded("vendor/branch-key-update")[:1]):
            self.send(topic, payload)
        self.last("credential_replay_rejected", "vendor")
        old = self.bus.recorded("vendor/onboarding-response")[0]
        self.bus.blocked = lambda t: t.endswith("vendor/onboarding-response")
        self.send(*base.control("vendor", {"cmd": "restart"}))
        self.bus.blocked = lambda t: False
        onboarded = len(self.bus.seen("onboarded", "vendor"))
        self.send(*old)
        self.assertEqual(len(self.bus.seen("onboarded", "vendor")), onboarded)
        self.last("onboard_response_ignored", "vendor")

    def test_c_rejects_forged_and_modified_rekey(self):
        self.dev["gateway"]._attack_forge_rekey(MOTOR)          # signed by a member, not the controller
        self.bus.pump()
        self.last("rekey_bad_signature", "vendor"), self.last("rekey_bad_signature", "motor-01")
        self.bus.blocked = lambda t: t.endswith("/lkh-rekey")
        self.controller.revoke(MOTOR, "gateway")
        self.bus.pump()
        self.bus.blocked = lambda t: False
        topic, genuine = self.bus.recorded(f"{MOTOR}/lkh-rekey")[-1]
        changed = json.loads(genuine)
        changed["publishers"]["removed"] = ["motor-01"]
        count = len(self.bus.seen("rekey_bad_signature", "vendor"))
        self.send(topic, json.dumps(changed).encode())
        self.send(topic, b"[]")
        self.assertEqual(len(self.bus.seen("rekey_bad_signature", "vendor")), count + 2)
        self.assertNotIn("rekey_applied", self.kinds("vendor"))
        self.send(topic, genuine)
        self.in_sync("vendor")

    def test_c_rejects_bad_telemetry(self):
        wire = self.c_publish()
        self.send(SPEED, wire)
        self.assertEqual(self.reasons("vendor")[-1], "replay")
        unsigned = json.loads(wire)
        unsigned.pop("signature")
        self.send(SPEED, serialise_envelope(unsigned))
        self.assertEqual(self.reasons("vendor")[-1], "bad_signature")
        self.send(f"{MOTOR}/other", wire)
        self.assertEqual(self.reasons("vendor")[-1], "wrong_topic")
        self.send(SPEED, serialise_envelope({**json.loads(wire), "sender_id": "nobody"}))
        self.assertEqual(self.reasons("vendor")[-1], "unknown_sender")
        self.send(SPEED, b"not json")
        self.assertEqual(self.reasons("vendor")[-1], "malformed")
        self.dev["gateway"]._attack_impersonate(MOTOR)
        self.bus.pump()
        self.assertEqual(self.reasons("vendor")[-1], "bad_signature")

    def test_c_device_sending_too_often_is_limited(self):
        before = len(self.bus.recorded("vendor/resync-request"))
        self.send(*base.control("vendor", {"cmd": "spam"}))
        self.assertGreaterEqual(self.controller.limits.by_kind["resync-request"]["device_rate"], 25)
        self.assertEqual(len(self.bus.recorded("vendor/resync-request")) - before, 40)
        self.controller.refresh(MOTOR)                          # it still receives key changes
        self.bus.pump()
        self.assertIn(("vendor", MOTOR, 2), self.controller.acks)

    def test_python_rejects_c_insider_attacks(self):
        self.send(*base.control("vendor", {"cmd": "attack_forge_rekey"}))
        self.last("rekey_bad_signature", "gateway"), self.last("rekey_bad_signature", "motor-01")
        self.assertEqual(self.dev["gateway"].lkh[MOTOR].root_key, self.controller.trees[MOTOR].get_root_key())
        accepted = len(self.bus.seen("decrypt_ok", "gateway"))
        self.send(*base.control("vendor", {"cmd": "attack_impersonate"}))
        self.assertEqual(self.reasons("gateway")[-1], "bad_signature")
        self.assertEqual(len(self.bus.seen("decrypt_ok", "gateway")), accepted)

    def test_garbage_input_does_not_crash_c(self):
        rng = random.Random(11)
        real = [(t, p) for t, p in self.bus.log if "vendor" in t or "lkh-rekey" in t]
        real.append((SPEED, self.c_publish()))
        topics = ["_bootstrap/vendor/onboarding-challenge", "_bootstrap/vendor/onboarding-response",
                  "_bootstrap/vendor/branch-key-update", f"_bootstrap/{MOTOR}/lkh-rekey", SPEED,
                  "_sim/control/vendor", "_sim/control/all", "_bootstrap//lkh-rekey", "_bootstrap/vendor/", MOTOR]
        odd = [b"", b"{", b"[1,2]", b"null", b'{"v":2}', b'{"v":"2","branch":5,"key_version":-1}',
               b'{"challenge":' + b'"' + b"a" * 5000 + b'"}', b'{"branch":"' + b"b" * 5000 + b'"}',
               b'{"cmd":123}', b"[" * 2000, os.urandom(300),
               b'{"key_version":1e999,"entries":{},"publishers":[],"signature":"AAAA"}',
               b'{"v":2,"branch":"x","key_version":2,"counter":9,"nonce":"AAAA","ciphertext":"A"}']
        node = self.c["vendor"]
        for topic in topics:
            for payload in odd:
                node.call({"op": "msg", "topic": topic, "payload": b64(payload)})
        for _ in range(600):
            topic, payload = rng.choice(real)
            data = bytearray(payload)
            for _ in range(rng.randint(1, 8)):
                at = rng.randrange(len(data))
                data[at:at + rng.randint(0, 3)] = bytes([rng.choice(b'0123456789{}[]",:ae=')])
            if rng.random() < 0.2:
                data = data[: rng.randrange(1, len(data))]
            node.call({"op": "msg", "topic": topic if rng.random() < 0.8 else rng.choice(topics),
                       "payload": b64(bytes(data))})
        self.bus.queue.clear()
        self.send(*base.control("vendor", {"cmd": "restart"}))     # still alive and able to work
        self.in_sync("vendor")


class AllCSubscribers(InteropTests):
    """The same tests with a multi-branch subscriber (gateway) in C as well."""
    C_DEVICES = ("vendor", "motor-01", "gateway")

    test_canonical_json_matches_python = test_topic_keys_match_python = None
    # these use the Python gateway as the honest observer or the insider
    test_c_publisher_to_python_and_c_subscribers = test_revoke_join_refresh = None
    test_revoked_c_device_is_locked_out = test_c_rejects_forged_and_modified_rekey = None
    test_c_rejects_bad_telemetry = test_python_rejects_c_insider_attacks = None
    test_c_device_sending_too_often_is_limited = None
    test_split_join_moving_c_devices_and_many_changes = test_offline_then_resync_and_restart = None
    test_c_device_in_second_branch_and_new_publisher = None
    test_c_device_obeys_only_operator_commands_and_authenticates_events = None

    def test_multi_branch_c_gateway(self):
        self.in_sync("gateway", MOTOR), self.in_sync("gateway", OVEN)
        self.c_publish()
        self.python_publish("oven-01", f"{OVEN}/temp", OVEN)
        senders = {e["sender"] for e in self.bus.seen("decrypt_ok", "gateway")}
        self.assertEqual(senders, {"motor-01", "oven-01"})


if __name__ == "__main__":
    unittest.main()
