"""Simulated IoT device: publisher, subscriber, or both.

One Python process can host several devices (``--ids a,b,c``); every device has
its own MQTT connection, identity key, ML-KEM key pair and LKH client state,
so a "swarm" container behaves exactly like many separate containers.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import queue
import random
import threading
import time
import urllib.request
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem import ml_kem_512

from sim.common import (
    BOOTSTRAP, CONTROL, PROVISION_DIR, EventEmitter, apply_netem, canonical, connect_with_retry,
    fingerprint, load_private, load_public, load_topology, new_client, path_fingerprints, resync_aad,
    session_key,
)
from src.lkh_tree import LkhClient, parse_rekey_package
from src.message_envelope import (
    EnvelopeError, ReplayProtector, decrypt_payload, encrypt_payload, parse_envelope, serialise_envelope,
)
from src.simulated_key_distribution import _UPDATE_VERSION, _ack_aad, _aad as update_aad

RESYNC_COOLDOWN_S = 5.0
DASHBOARD_URL = os.environ.get("DASHBOARD_URL", "http://dashboard:8000")

# DEMO ONLY: subscribers send a sample of what they decrypted straight to the
# dashboard over HTTP (never through the broker) so the UI can show
# "what the broker sees" next to "what an authorised device reads".
_demo_queue: "queue.Queue[dict[str, Any]]" = queue.Queue(maxsize=50)


def _demo_sender() -> None:
    while True:
        item = _demo_queue.get()
        try:
            request = urllib.request.Request(DASHBOARD_URL + "/api/demo", json.dumps(item).encode(),
                                             {"Content-Type": "application/json"})
            urllib.request.urlopen(request, timeout=2).close()
        except OSError:
            pass


threading.Thread(target=_demo_sender, daemon=True).start()


class Device:
    def __init__(self, device_id: str, topology: dict[str, Any]) -> None:
        cfg = topology["devices"][device_id]
        self.device_id = device_id
        self.configured = [b for b, members in topology["branches"].items() if device_id in members]
        self.branches = list(self.configured)
        self.offline = False
        self._last_demo: dict[str, float] = {}
        self.publish_cfg: dict[str, Any] | None = cfg.get("publish")
        self.subscribes: bool = bool(cfg.get("subscribe"))

        self.identity = load_private(PROVISION_DIR / "devices" / f"{device_id}.key")
        self.controller_pub = load_public(PROVISION_DIR / "controller.pub")
        self.kem_public, self.kem_secret = ml_kem_512.keygen()

        self.session: bytes | None = None
        self.lkh: dict[str, LkhClient] = {}
        self.replay = ReplayProtector()
        self.sequence = int(time.time() * 1000)  # restart-safe, strictly increasing
        self.lock = threading.RLock()
        self._last_resync: dict[str, float] = {}
        self.stop = threading.Event()

        self.client = new_client(f"dev-{device_id}")
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.events = EventEmitter(self.client, device_id)

    # --------------------------------------------------------------- lifecycle
    def start(self) -> None:
        connect_with_retry(self.client)
        self.client.loop_start()
        threading.Thread(target=self._maintenance_loop, daemon=True).start()
        if self.publish_cfg:
            threading.Thread(target=self._publish_loop, daemon=True).start()

    def shutdown(self) -> None:
        self.stop.set()
        self.client.disconnect()
        self.client.loop_stop()

    def _branch_subscriptions(self, branch: str) -> list[tuple[str, int]]:
        subs = [(f"{BOOTSTRAP}/{branch}/lkh-rekey", 1)]
        if self.subscribes:
            subs.append((f"{branch}/#", 0))
        return subs

    def _on_connect(self, client, userdata, flags, rc, props=None) -> None:  # type: ignore[no-untyped-def]
        subs = [(f"{BOOTSTRAP}/{self.device_id}/onboarding-response", 1),
                (f"{BOOTSTRAP}/{self.device_id}/branch-key-update", 1),
                (f"{CONTROL}/{self.device_id}", 1), (f"{CONTROL}/all", 1)]
        for branch in self.branches:
            subs.extend(self._branch_subscriptions(branch))
        client.subscribe(subs)
        self._announce()
        if self.session is None:
            self._send_onboarding_request()

    def _announce(self) -> None:
        self.events.emit("device_up", branches=self.branches, offline=self.offline,
                         publishes=bool(self.publish_cfg), subscribes=self.subscribes,
                         publish_topic=(self.publish_cfg or {}).get("topic"))

    def _report(self) -> None:
        """Re-send current status (used when the dashboard (re)connects)."""
        self._announce()
        if self.session is not None:
            self.events.emit("onboarded")
        with self.lock:
            held = list(self.lkh.items())
        for branch, client in held:
            self._emit_credential("credential_installed", branch, client)

    def _emit_credential(self, kind: str, branch: str, client: LkhClient, **extra: Any) -> None:
        self.events.emit(kind, branch=branch, key_version=client.key_version,
                         key_fp=fingerprint(client.root_key), path=path_fingerprints(client.path_keys), **extra)

    # ------------------------------------------------------- simulation control
    def restart(self) -> None:
        """Forget every secret except the identity key, like a power cycle."""
        with self.lock:
            self.session = None
            self.lkh = {}
            self.replay = ReplayProtector()
            self.branches = list(self.configured)
            self.kem_public, self.kem_secret = ml_kem_512.keygen()
            self._last_resync = {}
        self.events.emit("restarted")
        self._announce()
        self._send_onboarding_request()

    def _handle_control(self, topic: str, payload: bytes) -> None:
        command = json.loads(payload)
        cmd = command.get("cmd")
        if cmd == "offline":
            self.offline = True
            self.events.emit("went_offline")
        elif cmd == "online":
            if self.offline:
                self.offline = False
                self.events.emit("back_online")
                self._last_resync = {}
                if self.session is None:
                    self._send_onboarding_request()
                for branch in self.branches:  # catch up on anything missed
                    self._request_resync(branch, "back online")
        elif cmd == "restart":
            self.offline = False
            self.restart()
        elif cmd == "reset":
            self.offline = False
            try:
                apply_netem({})
            except (OSError, RuntimeError):
                pass
            self.restart()
        elif cmd == "report":
            self._report()
        elif cmd == "netem":
            try:
                self.events.emit("netem_applied", setting=apply_netem(command))
            except (OSError, RuntimeError, ValueError) as exc:
                self.events.emit("netem_failed", error=str(exc))

    # -------------------------------------------------------------- onboarding
    def _send_onboarding_request(self) -> None:
        signature = self.identity.sign(canonical("request", self.device_id, self.kem_public))
        payload = json.dumps({
            "v": 1, "device_id": self.device_id,
            "kem_public_key": base64.b64encode(self.kem_public).decode(),
            "signature": base64.b64encode(signature).decode(),
        }, sort_keys=True).encode()
        self.client.publish(f"{BOOTSTRAP}/{self.device_id}/onboarding-request", payload, qos=1)
        self.events.emit("onboard_requested", bytes=len(payload))

    def _maintenance_loop(self) -> None:
        """Retry onboarding until answered; resync any branch still missing a credential."""
        waited = 0.0
        while not self.stop.wait(3.0):
            if self.offline:
                continue
            waited += 3.0
            if self.session is None:
                self._send_onboarding_request()
            else:
                for branch in self.branches:
                    if branch not in self.lkh and waited > 6.0:
                        self._request_resync(branch, "missing credential")

    def _handle_onboarding_response(self, payload: bytes) -> None:
        try:
            data = json.loads(payload)
            if data.get("v") != 1 or data.get("device_id") != self.device_id:
                return
            ciphertext = base64.b64decode(data["kem_ciphertext"], validate=True)
            signature = base64.b64decode(data["signature"], validate=True)
            self.controller_pub.verify(signature, canonical("response", self.device_id, ciphertext))
            secret = ml_kem_512.decaps(self.kem_secret, ciphertext)
            with self.lock:
                self.session = session_key(secret, self.device_id)
            self.events.emit("onboarded")
        except Exception as exc:  # noqa: BLE001
            self.events.emit("onboard_failed", error=repr(exc))

    # ------------------------------------------------------- credentials / LKH
    def _handle_branch_update(self, payload: bytes) -> None:
        if self.session is None:
            return
        try:
            message = json.loads(payload)
            if message.get("v") != _UPDATE_VERSION:
                return
            branch, version = message["branch"], message["key_version"]
            nonce = base64.b64decode(message["nonce"], validate=True)
            ciphertext = base64.b64decode(message["ciphertext"], validate=True)
            body = json.loads(AESGCM(self.session).decrypt(nonce, ciphertext, update_aad(self.device_id, branch, version)))
            path_keys = {int(n): base64.b64decode(k) for n, k in body["path_keys"].items()}
            if branch not in self.branches:
                # Authenticated by the controller: we have been added to a new branch.
                self.branches.append(branch)
                self.client.subscribe(self._branch_subscriptions(branch))
                self._announce()
            with self.lock:
                current = self.lkh.get(branch)
                if current is None or version >= current.key_version:
                    self.lkh[branch] = LkhClient(self.device_id, branch, path_keys, version)
                client = self.lkh[branch]
            self._emit_credential("credential_installed", branch, client)
            ack_nonce = os.urandom(12)
            ack_ct = AESGCM(self.session).encrypt(ack_nonce, b"installed", _ack_aad(self.device_id, branch, version))
            self.client.publish(f"{BOOTSTRAP}/{self.device_id}/branch-key-ack", json.dumps({
                "v": _UPDATE_VERSION, "branch": branch, "key_version": version,
                "nonce": base64.b64encode(ack_nonce).decode(), "ciphertext": base64.b64encode(ack_ct).decode(),
            }, sort_keys=True).encode(), qos=1)
        except Exception as exc:  # noqa: BLE001
            self.events.emit("credential_rejected", error=repr(exc))

    def _handle_rekey(self, branch: str, payload: bytes) -> None:
        client = self.lkh.get(branch)
        if client is None:
            return
        try:
            package = parse_rekey_package(payload)
            target = max(int(item["key_version"]) for item in package)
        except Exception as exc:  # noqa: BLE001 - malformed/forged broadcast
            self.events.emit("rekey_malformed", branch=branch, error=repr(exc))
            return
        with self.lock:
            if target <= client.key_version:
                return  # duplicate / already applied
            if target != client.key_version + 1:
                self.events.emit("rekey_gap", branch=branch, held=client.key_version, target=target)
                self._request_resync(branch, "version gap")
                return
            started = time.perf_counter()
            try:
                client.process_rekey_package(package, target)
            except Exception as exc:  # noqa: BLE001 - revoked or corrupted
                self.events.emit("rekey_failed", branch=branch, target=target, error=str(exc))
                self._request_resync(branch, "rekey failed")
                return
            elapsed_us = (time.perf_counter() - started) * 1e6
        self._emit_credential("rekey_applied", branch, client, process_us=round(elapsed_us, 1))

    def _request_resync(self, branch: str, reason: str) -> None:
        now = time.time()
        if self.session is None or now - self._last_resync.get(branch, 0) < RESYNC_COOLDOWN_S:
            return
        self._last_resync[branch] = now
        nonce = os.urandom(12)
        ct = AESGCM(self.session).encrypt(nonce, b"resync", resync_aad(self.device_id, branch))
        self.client.publish(f"{BOOTSTRAP}/{self.device_id}/resync-request", json.dumps({
            "branch": branch, "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ct).decode(),
        }).encode(), qos=1)
        self.events.emit("resync_requested", branch=branch, reason=reason)

    # --------------------------------------------------------------- telemetry
    def _publish_loop(self) -> None:
        cfg = self.publish_cfg or {}
        branch, topic, interval = cfg["branch"], cfg["topic"], float(cfg.get("interval", 2.0))
        rng = random.Random(self.device_id)
        while not self.stop.wait(interval):
            if self.offline:
                continue
            with self.lock:
                client = self.lkh.get(branch)
                if client is None:
                    continue
                self.sequence += 1
                reading = json.dumps({"v": round(rng.uniform(0, 100), 2), "ts": time.time()}).encode()
                envelope = encrypt_payload(reading, topic, client.root_key, branch,
                                           self.device_id, client.key_version, self.sequence)
                version, seq = client.key_version, self.sequence
            wire = serialise_envelope(envelope)
            self.client.publish(topic, wire, qos=0)
            self.events.emit("published", topic=topic, key_version=version, seq=seq, bytes=len(wire))

    def _handle_telemetry(self, topic: str, payload: bytes) -> None:
        branch = next((b for b in self.lkh if topic.startswith(b + "/")), None)
        if branch is None:
            return
        client = self.lkh[branch]

        def reject(reason: str, **extra: Any) -> None:
            self.events.emit("decrypt_reject", topic=topic, reason=reason, held=client.key_version, **extra)

        try:
            envelope = parse_envelope(payload)
            version = envelope["key_version"]
        except (EnvelopeError, KeyError):
            return reject("malformed")
        if not isinstance(version, int):
            return reject("malformed")
        if version > client.key_version:
            reject("key_version_ahead", got=version)
            self._request_resync(branch, "ahead of held key")
            return
        if version < client.key_version:
            return reject("stale_version", got=version)
        try:
            plaintext = decrypt_payload(envelope, topic, client.root_key, branch)
            self.replay.accept(topic, envelope["sender_id"], version, envelope["sequence"])
        except EnvelopeError as exc:
            return reject("replay" if "replayed" in str(exc) else "auth_failed")
        try:
            latency_ms = round((time.time() - json.loads(plaintext)["ts"]) * 1000, 2)
        except (ValueError, KeyError, TypeError):
            latency_ms = None
        self.events.emit("decrypt_ok", topic=topic, sender=envelope["sender_id"],
                         key_version=version, seq=envelope["sequence"], latency_ms=latency_ms)
        if time.time() - self._last_demo.get(topic, 0) >= 1.0:
            self._last_demo[topic] = time.time()
            try:
                _demo_queue.put_nowait({"device": self.device_id, "topic": topic, "seq": envelope["sequence"],
                                        "plaintext": plaintext.decode("utf-8", errors="replace")[:200]})
            except queue.Full:
                pass

    # ---------------------------------------------------------------- dispatch
    def _on_message(self, client, userdata, msg) -> None:  # type: ignore[no-untyped-def]
        topic = msg.topic
        try:
            if topic.startswith(f"{CONTROL}/"):
                self._handle_control(topic, msg.payload)
            elif self.offline:
                return  # simulated link outage: everything else is lost
            elif topic == f"{BOOTSTRAP}/{self.device_id}/onboarding-response":
                self._handle_onboarding_response(msg.payload)
            elif topic == f"{BOOTSTRAP}/{self.device_id}/branch-key-update":
                self._handle_branch_update(msg.payload)
            elif topic.startswith(f"{BOOTSTRAP}/") and topic.endswith("/lkh-rekey"):
                self._handle_rekey(topic[len(BOOTSTRAP) + 1:-len("/lkh-rekey")], msg.payload)
            elif self.subscribes and not topic.startswith(("_bootstrap", "_sim")):
                self._handle_telemetry(topic, msg.payload)
        except Exception as exc:  # noqa: BLE001 - never kill the network loop
            self.events.emit("device_error", error=repr(exc))


def main() -> None:
    parser = argparse.ArgumentParser(description="MP-1 simulated device(s)")
    parser.add_argument("--ids", required=True, help="comma-separated device ids hosted by this process")
    args = parser.parse_args()
    topology = load_topology()
    devices = [Device(device_id, topology) for device_id in args.ids.split(",")]
    for index, device in enumerate(devices):
        device.start()
        if index % 10 == 9:
            time.sleep(0.5)  # smooth the onboarding burst for large swarms
    threading.Event().wait()


if __name__ == "__main__":
    main()
