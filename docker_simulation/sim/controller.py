"""Trusted Key Controller service.

* Post-quantum onboarding over the (untrusted) broker: a fresh challenge,
  ML-KEM-512 key establishment and ML-DSA-44 signatures.
* Every rekey broadcast is signed with ML-DSA-44.
* Owns one LKH tree per branch; sends each member its path keys, encrypted
  under that member's ML-KEM-derived session key.
* Revocation / join = LKH rekey: one signed broadcast of O(log N) ciphertexts.
* Refresh: new tree keys sent privately to every member (heals a leaked key).
* Resync: a member that missed a broadcast asks for its current path keys;
  revoked devices are refused.
* A small HTTP API (health / state / revoke) used by the dashboard.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from urllib.parse import parse_qs, urlparse
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem import ml_kem_512

from sim.common import (
    BOOTSTRAP, CONTROL, PROVISION_DIR, ControlGuard, EventEmitter, JsonHandler, apply_netem,
    connect_with_retry, fingerprint, load_event_key, load_private, load_public, load_token, load_topology,
    new_client, session_aad, session_key, LimitedServer,
)
from sim.limits import ControllerLimits
from src import pq_auth
from src.lkh_tree import LkhError, LkhTree

CHALLENGE_LIFETIME_S = 60.0
MAX_PENDING_CHALLENGES = 8


class Controller:
    def __init__(self, topology: dict[str, Any]) -> None:
        self.lock = threading.RLock()
        self.topology = topology
        self.identity = load_private(PROVISION_DIR / "controller.key")
        self.controller_id = pq_auth.key_id(load_public(PROVISION_DIR / "controller.pub"))
        self.guard = ControlGuard(load_public(PROVISION_DIR / "operator.pub"))
        self.api_token = load_token("control")
        self._build()
        self._scaling: list[dict[str, int]] | None = None
        self.limits = ControllerLimits()
        self._last_notice: dict[str, float] = {}
        self.server: LimitedServer | None = None      # set by main(); its API limits are adjustable too

        self.client = new_client("controller")
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.events = EventEmitter(self.client, "controller", load_event_key("controller"))
        self.ready = False

    def _build(self) -> None:
        """(Re)create all membership state from topology.json."""
        topology = self.topology
        self.device_pub = {
            device_id: load_public(PROVISION_DIR / "devices" / f"{device_id}.pub")
            for device_id in topology["devices"]
        }
        self.trees = {b: LkhTree(b, members) for b, members in topology["branches"].items()}
        self.membership = {
            d: [b for b, members in topology["branches"].items() if d in members]
            for d in topology["devices"]
        }
        self.revoked: dict[str, list[str]] = {b: [] for b in self.trees}
        self.sessions: dict[str, bytes] = {}
        self.acks: set[tuple[str, str, int]] = set()
        self.challenges: dict[str, dict[str, float]] = {}
        self.hello_seen: dict[str, int] = {}
        self.update_counter: dict[str, int] = {}
        self.resync_seen: dict[str, int] = {}
        self.publish_topic = {d: c["publish"]["topic"] for d, c in topology["devices"].items() if c.get("publish")}
        self.ops: dict[str, list[dict[str, Any]]] = {b: [] for b in self.trees}

    def reset(self) -> dict[str, Any]:
        with self.lock:
            self._build()
        self.set_limits({"restore": True, "reset_counters": True})
        self.events.emit("controller_reset")
        return {"reset": True}

    # ------------------------------------------------------------ MQTT plumbing
    def start(self) -> None:
        connect_with_retry(self.client)
        self.client.loop_start()

    def _on_connect(self, client, userdata, flags, rc, props=None) -> None:  # type: ignore[no-untyped-def]
        client.subscribe([
            (f"{BOOTSTRAP}/+/onboarding-hello", 1),
            (f"{BOOTSTRAP}/+/onboarding-request", 1),
            (f"{BOOTSTRAP}/+/branch-key-ack", 1),
            (f"{BOOTSTRAP}/+/resync-request", 1),
            (f"{CONTROL}/controller", 1),
            (f"{CONTROL}/all", 1),
        ])
        self.ready = True
        self.events.emit("controller_ready", branches=list(self.trees))

    def _on_message(self, client, userdata, msg) -> None:  # type: ignore[no-untyped-def]
        parts = msg.topic.split("/")
        if msg.topic.startswith(f"{CONTROL}/"):
            return self._handle_control(msg.topic, msg.payload)
        if len(parts) != 3 or parts[0] != BOOTSTRAP:
            return
        device_id, kind = parts[1], parts[2]
        if not self.limits.known(kind):
            return
        if not self.limits.admit(kind, len(msg.payload)):       # before any parsing or cryptography
            return self._reject("rate_limited", message=kind, reason="message too large or too many of this type")
        try:
            if kind == "onboarding-hello":
                self._handle_hello(device_id, msg.payload)
            elif kind == "onboarding-request":
                self._handle_onboarding(device_id, msg.payload)
            elif kind == "branch-key-ack":
                self._handle_ack(device_id, msg.payload)
            elif kind == "resync-request":
                self._handle_resync(device_id, msg.payload)
        except Exception as exc:  # noqa: BLE001 - never crash the network loop
            self.events.emit("controller_error", device=device_id, handler=kind, error=str(exc))

    def _reject(self, event: str, **fields: Any) -> None:
        """Report refusals, at most once a second per kind, so a flood is not amplified into events."""
        now = time.monotonic()
        if now - self._last_notice.get(event, -1.0) >= 1.0:
            self._last_notice[event] = now
            self.events.emit(event, dropped_total=sum(self.limits.dropped.values()), **fields)

    def _within_device_limit(self, kind: str, device_id: str) -> bool:
        if self.limits.admit_device(kind, device_id):
            return True
        self._reject("rate_limited", device=device_id, message=kind, reason="this device is sending too often")
        return False

    # ------------------------------------------------------------- rate limits
    def limit_state(self) -> dict[str, Any]:
        return {"messages": self.limits.state(), "api": self.server.limits.state() if self.server else None}

    def set_limits(self, body: dict[str, Any]) -> dict[str, Any]:
        """Operator only (API token). Keys: messages, api, restore, reset_counters."""
        if not isinstance(body, dict) or not body or not set(body) <= {"messages", "api", "restore", "reset_counters"}:
            raise ValueError("expected messages, api, restore or reset_counters")
        api = self.server.limits if self.server else None
        with self.lock:
            if body.get("restore"):
                self.limits.restore()
                if api:
                    api.restore()
            if "messages" in body:
                self.limits.update(body["messages"])
            if "api" in body:
                if api is None:
                    raise ValueError("the API server is not running")
                api.update(body["api"])
            if body.get("reset_counters"):
                self.limits.reset_counters()
                self._last_notice = {}
                if api:
                    api.reset_counters()
        if "messages" in body or "api" in body or body.get("restore"):
            self.events.emit("limits_changed", message_limits=self.limits.enabled,
                             api_limits=api.enabled if api else None)
        return self.limit_state()

    def _handle_control(self, topic: str, payload: bytes) -> None:
        command = self.guard.accept(topic, payload)
        if command is None:
            self.events.emit("control_rejected", reason="not a fresh command signed by the operator")
            return
        try:
            cmd = command.get("cmd")
            if cmd == "netem":
                self.events.emit("netem_applied", setting=apply_netem(command))
            elif cmd == "reset":
                apply_netem({})
            elif cmd == "report":
                self.events.emit("controller_ready", branches=list(self.trees))
        except (OSError, RuntimeError, ValueError) as exc:
            self.events.emit("netem_failed", error=str(exc))

    # ------------------------------------------------------------- onboarding
    def _handle_hello(self, device_id: str, payload: bytes) -> None:
        """Step 1: hand out a fresh, single-use challenge, but only to the device itself."""
        if device_id not in self.device_pub:
            self._reject("onboard_rejected", device=device_id, reason="unknown device")
            return
        try:
            data = json.loads(payload)
            signed = {"device_id": device_id, "controller": self.controller_id, "issued": data["issued"]}
            if not isinstance(data["issued"], int) or data["issued"] <= self.hello_seen.get(device_id, 0):
                raise ValueError("old or repeated hello")
            if not pq_auth.verify(self.device_pub[device_id], "onboard-hello", signed, data["signature"]):
                raise ValueError("bad signature")
        except (ValueError, KeyError, TypeError) as exc:
            self._reject("onboard_rejected", device=device_id, reason=f"invalid hello: {exc}")
            return
        if not self._within_device_limit("onboarding-hello", device_id):
            return
        self.hello_seen[device_id] = data["issued"]
        challenge = os.urandom(24).hex()
        with self.lock:
            now = time.time()
            pending = {c: t for c, t in self.challenges.get(device_id, {}).items() if t > now}
            while len(pending) >= MAX_PENDING_CHALLENGES:
                pending.pop(next(iter(pending)))
            pending[challenge] = now + CHALLENGE_LIFETIME_S
            self.challenges[device_id] = pending
        self.client.publish(f"{BOOTSTRAP}/{device_id}/onboarding-challenge",
                            json.dumps({"v": 2, "device_id": device_id, "challenge": challenge}), qos=1)

    def _handle_onboarding(self, device_id: str, payload: bytes) -> None:
        if device_id not in self.device_pub:
            self._reject("onboard_rejected", device=device_id, reason="unknown device")
            return
        try:
            data = json.loads(payload)
            challenge, kem_b64 = data["challenge"], data["kem_public_key"]
            signed = {"device_id": device_id, "challenge": challenge, "kem_public_key": kem_b64}
            # the device must have signed this request for *this* controller
            if not pq_auth.verify(self.device_pub[device_id], "onboard-request",
                                  {**signed, "controller": self.controller_id}, data["signature"]):
                raise ValueError("bad signature")
            kem_public = base64.b64decode(kem_b64, validate=True)
        except (ValueError, KeyError, TypeError) as exc:
            self._reject("onboard_rejected", device=device_id, reason=f"invalid request: {exc}")
            return
        with self.lock:
            # consumed here, so a recorded request can never be accepted again
            expires = self.challenges.get(device_id, {}).pop(challenge, 0)
        if expires < time.time():
            self._reject("onboard_rejected", device=device_id, reason="unknown, used or expired challenge")
            return
        if not self._within_device_limit("onboarding-request", device_id):
            return

        ciphertext, shared_secret = ml_kem_512.encaps(kem_public)
        with self.lock:
            self.sessions[device_id] = session_key(shared_secret, device_id, challenge)
            self.update_counter[device_id] = 0
            self.resync_seen[device_id] = 0
        signed = {"device_id": device_id, "challenge": challenge, "kem_public_key": kem_b64,
                  "kem_ciphertext": base64.b64encode(ciphertext).decode()}
        response = json.dumps({
            "v": 2, "device_id": device_id, "challenge": challenge, "kem_ciphertext": signed["kem_ciphertext"],
            "signature": pq_auth.sign(self.identity, "onboard-response", signed),
        }, sort_keys=True).encode()
        self.client.publish(f"{BOOTSTRAP}/{device_id}/onboarding-response", response, qos=1)
        self.events.emit("onboarded", device=device_id, kem_ct_bytes=len(ciphertext))
        for branch in self.membership[device_id]:
            self._send_branch_update(device_id, branch)

    def _publisher_entry(self, device_id: str, branch: str) -> dict[str, str] | None:
        topic = self.publish_topic.get(device_id)
        if topic is None or not topic.startswith(branch + "/"):
            return None
        return {"topic": topic, "public_key": base64.b64encode(self.device_pub[device_id]).decode()}

    def _directory(self, branch: str) -> dict[str, dict[str, str]]:
        """Who may publish on this branch, and the key that verifies each of them."""
        entries = {d: self._publisher_entry(d, branch) for d in sorted(self.trees[branch].members)}
        return {d: e for d, e in entries.items() if e}

    def _send_branch_update(self, device_id: str, branch: str) -> bool:
        with self.lock:
            tree = self.trees[branch]
            session = self.sessions.get(device_id)
            if session is None:
                return False
            if device_id not in tree.members:
                self.events.emit("update_denied", device=device_id, branch=branch, reason="revoked")
                return False
            version = tree.key_version
            body = json.dumps({
                "path_keys": {str(n): base64.b64encode(k).decode() for n, k in tree.get_path_keys(device_id).items()},
                "publishers": self._directory(branch),
            }, sort_keys=True).encode()
            self.update_counter[device_id] = counter = self.update_counter.get(device_id, 0) + 1
            nonce = os.urandom(12)
            ct = AESGCM(session).encrypt(nonce, body, session_aad("update", device_id, branch, counter) +
                                         version.to_bytes(8, "big"))
            envelope = {
                "v": 2, "branch": branch, "key_version": version, "counter": counter,
                "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ct).decode(),
            }
            fp = fingerprint(tree.get_root_key())
            # published under the lock so counters leave in order
            self.client.publish(f"{BOOTSTRAP}/{device_id}/branch-key-update",
                                json.dumps(envelope, sort_keys=True).encode(), qos=1)
        self.events.emit("branch_update_sent", device=device_id, branch=branch,
                         key_version=version, key_fp=fp, bytes=len(ct))
        return True

    def _handle_ack(self, device_id: str, payload: bytes) -> None:
        session = self.sessions.get(device_id)
        if session is None:
            return
        try:
            data = json.loads(payload)
            nonce = base64.b64decode(data["nonce"], validate=True)
            ct = base64.b64decode(data["ciphertext"], validate=True)
            branch, version = data["branch"], data["key_version"]
            if AESGCM(session).decrypt(nonce, ct, session_aad("ack", device_id, branch, version)) == b"installed":
                if not self._within_device_limit("branch-key-ack", device_id):
                    return
                self.acks.add((device_id, branch, version))
                self.events.emit("ack_verified", device=device_id, branch=branch, key_version=version)
        except (ValueError, KeyError, InvalidTag, TypeError):
            self._reject("ack_rejected", device=device_id)

    def _handle_resync(self, device_id: str, payload: bytes) -> None:
        session = self.sessions.get(device_id)
        if session is None:
            return
        try:
            data = json.loads(payload)
            branch, counter = data["branch"], data["counter"]
            nonce = base64.b64decode(data["nonce"], validate=True)
            ct = base64.b64decode(data["ciphertext"], validate=True)
            if AESGCM(session).decrypt(nonce, ct, session_aad("resync", device_id, branch, counter)) != b"resync":
                return
        except (ValueError, KeyError, InvalidTag, TypeError):
            return
        with self.lock:
            if counter <= self.resync_seen.get(device_id, 0):
                self._reject("resync_replay_rejected", device=device_id, branch=branch)
                return
            self.resync_seen[device_id] = counter
        if not self._within_device_limit("resync-request", device_id):
            return
        if branch not in self.trees or branch not in self.membership.get(device_id, []):
            return
        ok = self._send_branch_update(device_id, branch)
        self.events.emit("resync_served" if ok else "resync_denied", device=device_id, branch=branch)

    # ------------------------------------------------------------- membership
    def _snapshot(self, tree: LkhTree) -> list[dict[str, Any]]:
        """Tree structure for display: fingerprints only, never keys."""
        return [{
            "id": n.node_id, "parent": n.parent_id, "left": n.left_id, "right": n.right_id,
            "member": n.member_id, "fp": fingerprint(n.key),
        } for _, n in sorted(tree.nodes.items())]

    def _record(self, tree: LkhTree, branch: str, kind: str, device_id: str, before: list[dict[str, Any]],
                package: list[dict[str, Any]], unicast: list[str]) -> dict[str, Any]:
        after = self._snapshot(tree)
        old = {n["id"]: n["fp"] for n in before}
        changed = [n["id"] for n in after if old.get(n["id"]) != n["fp"]]
        wraps = []
        for item in package:
            target, under = item["target_node_id"], item["encrypting_node_id"]
            if kind == "join":
                label = "old key of the same node"
            else:
                label = "new key of child" if under in changed else "unchanged sibling key"
            wraps.append({"target": target, "under": under, "under_kind": label})
        op = {
            "type": kind, "device": device_id, "branch": branch, "key_version": tree.key_version,
            "ts": time.time(), "changed": changed, "wraps": wraps, "unicast": unicast,
            "members": sorted(tree.members), "before": before, "after": after,
        }
        self.ops[branch] = (self.ops[branch] + [op])[-30:]
        return op

    def _broadcast(self, branch: str, device_id: str, op: dict[str, Any], package: list[dict[str, Any]],
                   before_count: int, added: dict[str, Any] | None = None,
                   removed: list[str] | None = None) -> dict[str, Any]:
        kind, members = op["type"], op["members"]
        payload = b""
        if kind != "refresh":  # a refresh is private messages only
            payload = pq_auth.build_rekey(self.identity, branch, op["key_version"], package, added, removed)
        result = {
            "type": kind, "branch": branch, "device": device_id, "key_version": op["key_version"],
            "key_fp": next(n["fp"] for n in op["after"] if n["id"] == 1),
            "members_before": before_count, "members_after": len(members), "members": members,
            "lkh_messages": len(op["wraps"]), "lkh_bytes": len(payload), "private_messages": len(op["unicast"]),
            # baseline: one individually wrapped key for every member after the change
            "unicast_messages": len(members),
        }
        # Announce first so measurements start before any device can react.
        self.events.emit("rekey_broadcast", **result)
        for member in op["unicast"]:
            self._send_branch_update(member, branch)
        if payload:
            self.client.publish(f"{BOOTSTRAP}/{branch}/lkh-rekey", payload, qos=1)
        return result

    def revoke(self, branch: str, device_id: str) -> dict[str, Any]:
        with self.lock:
            tree = self.trees.get(branch)
            if tree is None:
                raise ValueError(f"unknown branch {branch}")
            before_count, before = len(tree.members), self._snapshot(tree)
            try:
                _, package = tree.revoke_member(device_id)
            except LkhError as exc:
                raise ValueError(str(exc)) from exc
            self.revoked[branch].append(device_id)
            op = self._record(tree, branch, "revoke", device_id, before, package, [])
            result = self._broadcast(branch, device_id, op, package, before_count, removed=[device_id])
        return {**result, "revoked": device_id}

    def join(self, branch: str, device_id: str, fresh: bool = False, publish_topic: str | None = None,
             public_key: str | None = None) -> dict[str, Any]:
        """``fresh`` registers a newly created device; its public key comes with the request."""
        with self.lock:
            tree = self.trees.get(branch)
            if tree is None:
                raise ValueError(f"unknown branch {branch}")
            if not isinstance(device_id, str) or not device_id or "/" in device_id:
                raise ValueError("invalid device id")
            if fresh:
                if device_id in self.topology["devices"]:
                    raise ValueError("the identity of a provisioned device cannot be replaced")
                try:
                    new_key = base64.b64decode(public_key or "", validate=True)
                except ValueError as exc:
                    raise ValueError("invalid public key") from exc
                if len(new_key) != pq_auth.PUBLIC_KEY_SIZE:
                    raise ValueError("a new device needs its ML-DSA public key")
            elif device_id not in self.device_pub:
                raise ValueError(f"{device_id} has no provisioned identity")
            before_count, before = len(tree.members), self._snapshot(tree)
            try:
                _, package, displaced = tree.add_member(device_id)
            except LkhError as exc:
                raise ValueError(str(exc)) from exc
            if fresh:
                self.device_pub[device_id] = new_key
                self.hello_seen.pop(device_id, None)
                self.publish_topic.pop(device_id, None)
                if isinstance(publish_topic, str) and publish_topic.startswith(branch + "/"):
                    self.publish_topic[device_id] = publish_topic
            if fresh:  # a newly created device must onboard before it gets keys
                self.sessions.pop(device_id, None)
                self.membership[device_id] = []
            branches = self.membership.setdefault(device_id, [])
            if branch not in branches:
                branches.append(branch)
            if device_id in self.revoked[branch]:
                self.revoked[branch].remove(device_id)
            # Private (unicast) path keys: the moved member and, if already onboarded, the newcomer.
            unicast = [d for d in (displaced, device_id) if d]
            op = self._record(tree, branch, "join", device_id, before, package, unicast)
            entry = self._publisher_entry(device_id, branch)
            result = self._broadcast(branch, device_id, op, package, before_count,
                                     added={device_id: entry} if entry else None)
        return {**result, "joined": device_id, "displaced": displaced}

    def refresh(self, branch: str) -> dict[str, Any]:
        """New keys for the whole tree, sent under session keys: heals a leaked key."""
        with self.lock:
            tree = self.trees.get(branch)
            if tree is None:
                raise ValueError(f"unknown branch {branch}")
            before = self._snapshot(tree)
            tree.refresh()
            op = self._record(tree, branch, "refresh", "all members", before, [], sorted(tree.members))
            return self._broadcast(branch, "all members", op, [], len(tree.members))

    def state(self) -> dict[str, Any]:
        with self.lock:
            return {
                "ready": self.ready,
                "branches": {
                    b: {"key_version": t.key_version, "key_fp": fingerprint(t.get_root_key()),
                        "members": sorted(t.members), "revoked": self.revoked[b],
                        "tree": self._snapshot(t),
                        "ops": [{k: op[k] for k in ("type", "device", "key_version", "ts")} for op in self.ops[b]]}
                    for b, t in self.trees.items()
                },
                "sessions": sorted(self.sessions),
                "acks": len(self.acks),
                "dropped": dict(self.limits.dropped),
            }

    def operation(self, branch: str, version: int) -> dict[str, Any]:
        with self.lock:
            for op in self.ops.get(branch, []):
                if op["key_version"] == version:
                    return op
        raise ValueError("no such operation")

    def scaling(self) -> list[dict[str, int]]:
        """Run the real LKH code for growing group sizes (offline, no network)."""
        if self._scaling is None:
            rows = []
            for n in (4, 8, 16, 32, 64, 128, 256, 512, 1024):
                tree = LkhTree("scaling", [f"m{i:05d}" for i in range(n)])
                _, revoke_package = tree.revoke_member("m00000")
                signed_revoke = pq_auth.build_rekey(self.identity, "scaling", tree.key_version, revoke_package,
                                                    removed=["m00000"])
                _, join_package, displaced = tree.add_member("new")
                rows.append({
                    "n": n, "lkh_revoke": len(revoke_package), "unicast_revoke": n - 1,
                    "lkh_join": len(join_package) + 1 + (1 if displaced else 0), "unicast_join": n,
                    "revoke_bytes": len(signed_revoke),
                })
            self._scaling = rows
        return self._scaling


def make_handler(controller: Controller):  # type: ignore[no-untyped-def]
    class Handler(JsonHandler):
        def unlimited(self) -> bool:
            return self.path == "/limits" and self.has_token(controller.api_token)

        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            try:
                if url.path == "/health":
                    self.send_json(200 if controller.ready else 503, {"ready": controller.ready})
                elif not self.has_token(controller.api_token):
                    self.refuse("Authorization" in self.headers)
                elif url.path == "/limits":
                    self.send_json(200, controller.limit_state())
                elif url.path == "/state":
                    self.send_json(200, controller.state())
                elif url.path == "/op":
                    query = parse_qs(url.query)
                    self.send_json(200, controller.operation(query["branch"][0], int(query["version"][0])))
                elif url.path == "/scaling":
                    self.send_json(200, controller.scaling())
                else:
                    self.send_json(404, {"error": "not found"})
            except (ValueError, KeyError) as exc:
                self.send_json(400, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            if not self.has_token(controller.api_token):
                return self.refuse("Authorization" in self.headers)
            try:
                body = self.read_json()
                if self.path == "/limits":
                    return self.send_json(200, controller.set_limits(body))
                if self.path == "/revoke":
                    self.send_json(200, controller.revoke(body["branch"], body["device_id"]))
                elif self.path == "/join":
                    self.send_json(200, controller.join(body["branch"], body["device_id"], bool(body.get("fresh")),
                                                        body.get("publish_topic"), body.get("public_key")))
                elif self.path == "/refresh":
                    self.send_json(200, controller.refresh(body["branch"]))
                elif self.path == "/reset":
                    self.send_json(200, controller.reset())
                else:
                    self.send_json(404, {"error": "not found"})
            except (ValueError, KeyError, TypeError) as exc:
                self.send_json(400, {"error": str(exc)})

    return Handler


def main() -> None:
    controller = Controller(load_topology())
    controller.start()
    controller.server = LimitedServer(("0.0.0.0", 8080), make_handler(controller), rate=100, burst=300)
    controller.server.serve_forever()


if __name__ == "__main__":
    main()
