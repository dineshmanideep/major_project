"""Trusted Key Controller service.

* ML-KEM-512 + Ed25519 authenticated onboarding over the (untrusted) broker.
* Owns one LKH tree per branch; sends each member its path keys, encrypted
  under that member's ML-KEM-derived session key.
* Revocation = LKH rekey: one broadcast package of O(log N) ciphertexts.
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
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem import ml_kem_512

from sim.common import (
    BOOTSTRAP, CONTROL, PROVISION_DIR, EventEmitter, JsonHandler, apply_netem, canonical,
    connect_with_retry, fingerprint, load_private, load_public, load_topology, new_client, resync_aad,
    session_key,
)
from src.lkh_tree import LkhError, LkhTree, serialise_rekey_package
from src.simulated_key_distribution import _UPDATE_VERSION, _ack_aad, _aad as update_aad


class Controller:
    def __init__(self, topology: dict[str, Any]) -> None:
        self.lock = threading.RLock()
        self.topology = topology
        self.identity = load_private(PROVISION_DIR / "controller.key")
        self._build()
        self._scaling: list[dict[str, int]] | None = None

        self.client = new_client("controller")
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.events = EventEmitter(self.client, "controller")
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
        self.ops: dict[str, list[dict[str, Any]]] = {b: [] for b in self.trees}

    def reset(self) -> dict[str, Any]:
        with self.lock:
            self._build()
        self.events.emit("controller_reset")
        return {"reset": True}

    # ------------------------------------------------------------ MQTT plumbing
    def start(self) -> None:
        connect_with_retry(self.client)
        self.client.loop_start()

    def _on_connect(self, client, userdata, flags, rc, props=None) -> None:  # type: ignore[no-untyped-def]
        client.subscribe([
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
            return self._handle_control(msg.payload)
        if len(parts) != 3 or parts[0] != BOOTSTRAP:
            return
        device_id, kind = parts[1], parts[2]
        try:
            if kind == "onboarding-request":
                self._handle_onboarding(device_id, msg.payload)
            elif kind == "branch-key-ack":
                self._handle_ack(device_id, msg.payload)
            elif kind == "resync-request":
                self._handle_resync(device_id, msg.payload)
        except Exception as exc:  # noqa: BLE001 - never crash the network loop
            self.events.emit("controller_error", device=device_id, handler=kind, error=str(exc))

    def _handle_control(self, payload: bytes) -> None:
        try:
            command = json.loads(payload)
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
    def _handle_onboarding(self, device_id: str, payload: bytes) -> None:
        if device_id not in self.device_pub:
            self.events.emit("onboard_rejected", device=device_id, reason="unknown device")
            return
        try:
            data = json.loads(payload)
            if data.get("v") != 1 or data.get("device_id") != device_id:
                raise ValueError("bad request envelope")
            kem_public = base64.b64decode(data["kem_public_key"], validate=True)
            signature = base64.b64decode(data["signature"], validate=True)
            self.device_pub[device_id].verify(signature, canonical("request", device_id, kem_public))
        except (ValueError, KeyError, InvalidSignature) as exc:
            self.events.emit("onboard_rejected", device=device_id, reason=f"invalid request: {exc!r}")
            return

        ciphertext, shared_secret = ml_kem_512.encaps(kem_public)
        with self.lock:
            self.sessions[device_id] = session_key(shared_secret, device_id)
        response = json.dumps({
            "v": 1, "device_id": device_id,
            "kem_ciphertext": base64.b64encode(ciphertext).decode(),
            "signature": base64.b64encode(self.identity.sign(canonical("response", device_id, ciphertext))).decode(),
        }, sort_keys=True).encode()
        self.client.publish(f"{BOOTSTRAP}/{device_id}/onboarding-response", response, qos=1)
        self.events.emit("onboarded", device=device_id, kem_ct_bytes=len(ciphertext))
        for branch in self.membership[device_id]:
            self._send_branch_update(device_id, branch)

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
                "root_key": base64.b64encode(tree.get_root_key()).decode(),
                "path_keys": {str(n): base64.b64encode(k).decode() for n, k in tree.get_path_keys(device_id).items()},
            }, sort_keys=True).encode()
            nonce = os.urandom(12)
            ct = AESGCM(session).encrypt(nonce, body, update_aad(device_id, branch, version))
            envelope = {
                "v": _UPDATE_VERSION, "branch": branch, "key_version": version,
                "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ct).decode(),
            }
            fp = fingerprint(tree.get_root_key())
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
            if AESGCM(session).decrypt(nonce, ct, _ack_aad(device_id, branch, version)) == b"installed":
                self.acks.add((device_id, branch, version))
                self.events.emit("ack_verified", device=device_id, branch=branch, key_version=version)
        except (ValueError, KeyError, InvalidTag, TypeError):
            self.events.emit("ack_rejected", device=device_id)

    def _handle_resync(self, device_id: str, payload: bytes) -> None:
        session = self.sessions.get(device_id)
        if session is None:
            return
        try:
            data = json.loads(payload)
            branch = data["branch"]
            nonce = base64.b64decode(data["nonce"], validate=True)
            ct = base64.b64decode(data["ciphertext"], validate=True)
            if AESGCM(session).decrypt(nonce, ct, resync_aad(device_id, branch)) != b"resync":
                return
        except (ValueError, KeyError, InvalidTag, TypeError):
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

    def _broadcast(self, branch: str, device_id: str, op: dict[str, Any], payload: bytes,
                   before_count: int) -> dict[str, Any]:
        kind, members = op["type"], op["members"]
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
            result = self._broadcast(branch, device_id, op, serialise_rekey_package(package), before_count)
        return {**result, "revoked": device_id}

    def join(self, branch: str, device_id: str, fresh: bool = False) -> dict[str, Any]:
        with self.lock:
            tree = self.trees.get(branch)
            if tree is None:
                raise ValueError(f"unknown branch {branch}")
            if not isinstance(device_id, str) or not device_id or "/" in device_id:
                raise ValueError("invalid device id")
            public_path = PROVISION_DIR / "devices" / f"{device_id}.pub"
            if not public_path.is_file():
                raise ValueError(f"{device_id} has no provisioned identity")
            before_count, before = len(tree.members), self._snapshot(tree)
            try:
                _, package, displaced = tree.add_member(device_id)
            except LkhError as exc:
                raise ValueError(str(exc)) from exc
            self.device_pub[device_id] = load_public(public_path)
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
            result = self._broadcast(branch, device_id, op, serialise_rekey_package(package), before_count)
        return {**result, "joined": device_id, "displaced": displaced}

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
                _, join_package, displaced = tree.add_member("new")
                rows.append({
                    "n": n, "lkh_revoke": len(revoke_package), "unicast_revoke": n - 1,
                    "lkh_join": len(join_package) + 1 + (1 if displaced else 0), "unicast_join": n,
                    "revoke_bytes": len(serialise_rekey_package(revoke_package)),
                })
            self._scaling = rows
        return self._scaling


def make_handler(controller: Controller):  # type: ignore[no-untyped-def]
    class Handler(JsonHandler):
        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            try:
                if url.path == "/health":
                    self.send_json(200 if controller.ready else 503, {"ready": controller.ready})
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
            try:
                body = self.read_json()
                if self.path == "/revoke":
                    self.send_json(200, controller.revoke(body["branch"], body["device_id"]))
                elif self.path == "/join":
                    self.send_json(200, controller.join(body["branch"], body["device_id"], bool(body.get("fresh"))))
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
    ThreadingHTTPServer(("0.0.0.0", 8080), make_handler(controller)).serve_forever()


if __name__ == "__main__":
    main()
