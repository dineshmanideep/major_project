"""Runs devices that are added while the simulation is live.

For each new device it plays the factory role (creates the identity key on the
provisioning volume), asks the controller to add it to the branch, and then
starts it as an ordinary ``Device``. Devices from topology.json keep running in
their own containers; only newly added ones live here.
"""

from __future__ import annotations

import base64
import re
import threading
from http.server import ThreadingHTTPServer
from typing import Any

from sim.common import PROVISION_DIR, JsonHandler, derive_event_key, load_public, load_token, load_topology, post_json
from sim.device import Device, DeviceSecrets
from src import pq_auth

CONTROLLER_URL = "http://controller:8080"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
RESERVED = {"controller", "attacker", "all", "devicehost"}
ROLES = {"subscriber", "publisher", "both"}
MAX_DYNAMIC = 100


class Host:
    def __init__(self) -> None:
        self.topology = load_topology()
        self.devices: dict[str, Device] = {}
        self.lock = threading.Lock()
        self.token = load_token("control")
        self.event_master = (PROVISION_DIR / "events" / "host.key").read_bytes()

    def add(self, device_id: str, branch: str, role: str) -> dict[str, Any]:
        if not isinstance(device_id, str) or not NAME.fullmatch(device_id) or device_id in RESERVED:
            raise ValueError("name must be 1-32 letters, digits, '-' or '_' and not reserved")
        if branch not in self.topology["branches"]:
            raise ValueError("unknown branch")
        if role not in ROLES:
            raise ValueError("role must be subscriber, publisher or both")
        with self.lock:
            if device_id in self.devices or device_id in self.topology["devices"]:
                raise ValueError(f"{device_id} already exists")
            if len(self.devices) >= MAX_DYNAMIC:
                raise ValueError("too many added devices; reset the simulation")
            public_key, secret_key = pq_auth.generate_keypair()      # the secret never leaves this process
            publish = None
            if role in ("publisher", "both"):
                publish = {"branch": branch, "topic": f"{branch}/{device_id}/reading", "interval": 2}
            code, body = post_json(CONTROLLER_URL + "/join",
                                   {"device_id": device_id, "branch": branch, "fresh": True,
                                    "publish_topic": publish["topic"] if publish else None,
                                    "public_key": base64.b64encode(public_key).decode()}, token=self.token)
            if code != 200:
                raise ValueError(body.get("error", "controller refused the join"))
            topology = {
                "branches": {branch: [device_id]},
                "devices": {device_id: {"publish": publish, "subscribe": role in ("subscriber", "both")}},
            }
            device = Device(device_id, topology, DeviceSecrets(
                secret_key, load_public(PROVISION_DIR / "controller.pub"),
                load_public(PROVISION_DIR / "operator.pub"), derive_event_key(self.event_master, device_id)))
            self.devices[device_id] = device
            device.start()
        return {**body, "created": True, "role": role}

    def reset(self) -> dict[str, Any]:
        with self.lock:
            for device in self.devices.values():
                device.shutdown()
            removed = sorted(self.devices)
            self.devices = {}
        return {"removed": removed}


def main() -> None:
    host = Host()

    class Handler(JsonHandler):
        def do_GET(self) -> None:  # noqa: N802
            if not self.has_token(host.token):
                return self.send_json(401, {"error": "token required"})
            self.send_json(200, {"devices": sorted(host.devices)})

        def do_POST(self) -> None:  # noqa: N802
            if not self.has_token(host.token):
                return self.send_json(401, {"error": "token required"})
            try:
                body = self.read_json()
                if self.path == "/devices":
                    self.send_json(200, host.add(body.get("device_id"), body.get("branch"), body.get("role")))
                elif self.path == "/reset":
                    self.send_json(200, host.reset())
                else:
                    self.send_json(404, {"error": "not found"})
            except (ValueError, KeyError, TypeError) as exc:
                self.send_json(400, {"error": str(exc)})

    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()


if __name__ == "__main__":
    main()
