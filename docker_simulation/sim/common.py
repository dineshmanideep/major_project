"""Shared helpers for every simulated component."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from src.topic_keys import KEY_LENGTH

BROKER_HOST = os.environ.get("BROKER_HOST", "mosquitto")
BROKER_PORT = int(os.environ.get("BROKER_PORT", "1883"))
PROVISION_DIR = Path(os.environ.get("PROVISION_DIR", "/provision"))
TOPOLOGY_PATH = Path(os.environ.get("TOPOLOGY", "/config/topology.json"))

BOOTSTRAP = "_bootstrap"
EVENTS = "_sim/events"
CONTROL = "_sim/control"  # simulation-only commands (offline, restart, network faults)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")


def load_topology() -> dict[str, Any]:
    return json.loads(TOPOLOGY_PATH.read_text())


def fingerprint(key: bytes) -> str:
    """Short, non-reversible tag used only for display (never the key itself)."""
    return hashlib.sha256(b"fp" + key).hexdigest()[:8]


# ---------------------------------------------------------------- identities
def save_identity(directory: Path, name: str, private: Ed25519PrivateKey) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.key").write_bytes(
        private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    )
    (directory / f"{name}.pub").write_bytes(
        private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def load_private(path: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def load_public(path: Path) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(path.read_bytes())


# ------------------------------------------------- wire-format helpers (match src/)
def canonical(kind: str, device_id: str, value: bytes) -> bytes:
    encoded = device_id.encode("utf-8")
    return b"MP1-PQC-ONBOARD-v1" + kind.encode("ascii") + len(encoded).to_bytes(2, "big") + encoded + value


def session_key(shared_secret: bytes, device_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=KEY_LENGTH, salt=None,
        info=b"MP1-PQC-DISTRIBUTION-v1" + device_id.encode("utf-8"),
    ).derive(shared_secret)


def resync_aad(device_id: str, branch: str) -> bytes:
    d, b = device_id.encode(), branch.encode()
    return b"MP1-SIM-RESYNC-v1" + len(d).to_bytes(2, "big") + d + len(b).to_bytes(2, "big") + b


# ---------------------------------------------------------------------- MQTT
def new_client(client_id: str) -> mqtt.Client:
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
    # Send small packets at once: Nagle + delayed ACK would add ~40 ms to key
    # changes and distort the measurements.
    client.on_socket_open = lambda c, u, sock: sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return client


def connect_with_retry(client: mqtt.Client, attempts: int = 120) -> None:
    for attempt in range(attempts):
        try:
            client.connect(BROKER_HOST, BROKER_PORT, keepalive=30)
            return
        except OSError:
            time.sleep(1)
    raise RuntimeError(f"broker {BROKER_HOST}:{BROKER_PORT} unreachable")


def path_fingerprints(path_keys: dict[int, bytes]) -> dict[str, str]:
    return {str(node): fingerprint(key) for node, key in path_keys.items()}


def apply_netem(command: dict[str, Any]) -> str:
    """Add or clear delay/loss on this container's uplink (needs NET_ADMIN)."""
    delay = max(0, min(int(command.get("delay_ms", 0)), 2000))
    loss = max(0.0, min(float(command.get("loss_pct", 0)), 30.0))
    if delay == 0 and loss == 0:
        subprocess.run(["tc", "qdisc", "del", "dev", "eth0", "root"], capture_output=True, timeout=5)
        return "cleared"
    args = ["tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", f"{delay}ms", "loss", f"{loss}%"]
    done = subprocess.run(args, capture_output=True, text=True, timeout=5)
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip() or "tc failed")
    return f"delay {delay} ms, loss {loss}%"


class JsonHandler(BaseHTTPRequestHandler):
    """Small base class for the JSON HTTP APIs."""

    def send_json(self, code: int, body: Any) -> None:
        self.send_raw(code, json.dumps(body).encode(), "application/json")

    def send_raw(self, code: int, raw: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0))
        if length > 65536:
            raise ValueError("request too large")
        body = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(body, dict):
            raise ValueError("body must be a JSON object")
        return body

    def log_message(self, *args: Any) -> None:
        pass


def post_json(url: str, body: dict[str, Any] | None, timeout: float = 10) -> tuple[int, dict[str, Any]]:
    """GET (body is None) or POST a JSON API; never raises for HTTP/network errors."""
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read())
        except json.JSONDecodeError:
            return exc.code, {"error": str(exc)}
    except (OSError, json.JSONDecodeError) as exc:
        return 502, {"error": f"service unreachable: {exc}"}


class EventEmitter:
    """Out-of-band instrumentation: publishes JSON events for the dashboard.

    Events carry metadata only (never key material, only short fingerprints).
    They are a measurement aid and would not exist in a real deployment.
    """

    def __init__(self, client: mqtt.Client, source: str) -> None:
        self.client = client
        self.source = source
        self.log = logging.getLogger(source)

    def emit(self, kind: str, **fields: Any) -> None:
        event = {"ts": time.time(), "source": self.source, "kind": kind, **fields}
        self.log.info("%s %s", kind, {k: v for k, v in fields.items()})
        self.client.publish(f"{EVENTS}/{self.source}", json.dumps(event), qos=0)
