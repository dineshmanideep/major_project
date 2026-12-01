"""Shared helpers for every simulated component."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from sim.limits import MAX_CONNECTIONS, REQUEST_TIMEOUT_S, ApiLimits
from src import pq_auth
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


# ------------------------------------------------- identities (ML-DSA-44)
def save_identity(directory: Path, name: str) -> bytes:
    directory.mkdir(parents=True, exist_ok=True)
    public_key, secret_key = pq_auth.generate_keypair()
    (directory / f"{name}.key").write_bytes(secret_key)
    (directory / f"{name}.pub").write_bytes(public_key)
    return public_key


def load_private(path: Path) -> bytes:
    return path.read_bytes()


def load_public(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != pq_auth.PUBLIC_KEY_SIZE:
        raise ValueError(f"{path.name} is not an ML-DSA-44 public key; run `docker compose down -v`")
    return data


# ------------------------------------------------- management-plane secrets
def derive_event_key(master: bytes, source: str) -> bytes:
    """Per-component key that authenticates its dashboard events."""
    return hmac.new(master, b"MP1-EVENT-v1" + source.encode("utf-8"), hashlib.sha256).digest()


def load_event_key(name: str) -> bytes:
    return (PROVISION_DIR / "events" / f"{name}.key").read_bytes()


def load_token(name: str) -> str:
    return (PROVISION_DIR / "tokens" / f"{name}.token").read_text().strip()


def seal_event(key: bytes, event: dict[str, Any]) -> str:
    body = json.dumps(event)
    return json.dumps({"body": body, "mac": hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()})


def open_event(key: bytes, payload: bytes) -> dict[str, Any] | None:
    """The event, or None if the MAC is wrong or the message is malformed."""
    try:
        wrapper = json.loads(payload)
        body, mac = wrapper["body"], wrapper["mac"]
        expected = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, mac):
            return None
        return json.loads(body)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


CONTROL_WINDOW_MS = 300_000


def sign_control(operator_secret: bytes, target: str, command: dict[str, Any], issued: int) -> str:
    """A dashboard command. Values must be strings or integers (same bytes in C)."""
    content = {**command, "target": target, "issued": issued}
    return json.dumps({**content, "signature": pq_auth.sign(operator_secret, "control", content)})


class ControlGuard:
    """Accepts only fresh commands signed by the operator and addressed to us."""

    def __init__(self, operator_public_key: bytes) -> None:
        self.key = operator_public_key
        self.last: dict[str, int] = {}

    def accept(self, topic: str, payload: bytes) -> dict[str, Any] | None:
        try:
            message = json.loads(payload)
            signature = message.pop("signature")
            target, issued = message["target"], message["issued"]
            if (target != topic.rsplit("/", 1)[-1] or not isinstance(issued, int)
                    or abs(time.time() * 1000 - issued) > CONTROL_WINDOW_MS or issued <= self.last.get(target, 0)
                    or not pq_auth.verify(self.key, "control", message, signature)):
                return None
        except (ValueError, KeyError, TypeError, AttributeError):
            return None
        self.last[target] = issued
        return message


# --------------------------------------------------------- wire-format helpers
def session_key(shared_secret: bytes, device_id: str, challenge: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=KEY_LENGTH, salt=None,
        info=pq_auth.canonical("session", [device_id, challenge]),
    ).derive(shared_secret)


def session_aad(kind: str, device_id: str, branch: str, number: int) -> bytes:
    """Associated data for everything sent under a session key.

    ``number`` is the key version (ack) or a strictly increasing counter
    (branch update, resync), so a recorded message cannot be replayed.
    """
    return pq_auth.canonical("session-" + kind, [device_id, branch, number])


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


class LimitedServer(ThreadingHTTPServer):
    """HTTP server with a cap on concurrent connections, requests per client and bad logins."""

    daemon_threads = True

    def __init__(self, address, handler, rate: float = 50, burst: float = 200,
                 max_connections: int = MAX_CONNECTIONS, **floors: float) -> None:
        super().__init__(address, handler)
        self.limits = ApiLimits(rate, burst, **floors)
        self.slots = threading.BoundedSemaphore(max_connections)

    def process_request(self, request, client_address) -> None:
        if not self.slots.acquire(blocking=False):
            self.limits.counters["connections_refused"] += 1
            return self.shutdown_request(request)             # full: drop instead of piling up threads
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class JsonHandler(BaseHTTPRequestHandler):
    """Small base class for the JSON HTTP APIs."""

    timeout = REQUEST_TIMEOUT_S                               # a slow or stalled client is disconnected
    HEALTH_PATHS = ("/health", "/api/health")

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        limits = getattr(self.server, "limits", None)
        if limits and self.path not in self.HEALTH_PATHS and not self.unlimited() \
                and not limits.allow_request(self.client_address[0]):
            self.close_connection = True
            self.send_json(429, {"error": "too many requests, slow down"})
            return False
        return True

    def unlimited(self) -> bool:
        """Requests exempt from the request limit: the operator's own limit controls."""
        return False

    def refuse(self, tried_credentials: bool, code: int = 401, body: bytes | None = None,
               ctype: str = "application/json") -> None:
        """Answer an unauthenticated request; repeated wrong credentials get 429.

        Correct credentials are checked first and are never blocked by this.
        """
        limits = getattr(self.server, "limits", None)
        if tried_credentials and limits and not limits.allow_failure(self.client_address[0]):
            return self.send_json(429, {"error": "too many failed logins, wait before trying again"})
        self.send_raw(code, body or json.dumps({"error": "valid token required"}).encode(), ctype)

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

    def has_token(self, token: str) -> bool:
        given = self.headers.get("Authorization", "")
        return hmac.compare_digest(given.encode(), f"Bearer {token}".encode())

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


def post_json(url: str, body: dict[str, Any] | None, timeout: float = 10,
              token: str | None = None) -> tuple[int, dict[str, Any]]:
    """GET (body is None) or POST a JSON API; never raises for HTTP/network errors."""
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers)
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

    def __init__(self, client: mqtt.Client, source: str, key: bytes) -> None:
        self.client = client
        self.source = source
        self.key = key
        self.log = logging.getLogger(source)

    def emit(self, kind: str, **fields: Any) -> None:
        event = {"ts": time.time(), "source": self.source, "kind": kind, **fields}
        self.log.info("%s %s", kind, {k: v for k, v in fields.items()})
        self.client.publish(f"{EVENTS}/{self.source}", seal_event(self.key, event), qos=0)
