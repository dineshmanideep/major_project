"""Live dashboard: event collector, metrics, experiment runner, web UI and API.

It observes the simulation (instrumentation events plus the raw broker traffic)
and forwards user actions to the controller, device host, attacker and devices.
"""

from __future__ import annotations

import hmac
import json
import random
import threading
import time
from collections import Counter, deque
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from sim.common import (
    CONTROL, EVENTS, PROVISION_DIR, JsonHandler, connect_with_retry, derive_event_key, load_private, load_token,
    load_topology, new_client, open_event, post_json, sign_control, LimitedServer,
)

CONTROLLER_URL = "http://controller:8080"
ATTACKER_URL = "http://attacker:8081"
DEVICEHOST_URL = "http://devicehost:8090"
INDEX = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"

NOISY = {"published", "decrypt_ok", "branch_update_sent"}
CSV_COLUMNS = ["type", "branch", "device", "key_version", "members_before", "members_after",
               "lkh_messages", "private_messages", "lkh_bytes", "unicast_messages", "convergence_ms"]


class Collector:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.next_event_id = 1
        self.run_id = int(time.time())
        self.ready = False
        self.static = set(load_topology()["devices"]) | {"controller", "attacker"}
        self.event_master = (PROVISION_DIR / "events" / "master.key").read_bytes()
        self.host_master = (PROVISION_DIR / "events" / "host.key").read_bytes()
        self.operator = load_private(PROVISION_DIR / "operator.key")
        self.issued = 0
        self.seen_macs: deque = deque(maxlen=20000)
        self.seen_set: set = set()
        self.clear()
        self.client = new_client("dashboard")
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message

    def clear(self) -> None:
        with self.lock:
            self.run_id += 1
            self.devices: dict[str, dict[str, Any]] = {}
            self.rejects: Counter = Counter()
            self.attacks: Counter = Counter()
            self.events: deque = deque(maxlen=600)
            self.rekeys: list[dict[str, Any]] = []
            self.latencies: deque = deque(maxlen=2000)
            self.series: dict[int, dict[str, float]] = {}
            self.wire: deque = deque(maxlen=30)
            self.bootstrap: deque = deque(maxlen=30)
            self.controller_netem = "cleared"
            self.forged_events = 0

    def start(self) -> None:
        connect_with_retry(self.client)
        self.client.loop_start()

    def control(self, target: str, command: dict[str, Any]) -> None:
        with self.lock:
            self.issued = max(self.issued + 1, int(time.time() * 1000))
            message = sign_control(self.operator, target, command, self.issued)
            self.client.publish(f"{CONTROL}/{target}", message, qos=1)

    def _authentic_event(self, source: str, payload: bytes) -> dict[str, Any] | None:
        """Only events carrying the source's own MAC, once, are believed."""
        master = self.event_master if source in self.static else self.host_master
        event = open_event(derive_event_key(master, source), payload)
        if event is None or event.get("source") != source:
            return None
        with self.lock:
            mark = bytes(payload)
            if mark in self.seen_set:
                return None
            if len(self.seen_macs) == self.seen_macs.maxlen:
                self.seen_set.discard(self.seen_macs[0])
            self.seen_macs.append(mark)
            self.seen_set.add(mark)
        return event

    def _on_connect(self, client, userdata, flags, rc, props=None) -> None:  # type: ignore[no-untyped-def]
        client.subscribe("#", 0)
        self.ready = True
        self.control("all", {"cmd": "report"})  # learn the state of already-running parts

    # ------------------------------------------------------------- MQTT input
    def _on_message(self, client, userdata, msg) -> None:  # type: ignore[no-untyped-def]
        topic = msg.topic
        try:
            if topic.startswith(EVENTS + "/"):
                event = self._authentic_event(topic[len(EVENTS) + 1:], msg.payload)
                if event is None:
                    with self.lock:
                        self.forged_events += 1
                else:
                    self._on_event(event)
            elif topic.startswith("_bootstrap/"):
                with self.lock:
                    self.bootstrap.append({"ts": time.time(), "topic": topic, "bytes": len(msg.payload)})
            elif not topic.startswith("_"):
                self._on_wire(topic, msg.payload)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            print(f"ignored malformed message on {topic}: {exc!r}")

    def _on_wire(self, topic: str, payload: bytes) -> None:
        """What the untrusted broker can see for one telemetry packet."""
        try:
            envelope = json.loads(payload)
            row = {"sender": envelope.get("sender_id"), "seq": envelope.get("sequence"),
                   "version": envelope.get("key_version"), "ciphertext": str(envelope.get("ciphertext"))[:44]}
        except (ValueError, AttributeError):
            row = {"sender": None, "seq": None, "version": None, "ciphertext": payload[:32].hex()}
        with self.lock:
            self.wire.append({"ts": time.time(), "topic": topic, "bytes": len(payload), "readers": {}, **row})

    def add_demo(self, item: dict[str, Any]) -> None:
        with self.lock:
            for row in reversed(self.wire):
                if row["topic"] == item.get("topic") and row["seq"] == item.get("seq"):
                    row["readers"][str(item.get("device"))] = str(item.get("plaintext"))[:200]
                    return

    # ----------------------------------------------------------------- events
    def _device(self, device_id: str) -> dict[str, Any]:
        return self.devices.setdefault(device_id, {
            "id": device_id, "branches": {}, "publishes": False, "subscribes": False, "offline": False,
            "onboarded": False, "netem": "cleared", "steps": {}, "counts": Counter(),
            "history": deque(maxlen=60),
        })

    def _on_event(self, event: dict[str, Any]) -> None:
        kind, source, ts = event["kind"], event["source"], event["ts"]
        with self.lock:
            event["id"] = self.next_event_id
            self.next_event_id += 1
            self.events.append(event)
            if source == "controller":
                self._on_controller_event(kind, event)
            elif source == "attacker":
                if kind == "attack":
                    self.attacks[event["attack"]] += 1
            else:
                self._on_device_event(self._device(source), kind, event, ts)

    def _on_controller_event(self, kind: str, event: dict[str, Any]) -> None:
        if kind == "rekey_broadcast":
            keys = ("type", "branch", "device", "key_version", "members_before", "members_after", "members",
                    "lkh_messages", "lkh_bytes", "private_messages", "unicast_messages", "ts")
            self.rekeys.append({**{k: event[k] for k in keys}, "applied": {}, "convergence_ms": None})
            del self.rekeys[:-200]
        elif kind in ("netem_applied", "netem_failed"):
            self.controller_netem = event.get("setting") or "failed: " + str(event.get("error"))
        device_id = event.get("device")
        if device_id in self.devices and kind != "rekey_broadcast":
            dev = self.devices[device_id]
            if kind == "onboarded":
                dev["steps"].setdefault("verified", event["ts"])
            elif kind == "ack_verified":
                dev["steps"].setdefault("acked", event["ts"])
            if kind != "branch_update_sent":
                dev["history"].append(event)

    def _on_device_event(self, dev: dict[str, Any], kind: str, event: dict[str, Any], ts: float) -> None:
        dev["last_seen"] = ts
        dev["counts"][kind] += 1
        steps = dev["steps"]
        if kind == "device_up":
            dev.update(publishes=event["publishes"], subscribes=event["subscribes"],
                       offline=event["offline"], topic=event.get("publish_topic"))
            steps.setdefault("connected", ts)
        elif kind == "restarted":
            dev.update(branches={}, onboarded=False, offline=False)
            steps.clear()
        elif kind == "onboard_requested":
            steps.setdefault("requested", ts)
        elif kind == "onboarded":
            dev["onboarded"] = True
            steps.setdefault("session", ts)
        elif kind in ("credential_installed", "rekey_applied"):
            steps.setdefault("keys", ts)
            dev["branches"][event["branch"]] = {k: event[k] for k in ("key_version", "key_fp", "path")}
            self._record_apply(dev["id"], event)
        elif kind == "went_offline":
            dev["offline"] = True
        elif kind == "back_online":
            dev["offline"] = False
        elif kind in ("netem_applied", "netem_failed"):
            dev["netem"] = event.get("setting") or "failed: " + str(event.get("error"))
        elif kind == "decrypt_ok":
            bucket = self._bucket(ts)
            bucket["ok"] += 1
            if event.get("latency_ms") is not None:
                self.latencies.append(event["latency_ms"])
                bucket["lat_sum"] += event["latency_ms"]
                bucket["lat_n"] += 1
        elif kind == "decrypt_reject":
            self._bucket(ts)["rej"] += 1
            self.rejects[event["reason"]] += 1
            dev["counts"]["reject:" + event["reason"]] += 1
            if dev["counts"]["reject:" + event["reason"]] <= 3:
                dev["history"].append(event)
        if kind not in NOISY and kind != "decrypt_reject":
            dev["history"].append(event)

    def _bucket(self, ts: float) -> dict[str, float]:
        second = int(ts)
        bucket = self.series.setdefault(second, {"ok": 0, "rej": 0, "lat_sum": 0, "lat_n": 0})
        for old in [s for s in self.series if s < second - 180]:
            del self.series[old]
        return bucket

    def _record_apply(self, device: str, event: dict[str, Any]) -> None:
        for rekey in reversed(self.rekeys):
            if rekey["branch"] == event["branch"] and rekey["key_version"] == event["key_version"]:
                if device in rekey["members"] and device not in rekey["applied"]:
                    rekey["applied"][device] = round(max(0.0, event["ts"] - rekey["ts"]) * 1000, 2)
                    if set(rekey["members"]) <= set(rekey["applied"]):
                        rekey["convergence_ms"] = max(rekey["applied"].values())
                return

    # ----------------------------------------------------------------- output
    def snapshot(self, since: int, selected: str | None) -> dict[str, Any]:
        with self.lock:
            lat = sorted(self.latencies)
            totals: Counter = Counter()
            devices = []
            for dev in self.devices.values():
                totals.update(dev["counts"])
                devices.append({**{k: v for k, v in dev.items() if k != "history"}, "counts": dict(dev["counts"])})
            history = list(self.devices[selected]["history"]) if selected in self.devices else []
            now = int(time.time())
            series = []
            for second in range(now - 90, now):
                b = self.series.get(second, {"ok": 0, "rej": 0, "lat_sum": 0, "lat_n": 0})
                series.append({"t": second, "ok": b["ok"], "rej": b["rej"],
                               "lat": round(b["lat_sum"] / b["lat_n"], 2) if b["lat_n"] else None})
            return {
                "run_id": self.run_id,
                "devices": devices,
                "history": history,
                "totals": {k: totals[k] for k in ("published", "decrypt_ok", "decrypt_reject")},
                "reject_reasons": dict(self.rejects),
                "attacks": dict(self.attacks),
                "rekeys": self.rekeys[-60:],
                "series": series,
                "e2e_latency_ms": {
                    "count": len(lat),
                    "p50": lat[len(lat) // 2] if lat else None,
                    "p95": lat[int(len(lat) * 0.95)] if lat else None,
                },
                "wire": list(self.wire)[-12:],
                "bootstrap": list(self.bootstrap)[-12:],
                "controller_netem": self.controller_netem,
                "forged_events": self.forged_events,
                "events": [e for e in self.events if e["id"] > since][-300:],
            }

    def rekey_csv(self) -> str:
        with self.lock:
            lines = [",".join(CSV_COLUMNS)]
            for rekey in self.rekeys:
                lines.append(",".join("" if rekey.get(c) is None else str(rekey.get(c)) for c in CSV_COLUMNS))
        return "\n".join(lines) + "\n"


class Experiment:
    """Batch revocations (optionally re-adding each device) to collect data."""

    def __init__(self, collector: Collector, controller_call: Any) -> None:
        self.controller_call = controller_call
        self.collector = collector
        self.stop = threading.Event()
        self.thread: threading.Thread | None = None
        self.status: dict[str, Any] = {"running": False, "done": 0, "total": 0, "message": "idle"}
        self.lock = threading.Lock()

    def start(self, branch: str, count: int, rejoin: bool) -> dict[str, Any]:
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise ValueError("an experiment is already running")
            if not 1 <= count <= 200:
                raise ValueError("count must be between 1 and 200")
            code, state = self.controller_call("/state")
            if code != 200 or branch not in state.get("branches", {}):
                raise ValueError("unknown branch or controller unavailable")
            self.stop.clear()
            self.status = {"running": True, "done": 0, "total": count, "message": "starting"}
            self.thread = threading.Thread(target=self._run, args=(branch, count, rejoin), daemon=True)
            self.thread.start()
        return self.status

    def cancel(self) -> None:
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=25)

    def _wait_converged(self, branch: str, version: int, timeout: float = 10) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline and not self.stop.is_set():
            with self.collector.lock:
                for rekey in self.collector.rekeys:
                    if rekey["branch"] == branch and rekey["key_version"] == version \
                            and rekey["convergence_ms"] is not None:
                        return True
            time.sleep(0.2)
        return False

    def _run(self, branch: str, count: int, rejoin: bool) -> None:
        rng = random.Random(1)
        message = "finished"
        timeouts = 0
        try:
            for index in range(count):
                if self.stop.is_set():
                    message = "stopped"
                    break
                code, state = self.controller_call("/state")
                if code != 200:
                    message = "controller unavailable"
                    break
                members = state["branches"][branch]["members"]
                with self.collector.lock:
                    online = [m for m in members if m != "gateway" and m in self.collector.devices
                              and not self.collector.devices[m]["offline"]]
                if len(members) <= 2 or not online:
                    message = "stopped: the branch needs at least 3 members (one removable and online)"
                    break
                victim = rng.choice(online)
                code, result = self.controller_call("/revoke", {"branch": branch, "device_id": victim})
                if code != 200:
                    message = "revoke failed: " + str(result.get("error"))
                    break
                timeouts += not self._wait_converged(branch, result["key_version"])
                if rejoin:
                    code, result = self.controller_call("/join", {"branch": branch, "device_id": victim})
                    if code != 200:
                        message = "re-add failed: " + str(result.get("error"))
                        break
                    timeouts += not self._wait_converged(branch, result["key_version"])
                self.status.update(done=index + 1, message=f"revoked {victim}" + (" and re-added it" if rejoin else ""))
            if message == "finished":
                message = f"finished {self.status['done']} of {count}"
        except Exception as exc:  # noqa: BLE001 - report instead of dying silently
            message = f"error: {exc!r}"
        if timeouts:
            message += f" ({timeouts} change(s) did not reach every member within 10 s)"
        self.status.update(running=False, message=message)


class App:
    def __init__(self) -> None:
        self.collector = Collector()
        self.experiment = Experiment(self.collector, self.controller_call)
        self.topology = load_topology()
        self.operator_token = load_token("operator")
        self.control_token = load_token("control")
        self.attacker_token = load_token("attacker")

    def controller_call(self, path: str, body: dict[str, Any] | None = None, timeout: float = 10) -> tuple[int, Any]:
        return post_json(CONTROLLER_URL + path, body, timeout, token=self.control_token)

    def host_call(self, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
        return post_json(DEVICEHOST_URL + path, body, token=self.control_token)

    def attacker_call(self, body: dict[str, Any] | None = None) -> tuple[int, Any]:
        return post_json(ATTACKER_URL + "/", body, token=self.attacker_token)

    # each action returns (http status, body)
    def revoke(self, body: dict[str, Any]) -> tuple[int, Any]:
        return self.controller_call("/revoke", {"branch": body["branch"], "device_id": body["device_id"]})

    def join(self, body: dict[str, Any]) -> tuple[int, Any]:
        device_id, branch = str(body["device_id"]).strip(), body["branch"]
        code, hosted = self.host_call("/")
        if code != 200:
            return code, hosted
        if device_id in self.topology["devices"] or device_id in hosted["devices"]:
            return self.controller_call("/join", {"branch": branch, "device_id": device_id})
        return self.host_call("/devices",
                              {"device_id": device_id, "branch": branch, "role": body.get("role", "subscriber")})

    def device_command(self, body: dict[str, Any]) -> tuple[int, Any]:
        device_id, cmd = body["device_id"], body["cmd"]
        if device_id not in self.collector.devices:
            return 400, {"error": "unknown device"}
        if cmd not in ("offline", "online", "restart", "attack_forge_rekey", "attack_impersonate"):
            return 400, {"error": "unknown command"}
        self.collector.control(device_id, {"cmd": cmd})
        return 200, {"sent": cmd, "device_id": device_id}

    def refresh(self, body: dict[str, Any]) -> tuple[int, Any]:
        return self.controller_call("/refresh", {"branch": body["branch"]})

    def netem(self, body: dict[str, Any]) -> tuple[int, Any]:
        target = body["target"]
        if target not in ("all", "controller") and target not in self.collector.devices:
            return 400, {"error": "unknown target"}
        delay, loss = int(body.get("delay_ms", 0)), int(body.get("loss_pct", 0))
        if not (0 <= delay <= 2000 and 0 <= loss <= 30):
            return 400, {"error": "delay must be 0-2000 ms and loss 0-30 %"}
        self.collector.control(target, {"cmd": "netem", "delay_ms": delay, "loss_pct": loss})
        return 200, {"target": target, "delay_ms": delay, "loss_pct": loss}

    def reset(self) -> tuple[int, Any]:
        self.experiment.cancel()
        for call in (lambda: self.host_call("/reset", {}), lambda: self.controller_call("/reset", {}),
                     lambda: self.attacker_call({"attack": "reset"})):
            code, out = call()
            if code != 200:
                return code, out
        self.collector.clear()
        self.experiment.status = {"running": False, "done": 0, "total": 0, "message": "idle"}
        self.collector.control("all", {"cmd": "reset"})
        return 200, {"reset": True}


LOGIN_PAGE = b"""<!doctype html><meta charset="utf-8"><title>MP-1 login</title><link rel="icon" href="data:,">
<body style="font:15px system-ui,sans-serif;max-width:520px;margin:60px auto;padding:0 16px">
<h2>Operator login</h2><p>Get your token with:</p>
<pre>docker compose exec dashboard python -m sim.token</pre>
<p>Open the printed link, or paste the token:</p>
<form method="get" action="/"><input name="token" type="password" size="52" autofocus> <button>Log in</button></form>"""


def make_handler(app: App):  # type: ignore[no-untyped-def]
    collector = app.collector

    class Handler(JsonHandler):
        def logged_in(self) -> bool:
            if self.has_token(app.operator_token):
                return True
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("mp1")
            return bool(cookie) and hmac.compare_digest(cookie.value.encode(), app.operator_token.encode())

        def tried_login(self) -> bool:
            return "Authorization" in self.headers or "mp1=" in self.headers.get("Cookie", "")

        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            query = parse_qs(url.query)
            try:
                if url.path == "/api/health":
                    return self.send_json(200 if collector.ready else 503, {"ready": collector.ready})
                if url.path in ("/", "/index.html"):
                    given = query.get("token", [""])[0]
                    if given and hmac.compare_digest(given.encode(), app.operator_token.encode()):
                        # remember the login and drop the token from the address bar
                        return self.send_raw(303, b"", "text/plain", {
                            "Location": "/", "Set-Cookie": f"mp1={given}; HttpOnly; SameSite=Strict; Path=/"})
                    if self.logged_in():
                        return self.send_raw(200, INDEX.read_bytes(), "text/html; charset=utf-8")
                    return self.refuse(bool(given) or self.tried_login(), 401, LOGIN_PAGE, "text/html; charset=utf-8")
                if not self.logged_in():
                    return self.refuse(self.tried_login())
                if url.path == "/api/state":
                    snapshot = collector.snapshot(int(query.get("since", ["0"])[0]), query.get("device", [None])[0])
                    snapshot["experiment"] = app.experiment.status
                    self.send_json(200, snapshot)
                elif url.path == "/api/controller":
                    self.send_json(*app.controller_call("/state"))
                elif url.path == "/api/op":
                    args = urlencode({k: v[0] for k, v in query.items()})
                    self.send_json(*app.controller_call(f"/op?{args}"))
                elif url.path == "/api/scaling":
                    self.send_json(*app.controller_call("/scaling", None, timeout=60))
                elif url.path == "/api/attacker":
                    self.send_json(*app.attacker_call())
                elif url.path == "/api/rekeys.csv":
                    self.send_raw(200, collector.rekey_csv().encode(), "text/csv",
                                  {"Content-Disposition": "attachment; filename=rekeys.csv"})
                else:
                    self.send_json(404, {"error": "not found"})
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            try:
                body = self.read_json()
                path = urlparse(self.path).path
                if path != "/api/demo" and not self.logged_in():
                    return self.refuse(self.tried_login())
                if path == "/api/revoke":
                    self.send_json(*app.revoke(body))
                elif path == "/api/refresh":
                    self.send_json(*app.refresh(body))
                elif path == "/api/join":
                    self.send_json(*app.join(body))
                elif path == "/api/attack":
                    self.send_json(*app.attacker_call(body))
                elif path == "/api/device":
                    self.send_json(*app.device_command(body))
                elif path == "/api/netem":
                    self.send_json(*app.netem(body))
                elif path == "/api/reset":
                    self.send_json(*app.reset())
                elif path == "/api/experiment":
                    self.send_json(200, app.experiment.start(
                        body["branch"], int(body.get("count", 5)), bool(body.get("rejoin", True))))
                elif path == "/api/experiment/stop":
                    app.experiment.stop.set()
                    self.send_json(200, {"stopping": True})
                elif path == "/api/demo":
                    collector.add_demo(body)
                    self.send_json(200, {})
                else:
                    self.send_json(404, {"error": "not found"})
            except (ValueError, KeyError, TypeError) as exc:
                self.send_json(400, {"error": f"bad request: {exc}"})

    return Handler


def main() -> None:
    app = App()
    app.collector.start()
    print(f"dashboard login: http://localhost:8000/?token={app.operator_token}", flush=True)
    LimitedServer(("0.0.0.0", 8000), make_handler(app), rate=50, burst=300).serve_forever()


if __name__ == "__main__":
    main()
