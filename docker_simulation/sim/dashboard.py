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
        self.broker: dict[str, str] = {}                     # latest $SYS statistics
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
        client.subscribe([("#", 0), ("$SYS/#", 0)])
        self.ready = True
        self.control("all", {"cmd": "report"})  # learn the state of already-running parts

    # ------------------------------------------------------------- MQTT input
    def _on_message(self, client, userdata, msg) -> None:  # type: ignore[no-untyped-def]
        topic = msg.topic
        try:
            if topic.startswith("$SYS/"):
                with self.lock:
                    self.broker[topic[5:]] = msg.payload.decode("utf-8", errors="replace")[:80]
            elif topic.startswith(EVENTS + "/"):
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


BROKER_CONFIG = Path("/config/mosquitto.conf")
BROKER_SETTINGS = ("max_packet_size", "message_size_limit", "max_connections", "max_inflight_messages",
                   "max_queued_messages", "max_queued_bytes")
FLOOD_TEST_TIMEOUT_S = 30


def broker_settings(path: Path = BROKER_CONFIG) -> dict[str, int]:
    """The limits the broker was started with, read from the same configuration file."""
    found = {}
    if path.exists():
        for line in path.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-2] in BROKER_SETTINGS and not parts[0].startswith("#"):
                found[parts[-2]] = int(parts[-1])
    return found


class LimitMonitor:
    """One sample per second of what the limits dropped, plus timed tests during a flood."""

    def __init__(self, app: "App") -> None:
        self.app = app
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.clear()

    def clear(self) -> None:
        with self.lock:
            self.history: deque = deque(maxlen=90)
            self.tests: list[dict[str, Any]] = []
            self.running: str | None = None
            self._last: dict[str, float] | None = None

    @staticmethod
    def totals(controller: dict[str, Any], broker: dict[str, str]) -> dict[str, float]:
        counters = controller["messages"]["counters"].values()
        out = {name: sum(c[name] for c in counters) for name in ("received", "too_large", "total_rate", "device_rate")}
        api = (controller.get("api") or {}).get("counters", {})
        out["api_refused"] = api.get("too_many_requests", 0) + api.get("bad_logins_blocked", 0)
        out["broker_received"] = float(broker.get("broker/messages/received", 0))
        out["broker_dropped"] = float(broker.get("broker/publish/messages/dropped", 0))
        return out

    def sample(self) -> None:
        code, controller = self.app.controller_call("/limits", timeout=3)
        if code != 200:
            return
        with self.app.collector.lock:
            broker = dict(self.app.collector.broker)
        now, current = time.time(), self.totals(controller, broker)
        with self.lock:
            if self._last is not None:                       # counters restart from zero after a reset
                self.history.append({"t": int(now), **{k: max(0, v - self._last[k]) for k, v in current.items()}})
            self._last = current

    def run(self) -> None:
        while True:
            try:
                self.sample()
            except Exception as exc:  # noqa: BLE001 - keep sampling
                print(f"limit sample failed: {exc!r}")
            time.sleep(1)

    def received(self, message: str) -> int:
        code, out = self.app.controller_call("/limits")
        if code != 200:
            raise ValueError("controller unavailable")
        return out["messages"]["counters"][message]["received"]

    # ---------------------------------------------------- "do members still get keys?"
    def start_test(self, body: dict[str, Any]) -> dict[str, Any]:
        action, count = body.get("action"), body.get("count", 0)
        message = body.get("message", "onboarding-hello")
        if action not in ("refresh", "restart"):
            raise ValueError("action must be refresh or restart")
        if not isinstance(count, int) or not 0 <= count <= 50_000:
            raise ValueError("flood size must be from 0 to 50000")
        code, state = self.app.controller_call("/state")
        if code != 200:
            raise ValueError("controller unavailable")
        if action == "refresh":
            target = body.get("branch")
            if target not in state["branches"]:
                raise ValueError("unknown branch")
        else:
            target = body.get("device")
            with self.app.collector.lock:
                known = target in self.app.collector.devices
            if not known or not any(target in b["members"] for b in state["branches"].values()):
                raise ValueError("choose a device that is currently a member")
        with self.lock:
            if self.running:
                raise ValueError("a test is already running")
            self.running = f"{action} {target}"
        code, limits = self.app.controller_call("/limits")
        row = {"ts": time.time(), "action": action, "target": target, "flood": count,
               "message": message if count else None,
               "limits": "on" if code == 200 and limits["messages"]["enabled"] else "off", "ms": None, "note": "running",
               "arrived": None, "flood_active": None}
        with self.lock:
            self.tests = (self.tests + [row])[-12:]
        self.thread = threading.Thread(target=self._test, args=(row, action, target, count, message), daemon=True)
        self.thread.start()
        return {"started": True}

    def _test(self, row: dict[str, Any], action: str, target: str, count: int, message: str) -> None:
        note, elapsed, arrived, active = "failed", None, None, None
        try:
            if count:
                # forge messages in the name of the device under test: the worst case for it
                victim = target if action == "restart" else "gateway"
                before = self.received(message)
                code, out = self.app.attacker_call(
                    {"attack": "flood", "count": count, "message": message, "device": victim})
                if code != 200:
                    raise ValueError(out.get("error", "attacker unavailable"))
                # measure only once the flood is really reaching the controller
                deadline = time.time() + 15
                while self.received(message) - before < min(200, count):
                    if time.time() > deadline:
                        raise ValueError("the flood did not reach the controller")
                    time.sleep(0.05)
                before = self.received(message)
            started = time.time()
            if action == "refresh":
                code, out = self.app.controller_call("/refresh", {"branch": target}, timeout=30)
                if code != 200:
                    raise ValueError(out.get("error", "refresh refused"))
                done = lambda: next((r["convergence_ms"] for r in self.app.collector.rekeys
                                     if r["branch"] == target and r["key_version"] == out["key_version"]), None)
            else:
                self.app.collector.control(target, {"cmd": "restart"})

                def done() -> float | None:
                    steps = self.app.collector.devices[target]["steps"]
                    return round((steps["keys"] - started) * 1000, 2) if steps.get("keys", 0) > started else None
            while time.time() - started < FLOOD_TEST_TIMEOUT_S:
                with self.app.collector.lock:
                    elapsed = done()
                if elapsed is not None:
                    break
                time.sleep(0.1)
            note = "done" if elapsed is not None else f"not finished within {FLOOD_TEST_TIMEOUT_S} s"
            if count:
                code, out = self.app.attacker_call()
                active = code == 200 and out.get("running") == "flood"
                arrived = self.received(message) - before
        except Exception as exc:  # noqa: BLE001 - report instead of dying silently
            note = f"failed: {exc}"
        with self.lock:
            row.update(ms=elapsed, note=note, arrived=arrived, flood_active=active)
            self.running = None

    def state(self) -> dict[str, Any]:
        with self.lock:
            return {"history": list(self.history), "tests": [dict(t) for t in self.tests], "running": self.running}


class App:
    def __init__(self) -> None:
        self.collector = Collector()
        self.experiment = Experiment(self.collector, self.controller_call)
        self.topology = load_topology()
        self.operator_token = load_token("operator")
        self.control_token = load_token("control")
        self.attacker_token = load_token("attacker")
        self.server: LimitedServer | None = None
        self.monitor = LimitMonitor(self)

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
        if cmd not in ("offline", "online", "restart", "attack_forge_rekey", "attack_impersonate", "spam"):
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

    # --------------------------------------------------------------- rate limits
    def limits(self) -> tuple[int, Any]:
        code, controller = self.controller_call("/limits")
        attacker_code, attacker = self.attacker_call()
        with self.collector.lock:
            statistics = dict(self.collector.broker)
        return 200, {
            "controller": controller if code == 200 else None,
            "dashboard": self.server.limits.state() if self.server else None,
            "attacker": {k: attacker[k] for k in ("results", "running")} if attacker_code == 200 else None,
            "broker": {"settings": broker_settings(), "statistics": statistics},
            **self.monitor.state(),
        }

    def set_limits(self, body: dict[str, Any]) -> tuple[int, Any]:
        target = body.pop("target", None)
        if target == "controller":
            return self.controller_call("/limits", body)
        if target != "dashboard" or self.server is None:
            raise ValueError("target must be controller or dashboard")
        if body.get("restore"):
            self.server.limits.restore()
        if "api" in body:
            self.server.limits.update(body["api"])
        if body.get("reset_counters"):
            self.server.limits.reset_counters()
        return 200, self.server.limits.state()

    def reset(self) -> tuple[int, Any]:
        self.experiment.cancel()
        for call in (lambda: self.host_call("/reset", {}), lambda: self.controller_call("/reset", {}),
                     lambda: self.attacker_call({"attack": "reset"})):
            code, out = call()
            if code != 200:
                return code, out
        self.set_limits({"target": "dashboard", "restore": True, "reset_counters": True})
        if self.monitor.thread:
            self.monitor.thread.join(timeout=FLOOD_TEST_TIMEOUT_S + 5)
        self.monitor.clear()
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

        def unlimited(self) -> bool:
            return self.path.startswith("/api/limits") and self.logged_in()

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
                elif url.path == "/api/limits":
                    self.send_json(*app.limits())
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
                elif path == "/api/limits":
                    self.send_json(*app.set_limits(body))
                elif path == "/api/limits/test":
                    self.send_json(200, app.monitor.start_test(body))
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
    threading.Thread(target=app.monitor.run, daemon=True).start()
    print(f"dashboard login: http://localhost:8000/?token={app.operator_token}", flush=True)
    app.server = LimitedServer(("0.0.0.0", 8000), make_handler(app), rate=50, burst=300,
                               floor_rate=10, floor_burst=40)
    app.server.serve_forever()


if __name__ == "__main__":
    main()
