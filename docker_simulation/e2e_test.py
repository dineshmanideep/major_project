#!/usr/bin/env python3
"""End-to-end check of a freshly started default (factory) simulation.

  docker compose up -d --build && python3 e2e_test.py

Drives every dashboard feature through the HTTP API and asserts the effect.
It resets the simulation at the start and at the end.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DASH = "http://localhost:8000"
MOTOR, OVEN = "factory/line3/motor", "factory/line3/oven"
FACTORY = {"motor-01", "oven-01", "gateway", "dashboard", "vendor"}
failures: list[str] = []
SIM_DIR = Path(__file__).resolve().parent


def operator_token() -> str:
    """MP1_TOKEN, or read it from the running dashboard container."""
    if os.environ.get("MP1_TOKEN"):
        return os.environ["MP1_TOKEN"]
    done = subprocess.run(["docker", "compose", "exec", "-T", "dashboard", "python", "-m", "sim.token", "--raw"],
                          cwd=SIM_DIR, capture_output=True, text=True)
    if done.returncode:
        sys.exit("cannot read the operator token: is the simulation running?\n" + done.stderr)
    return done.stdout.strip()


TOKEN = ""


def inside(service: str, code: str) -> str:
    """Run Python inside one of the containers (the attacker's point of view)."""
    done = subprocess.run(["docker", "compose", "exec", "-T", service, "python", "-c", code],
                          cwd=SIM_DIR, capture_output=True, text=True, timeout=60)
    return done.stdout.strip() or done.stderr.strip()[-300:]


def call(path: str, body: dict | None = None, token: str | None = None):
    global TOKEN
    TOKEN = TOKEN or operator_token()
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(DASH + path, data, {
        "Content-Type": "application/json", "Authorization": f"Bearer {TOKEN if token is None else token}"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw, code = response.read(), response.status
    except urllib.error.HTTPError as exc:
        raw, code = exc.read(), exc.code
    return code, raw.decode() if path.endswith((".csv", "/")) else json.loads(raw)


def state(device: str | None = None):
    return call("/api/state" + (f"?device={device}" if device else ""))[1]


def ctrl():
    return call("/api/controller")[1]["branches"]


def devs():
    return {d["id"]: d for d in state()["devices"]}


def count(device: str, key: str) -> int:
    return devs().get(device, {}).get("counts", {}).get(key, 0)


def wait(condition, seconds: float = 25) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if condition():
                return True
        except (KeyError, TypeError, StopIteration, OSError):
            pass
        time.sleep(0.4)
    return False


def check(name: str, ok: bool, detail: object = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {detail}"))
    if not ok:
        failures.append(name)


def in_sync(device: str, branch: str) -> bool:
    held, live = devs()[device]["branches"][branch], ctrl()[branch]
    leaf = next(n for n in live["tree"] if n["member"] == device)
    fps = {str(n["id"]): n["fp"] for n in live["tree"]}
    return (held["key_version"] == live["key_version"] and str(leaf["id"]) in held["path"]
            and all(fps[node] == fp for node, fp in held["path"].items()))


def converged(branch: str, version: int) -> bool:
    return any(r["branch"] == branch and r["key_version"] == version and r["convergence_ms"] is not None
               for r in state()["rekeys"])


def progresses(device: str, key: str = "decrypt_ok", by: int = 2, seconds: float = 20) -> bool:
    start = count(device, key)
    return wait(lambda: count(device, key) >= start + by, seconds)


def reset() -> bool:
    # right after `up -d` some services may still be starting
    return wait(lambda: call("/api/reset", {})[0] == 200, 60) and wait(lambda: set(devs()) == FACTORY and all(
        in_sync(d, b) for b, i in ctrl().items() for d in i["members"]), 40)


def main() -> None:
    check("page is served after login", "id=\"branchCards\"" in call("/")[1])
    check("reset gives a clean, fully onboarded system", reset(), state())

    check("all onboarding steps recorded", wait(lambda: all(
        {"connected", "requested", "verified", "session", "keys", "acked"} <= set(d["steps"]) for d in devs().values())),
        {k: sorted(v["steps"]) for k, v in devs().items()})
    check("subscribers decrypt", progresses("gateway") and progresses("dashboard") and progresses("vendor"))
    check("no rejects in steady state", state()["totals"]["decrypt_reject"] == 0, state()["reject_reasons"])
    check("broker view shows ciphertext with demo plaintext", wait(lambda: any(
        w["readers"] and '"v"' not in w["ciphertext"] for w in state()["wire"])))
    check("key traffic listed", len(state()["bootstrap"]) > 0)
    check("tree structure has fingerprints only", all(set(n) == {"id", "parent", "left", "right", "member", "fp"}
          and len(n["fp"]) == 8 for i in ctrl().values() for n in i["tree"]))

    # ---- revoke
    oven_fp = ctrl()[OVEN]["key_fp"]
    code, out = call("/api/revoke", {"branch": MOTOR, "device_id": "vendor"})
    check("revoke accepted with 1 ciphertext", code == 200 and out["lkh_messages"] == 1, out)
    check("remaining members converge", wait(lambda: converged(MOTOR, 2)), state()["rekeys"])
    check("members in sync", wait(lambda: in_sync("gateway", MOTOR) and in_sync("motor-01", MOTOR)))
    check("oven branch untouched", ctrl()[OVEN]["key_fp"] == oven_fp)
    check("revoked device stays old", devs()["vendor"]["branches"][MOTOR]["key_version"] == 1)
    before_ok = count("vendor", "decrypt_ok")
    check("revoked device rejects new traffic", progresses("vendor", "decrypt_reject", 3))
    check("revoked device decrypts nothing more", count("vendor", "decrypt_ok") <= before_ok + 1)
    check("controller denies its resync", wait(lambda: any(e["kind"] == "resync_denied" for e in state("vendor")["history"])))
    op = call(f"/api/op?branch={MOTOR}&version=2")[1]
    check("operation detail available", op["type"] == "revoke" and op["changed"] and op["before"] and op["wraps"], op)
    code, _ = call("/api/revoke", {"branch": MOTOR, "device_id": "gateway"})
    check("cannot shrink a tree below 2", code == 400)

    # ---- re-add the revoked device (reuses the empty leaf)
    nodes_before = len(ctrl()[MOTOR]["tree"])
    code, out = call("/api/join", {"branch": MOTOR, "device_id": "vendor"})
    check("re-add vendor", code == 200 and out["key_version"] == 3, out)
    check("empty leaf reused", len(ctrl()[MOTOR]["tree"]) == nodes_before)
    check("everyone converges after re-add", wait(lambda: converged(MOTOR, 3) and all(
        in_sync(d, MOTOR) for d in ("vendor", "gateway", "motor-01"))), state()["rekeys"])
    check("vendor decrypts again", progresses("vendor"))

    # ---- brand-new devices (split a leaf), all roles
    code, out = call("/api/join", {"branch": MOTOR, "device_id": "historian", "role": "subscriber"})
    check("add new subscriber (leaf split)", code == 200 and out["displaced"], out)
    members = ["vendor", "gateway", "motor-01", "historian"]
    check("all in sync after split", wait(lambda: converged(MOTOR, out["key_version"])
          and all(in_sync(d, MOTOR) for d in members)), {"rekeys": state()["rekeys"][-1:]})
    check("new device decrypts", progresses("historian"))
    check("new device never rejected", count("historian", "decrypt_reject") == 0, devs()["historian"]["counts"])
    code, out = call("/api/join", {"branch": MOTOR, "device_id": "sensor-x", "role": "publisher"})
    check("add new publisher", code == 200, out)
    check("new publisher in sync and publishing", wait(lambda: in_sync("sensor-x", MOTOR)) and progresses("sensor-x", "published"))
    check("others accept the new publisher", wait(lambda: any(
        "sensor-x" in w["topic"] and w["readers"] for w in state()["wire"])))
    code, out = call("/api/join", {"branch": OVEN, "device_id": "both-1", "role": "both"})
    check("add publisher+subscriber to oven", code == 200 and wait(lambda: in_sync("both-1", OVEN))
          and progresses("both-1"), out)
    code, out = call("/api/join", {"branch": OVEN, "device_id": "historian"})
    check("add running added device to second branch", code == 200 and wait(
        lambda: in_sync("historian", OVEN) and in_sync("historian", MOTOR)), out)
    code, out = call("/api/join", {"branch": OVEN, "device_id": "vendor"})
    check("add static device to a new branch", code == 200 and wait(lambda: in_sync("vendor", OVEN)), out)
    for bad, why in [({"branch": MOTOR, "device_id": "gateway"}, "duplicate member"),
                     ({"branch": MOTOR, "device_id": "../x"}, "bad name"),
                     ({"branch": MOTOR, "device_id": "controller"}, "reserved name"),
                     ({"branch": "nope", "device_id": "z1"}, "unknown branch"),
                     ({"branch": MOTOR, "device_id": "z2", "role": "admin"}, "bad role")]:
        code, out = call("/api/join", bad)
        check(f"join rejects {why}", code == 400, out)
    code, out = call("/api/revoke", {"branch": MOTOR, "device_id": "historian"})
    check("revoke an added device", code == 200 and wait(lambda: converged(MOTOR, out["key_version"])), out)

    # ---- offline then resync
    call("/api/device", {"device_id": "motor-01", "cmd": "offline"})
    check("device goes offline", wait(lambda: devs()["motor-01"]["offline"]))
    published = count("motor-01", "published")
    time.sleep(4.5)
    check("offline device stops publishing", count("motor-01", "published") <= published + 1)
    code, out = call("/api/revoke", {"branch": MOTOR, "device_id": "sensor-x"})
    version = out["key_version"]
    time.sleep(2)
    check("offline member blocks convergence", not converged(MOTOR, version))
    call("/api/device", {"device_id": "motor-01", "cmd": "online"})
    check("back online: resync brings it current", wait(lambda: in_sync("motor-01", MOTOR) and converged(MOTOR, version)),
          devs()["motor-01"])
    check("it publishes again", progresses("motor-01", "published"))

    # ---- restart
    call("/api/device", {"device_id": "dashboard", "cmd": "restart"})
    check("restart re-onboards", wait(lambda: any(e["kind"] == "restarted" for e in state("dashboard")["history"])
          and in_sync("dashboard", OVEN)))
    check("restarted device decrypts", progresses("dashboard"))
    call("/api/device", {"device_id": "gateway", "cmd": "restart"})
    check("restarted multi-branch device recovers", wait(lambda: in_sync("gateway", OVEN) and in_sync("gateway", MOTOR)))

    # ---- attacks
    time.sleep(3)
    for kind, reason in [("replay", ("replay", "stale_version")), ("tamper", ("bad_signature", "stale_version")),
                         ("redirect", ("wrong_topic", "stale_version")), ("forge", ("bad_signature", "stale_version"))]:
        before = state()["reject_reasons"]
        code, out = call("/api/attack", {"attack": kind, "topic": f"{OVEN}/temp"})
        check(f"attack {kind} is rejected", code == 200 and wait(lambda: any(
            state()["reject_reasons"].get(r, 0) > before.get(r, 0) for r in reason), 8), (out, state()["reject_reasons"]))
    check("attack counters", sum(state()["attacks"].values()) == 4, state()["attacks"])

    # ---- insider attacks by legitimate members
    roots = {b: i["key_fp"] for b, i in ctrl().items()}
    before_bad = count("motor-01", "rekey_bad_signature")
    call("/api/device", {"device_id": "vendor", "cmd": "attack_forge_rekey"})
    check("insider forged rekey is rejected", wait(lambda: count("motor-01", "rekey_bad_signature") > before_bad
          and count("gateway", "rekey_bad_signature") > 0), devs()["motor-01"]["counts"])
    time.sleep(1)
    check("members keep the controller's key", all(in_sync(d, b) for b, i in ctrl().items() for d in i["members"]
          if d in devs()) and {b: i["key_fp"] for b, i in ctrl().items()} == roots)
    before = state()["reject_reasons"].get("bad_signature", 0)
    call("/api/device", {"device_id": "vendor", "cmd": "attack_impersonate"})
    check("insider impersonation is rejected", wait(lambda: state()["reject_reasons"].get("bad_signature", 0) > before, 8),
          (state()["reject_reasons"], state("vendor")["history"][-3:]))

    # ---- refresh heals a leaked key
    old_version, old_fp = ctrl()[OVEN]["key_version"], ctrl()[OVEN]["key_fp"]
    code, out = call("/api/refresh", {"branch": OVEN})
    check("refresh: private messages only", code == 200 and out["lkh_messages"] == 0 and out["lkh_bytes"] == 0
          and out["private_messages"] == out["members_after"], out)
    check("refresh reaches every member", wait(lambda: converged(OVEN, old_version + 1) and all(
          in_sync(d, OVEN) for d in ctrl()[OVEN]["members"])) and ctrl()[OVEN]["key_fp"] != old_fp,
          state()["rekeys"][-1:])
    check("traffic continues after refresh", progresses("gateway"))
    check("refresh of unknown branch refused", call("/api/refresh", {"branch": "nope"})[0] == 400)

    # ---- network emulation
    call("/api/netem", {"target": "oven-01", "delay_ms": 300, "loss_pct": 0})
    check("netem applied", wait(lambda: devs()["oven-01"]["netem"].startswith("delay 300")), devs()["oven-01"]["netem"])
    check("delay visible in latency", wait(lambda: any((p["lat"] or 0) > 80 for p in state()["series"]), 15),
          state()["series"][-8:])
    call("/api/netem", {"target": "oven-01", "delay_ms": 0, "loss_pct": 0})
    check("netem cleared", wait(lambda: devs()["oven-01"]["netem"] == "cleared"))
    call("/api/netem", {"target": "controller", "delay_ms": 150, "loss_pct": 0})
    check("controller netem", wait(lambda: state()["controller_netem"].startswith("delay 150")), state()["controller_netem"])
    code, out = call("/api/revoke", {"branch": OVEN, "device_id": "vendor"})
    rekey = lambda: next(r for r in state()["rekeys"] if r["branch"] == OVEN and r["key_version"] == out["key_version"])
    check("slow controller slows convergence", wait(lambda: (rekey()["convergence_ms"] or 0) > 100), rekey())
    check("netem validation", call("/api/netem", {"target": "controller", "delay_ms": 99999})[0] == 400)
    call("/api/netem", {"target": "controller", "delay_ms": 0, "loss_pct": 0})

    # ---- experiment, scaling, CSV
    code, out = call("/api/experiment", {"branch": MOTOR, "count": 4, "rejoin": True})
    check("experiment starts", code == 200, out)
    check("experiment finishes cleanly", wait(lambda: not state()["experiment"]["running"], 90)
          and state()["experiment"]["done"] == 4 and "did not" not in state()["experiment"]["message"], state()["experiment"])
    csv = call("/api/rekeys.csv")[1].strip().splitlines()
    check("CSV has all changes", csv[0].startswith("type,branch,device") and len(csv) - 1 >= 14, len(csv))
    code, rows = call("/api/scaling")
    check("rekey packages carry an ML-DSA signature", rows[0]["revoke_bytes"] > 3200, rows[0])
    check("scaling curve", code == 200 and rows[-1]["n"] == 1024 and rows[-1]["lkh_revoke"] <= 19
          and rows[-1]["unicast_revoke"] == 1023, rows)

    check("no internal errors", not [e for e in state()["events"] if e["kind"] in
          ("device_error", "controller_error", "netem_failed", "onboard_failed")],
          [e for e in state()["events"] if "error" in e["kind"] or "failed" in e["kind"]])

    # ---- controller and management security, attacked from inside the network
    check("dashboard refuses requests without a token", call("/api/state", token="")[0] == 401
          and call("/api/revoke", {"branch": MOTOR, "device_id": "gateway"}, token="wrong")[0] == 401)
    shell = lambda command: subprocess.run(["docker", "compose", "exec", "-T", "dev-vendor", "sh", "-c", command],
                                           cwd=SIM_DIR, capture_output=True, text=True, timeout=60)
    files = sorted(shell("cd /provision && find . -type f").stdout.replace("./", "").split())
    check("a device sees only its own secrets", files == sorted(
          ["controller.pub", "operator.pub", "devices/vendor.key", "devices/vendor.pub", "events/vendor.key"]), files)
    write = shell("echo x > /provision/devices/vendor.key")
    check("a device cannot modify its key volume", write.returncode != 0, write.stderr)
    # any machine on the simulation network without the operator or API tokens
    probe = inside("attacker", """
import json, urllib.request, urllib.error
def status(url, body=None):
    try:
        data = None if body is None else json.dumps(body).encode()
        return urllib.request.urlopen(urllib.request.Request(url, data, {'Content-Type': 'application/json'}), timeout=10).status
    except urllib.error.HTTPError as e:
        return e.code
print(json.dumps({
  'revoke': status('http://controller:8080/revoke', {'branch': 'factory/line3/oven', 'device_id': 'dashboard'}),
  'state': status('http://controller:8080/state'),
  'host': status('http://devicehost:8090/devices', {'device_id': 'x', 'branch': 'factory/line3/oven', 'role': 'both'}),
  'attacker': status('http://attacker:8081/', {'attack': 'reset'}),
  'dash': status('http://dashboard:8000/api/revoke', {'branch': 'factory/line3/oven', 'device_id': 'dashboard'})}))
""")
    try:
        seen = json.loads(probe)
    except ValueError:
        seen = {}
    check("no management API works without its token", len(seen) == 5 and all(v == 401 for v in seen.values()), probe)
    check("membership unchanged by the attempts", "dashboard" in ctrl()[OVEN]["members"])
    before = count("gateway", "control_rejected")
    code, _ = call("/api/attack", {"attack": "fake_command"})
    check("fake command is ignored", code == 200 and wait(lambda: count("gateway", "control_rejected") > before)
          and not devs()["gateway"]["offline"], devs()["gateway"])
    before = state()["forged_events"]
    call("/api/attack", {"attack": "fake_event"})
    check("fake dashboard event is dropped", wait(lambda: state()["forged_events"] > before)
          and not devs()["gateway"]["offline"])
    topic = "_bootstrap/oven-01/onboarding-hello"
    rejected = len([e for e in state()["events"] if e["kind"] == "onboard_rejected"])
    inside("attacker", f"""
import paho.mqtt.publish as p
p.multiple([('{topic}', '{{"v":2,"device_id":"oven-01"}}', 1, False)] * 200, hostname='mosquitto')
""")
    check("unsigned hello flood is refused", wait(lambda: len([e for e in state()["events"]
          if e["kind"] == "onboard_rejected"]) > rejected))
    call("/api/device", {"device_id": "oven-01", "cmd": "restart"})
    check("device still onboards after the flood", wait(lambda: in_sync("oven-01", OVEN)) and progresses("oven-01", "published"))

    # ---- rate limits and API limits
    limited = lambda: sum(call("/api/controller")[1].get("dropped", {}).values())
    before = limited()
    inside("attacker", """
import paho.mqtt.publish as p
hello = ('_bootstrap/gateway/onboarding-hello', '{"issued":9999999999999,"signature":"AAAA"}', 0, False)
p.multiple([hello] * 5000 + [('_bootstrap/gateway/resync-request', 'x' * 50000, 0, False)], hostname='mosquitto')
""")
    check("controller drops a message flood", wait(lambda: limited() > before + 1000), call("/api/controller")[1]["dropped"])
    code, out = call("/api/refresh", {"branch": MOTOR})
    check("key changes still work right after the flood", code == 200
          and wait(lambda: converged(MOTOR, out["key_version"])), out)
    guesses = inside("attacker", """
import urllib.request, urllib.error
def status(token):
    try:
        return urllib.request.urlopen(urllib.request.Request('http://controller:8080/state',
               headers={'Authorization': 'Bearer ' + token}), timeout=10).status
    except urllib.error.HTTPError as e:
        return e.code
codes = [status('guess%d' % i) for i in range(30)]
print(codes.count(401), codes.count(429))
""").split()
    check("repeated wrong tokens are slowed down", len(guesses) == 2 and int(guesses[0]) <= 11 and int(guesses[1]) >= 19, guesses)
    check("the real operator is not locked out", call("/api/controller")[0] == 200)
    burst = [call("/api/health")[0] for _ in range(5)] + [call("/api/state")[0] for _ in range(450)]
    check("request bursts get 429", 429 in burst, sorted(set(burst)))
    check("service resumes after a short wait", wait(lambda: call("/api/state")[0] == 200, 20))

    # ---- adjustable limits, floods from the page, broker limits
    limit = lambda: call("/api/limits")[1]
    kind = lambda name: limit()["controller"]["messages"]["counters"][name]
    def attack(name, **options):
        before = len(limit()["attacker"]["results"])
        code, out = call("/api/attack", {"attack": name, **options})
        if code != 200:
            return str(out)
        wait(lambda: not limit()["attacker"]["running"] and len(limit()["attacker"]["results"]) > before
             or limit()["attacker"]["results"][-1:] and limit()["attacker"]["results"][-1]["attack"] == name, 90)
        return limit()["attacker"]["results"][-1]["result"]
    call("/api/limits", {"target": "controller", "restore": True, "reset_counters": True})
    time.sleep(5)
    check("limits page data is complete", all(limit()[k] for k in ("controller", "dashboard", "attacker", "broker")))
    check("broker statistics and settings are shown", wait(
        lambda: "broker/clients/connected" in limit()["broker"]["statistics"])
        and limit()["broker"]["settings"].get("message_size_limit") == 524288, limit()["broker"])
    text = attack("flood", message="onboarding-hello", count=5000, device="gateway")
    check("flood from the page is capped", wait(lambda: kind("onboarding-hello")["total_rate"] > 1000), (text, kind("onboarding-hello")))
    check("traffic history records the drops", wait(lambda: any(p["total_rate"] > 0 for p in limit()["history"])))
    code, _ = call("/api/limits", {"target": "controller", "messages": {"enabled": False}, })
    call("/api/limits", {"target": "controller", "reset_counters": True})
    attack("flood", message="onboarding-hello", count=3000, device="gateway")
    check("with limits off nothing is dropped", code == 200
          and wait(lambda: kind("onboarding-hello")["received"] >= 2500) and kind("onboarding-hello")["total_rate"] == 0,
          kind("onboarding-hello"))
    code, out = call("/api/limits", {"target": "controller",
                                     "messages": {"enabled": True, "messages": {"resync-request": {"size": 300}}}})
    check("a limit can be changed", code == 200 and out["messages"]["settings"]["resync-request"]["size"] == 300, out)
    attack("controller_oversized", message="resync-request", device="gateway")
    check("oversized messages are counted", wait(lambda: kind("resync-request")["too_large"] >= 50), kind("resync-request"))
    check("unsafe values are refused", call("/api/limits", {"target": "controller",
          "messages": {"messages": {"resync-request": {"size": 1}}}})[0] == 400
          and call("/api/limits", {"target": "dashboard", "api": {"rate": 1}})[0] == 400)
    check("changing limits needs a login", call("/api/limits", {"target": "controller", "restore": True}, token="")[0] in (401, 429))
    call("/api/limits", {"target": "controller", "restore": True, "reset_counters": True})
    text = attack("token_guess")
    check("token guessing from the page is blocked", "answered 429" in text and " 0 answered 429" not in text, text)
    text = attack("api_burst")
    check("API burst from the page is refused", "refused with 429" in text and " 0 refused" not in text, text)
    check("API refusals are counted", limit()["controller"]["api"]["counters"]["too_many_requests"] > 0)
    call("/api/device", {"device_id": "gateway", "cmd": "spam"})
    check("a device sending too often is limited", wait(lambda: kind("resync-request")["device_rate"] >= 25), kind("resync-request"))
    code, _ = call("/api/limits", {"target": "dashboard", "api": {"rate": 10, "burst": 40}})
    codes = [call("/api/state")[0] for _ in range(80)]
    restored = call("/api/limits", {"target": "dashboard", "restore": True})[0]
    check("dashboard limit can be tightened and restored from the page", code == 200 and 429 in codes and restored == 200,
          (code, sorted(set(codes)), restored))
    text = attack("broker_oversized")
    check("broker drops an oversized message", "1000-byte message: yes" in text and "no, dropped" in text, text)
    text = attack("broker_connections", count=400)
    check("broker caps connections", "refused" in text and " 0 refused" not in text, text)
    for action, extra in (("refresh", {"branch": MOTOR}), ("restart", {"device": "vendor"})):
        for flood in (0, 20000):
            wait(lambda: not limit()["running"] and not limit()["attacker"]["running"], 90)
            code, out = call("/api/limits/test", {"action": action, "count": flood, "message": "onboarding-hello", **extra})
            ok = code == 200 and wait(lambda: limit()["tests"][-1]["note"] != "running", 60)
            row = limit()["tests"][-1] if ok else out
            print("      measured:", action, "flood", flood, "->", row.get("ms"), row.get("note"))
            check(f"effect test: {action} with flood {flood} reports a result", ok and row["note"] != "", row)
    wait(lambda: not limit()["attacker"]["running"], 90)
    code, out = call("/api/refresh", {"branch": MOTOR})
    check("everything works after the floods", code == 200 and wait(lambda: converged(MOTOR, out["key_version"]), 40), out)

    # ---- reset
    check("reset restores the factory scenario", reset(), state())
    check("reset clears versions and history", all(i["key_version"] == 1 and not i["revoked"] and not i["ops"]
          for i in ctrl().values()) and not state()["rekeys"] and not state()["attacks"])
    check("traffic flows after reset", progresses("gateway") and progresses("vendor"))
    code, out = call("/api/join", {"branch": MOTOR, "device_id": "historian", "role": "subscriber"})
    check("a removed name can be added again", code == 200 and wait(lambda: in_sync("historian", MOTOR))
          and progresses("historian"), out)
    check("final reset", reset())

    print(f"\n{len(failures)} failure(s)" + (": " + ", ".join(failures) if failures else ""))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
