#!/usr/bin/env python3
"""Collect per-device timings and memory from a running simulation (60 s sample)."""
import json, os, statistics, subprocess, time, urllib.request

SIM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docker_simulation")
TOKEN = os.environ.get("MP1_TOKEN") or subprocess.run(
    ["docker", "compose", "exec", "-T", "dashboard", "python", "-m", "sim.token", "--raw"],
    cwd=SIM, capture_output=True, text=True, check=True).stdout.strip()

def state(since=0):
    request = urllib.request.Request(f"http://localhost:8000/api/state?since={since}",
                                     headers={"Authorization": f"Bearer {TOKEN}"})
    return json.load(urllib.request.urlopen(request, timeout=10))

values, since, end = {}, 0, time.time() + 60
while time.time() < end:
    snapshot = state(since)
    for e in snapshot["events"]:
        since = max(since, e["id"])
        for key in ("seal_us", "open_us"):
            if key in e:
                values.setdefault(key, []).append(e[key])
    time.sleep(1)
s = state()
print("end-to-end latency ms:", s["e2e_latency_ms"])
for key, v in values.items():
    print(f"{key}: median {statistics.median(v):.0f} us over {len(v)} messages")
memory = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}"],
                        capture_output=True, text=True).stdout
print("\n".join(sorted(l for l in memory.splitlines() if "-dev-" in l)))
