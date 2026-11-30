#!/usr/bin/env python3
"""Revocation experiment driven through the running simulation's HTTP API.

For every branch it removes a device, waits until all remaining members hold
the new key, adds the device back (unless --no-rejoin) and repeats.
Output: a CSV with one row per key change (same as the dashboard download).

  python3 experiment.py --revocations 5
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DASH = "http://localhost:8000"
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


def call(path: str, body: dict | None = None) -> bytes:
    data = None if body is None else json.dumps(body).encode()
    global TOKEN
    TOKEN = TOKEN or operator_token()
    request = urllib.request.Request(DASH + path, data, {"Content-Type": "application/json",
                                                        "Authorization": f"Bearer {TOKEN}"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        sys.exit(f"{path} failed: {exc.read().decode()}")
    except OSError as exc:
        sys.exit(f"cannot reach the dashboard at {DASH} ({exc}). Is the stack running?")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--revocations", type=int, default=3, help="revocations per branch (1-200)")
    parser.add_argument("--no-rejoin", action="store_true", help="do not add removed devices back")
    parser.add_argument("--out", default="results.csv")
    args = parser.parse_args()

    branches = json.loads(call("/api/controller"))["branches"]
    for branch in branches:
        call("/api/experiment", {"branch": branch, "count": args.revocations, "rejoin": not args.no_rejoin})
        while True:
            time.sleep(1)
            status = json.loads(call("/api/state"))["experiment"]
            if not status["running"]:
                break
        print(f"{branch}: {status['message']}")
    with open(args.out, "wb") as output:
        output.write(call("/api/rekeys.csv"))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
