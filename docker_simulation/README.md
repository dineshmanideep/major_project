# MP-1 Docker Simulation – setup guide

A distributed simulation of the secure-MQTT system: every part is its own
container on a virtual network and talks through a **real Mosquitto broker**
(the untrusted relay). Reuses the crypto in `../src` (HKDF topic keys,
AES-256-GCM envelopes, LKH tree) unchanged. How it works is in
[IMPLEMENTATION.md](IMPLEMENTATION.md).

| Container | Role |
|---|---|
| `mosquitto` | Stock Eclipse Mosquitto – untrusted broker |
| `provision` | One-shot: creates ML-DSA-44 identities (models manufacturing) |
| `controller` | Key Controller: ML-KEM-512 + ML-DSA-44 onboarding, LKH trees, revoke/join/refresh/resync (internal API only) |
| `dev-*` / `swarm-*` | Devices from `topology.json` (1..N per container) |
| `devicehost` | Runs devices you add while the simulation is live |
| `attacker` | Sniffs, replays, tampers, redirects, forges; also fake commands and events |
| `dashboard` | Web UI + metrics collector (http://localhost:8000) |

**Post-quantum:** every public-key operation uses ML-KEM-512 (key establishment) or ML-DSA-44
(signatures); data protection uses AES-256-GCM and HKDF/HMAC-SHA-256. There is no classical
public-key cryptography in this folder.

> Upgrading from an older version: run `docker compose down -v` (old identity keys are incompatible),
> then `docker compose up -d --build`.

## Requirements
- Docker (with Compose v2) – tested with Docker 29 on Linux
- Python 3 on the host, only for `generate.py` and `experiment.py` (stdlib only)
- Internet on first run (pulls `python:3.12-slim`, `eclipse-mosquitto:2`, pip wheels)

## Run the default factory scenario (5 devices)
```bash
cd docker_simulation
python3 generate.py            # writes topology.json + docker-compose.yml
docker compose up -d --build   # first build takes a few minutes
```
Get your login link, then open it:
```bash
docker compose exec dashboard python -m sim.token
```
Within about 10 s every device is `active`. The page asks for this token; it changes after `down -v`.

## Using the web page

| Tab | What you can do |
|---|---|
| **Overview** | Branch summary, table of every key change (click a row to open it on the tree), filterable event log |
| **Key tree** | See each branch's tree; click a leaf to revoke it; add a new or revoked device; step through *affected path → new keys → key package → members update* (or press Play) |
| **Devices** | Search/filter; per device: state, onboarding steps, held keys (current/outdated), reject reasons, timeline; offline, online, restart, revoke, add to branch |
| **Messages** | Animated publisher → broker → subscriber flow; broker view (ciphertext) next to a demo-only decrypted sample; key-exchange traffic |
| **Charts & experiments** | Batch revoke/re-add runs, CSV download, charts with PNG export, scaling computation for 4–1024 members |
| **Network & attacks** | Replay, tamper, redirect, forge; delay/loss per container |
| **Rate limits** | View, change or switch off controller and API limits; run floods; time key delivery during a flood; broker limits and statistics |

Also: **Key tree → Refresh all keys** (new keys sent privately to each member), and on a device panel
**Insider: forge rekey** / **Insider: impersonate** (a legitimate member attacking; both are rejected).

**Reset simulation** (top right, click twice) restores the original trees, removes added devices and clears statistics.

### Five-minute demo
1. *Key tree*: click `vendor` → **Revoke** → press **Play**.
2. *Key tree*: type `vendor` in "Add member" → **Add member**. Then add a new name such as `historian`.
3. *Devices*: take `motor-01` offline, revoke another member, bring it online: it shows `stale`, resyncs, and returns to `active`.
4. *Network & attacks*: press **Tamper** and read the rejection reason (`bad_signature`).
5. *Devices*: select `vendor`, press **Insider: forge rekey**, then **Insider: impersonate**: both are refused.
6. *Charts*: run an experiment, press **Compute** for the scaling chart.

Stop and clean up (`-v` drops provisioned keys so the next run is fresh):
```bash
docker compose down -v
```

## See the rate limits in action
Open the **Rate limits** tab. **Reset simulation** restores all defaults and clears the counts.
1. Press **Flood controller**: *over shared cap* rises, and the chart shows received and dropped messages.
2. Press **Oversized messages**, **Guess API tokens** and **Burst the API**: read the results list and the counts.
3. Choose a *Real device* and press **Send too often**: only *over device cap* rises.
4. Change a value (or untick *enabled*), press **Apply**, and repeat.
5. **Do real members still get keys?** times a key refresh or a device restart during a flood. Compare a flood
   of 0 with 20000, with limits on and off. Expect a restart during a hello flood to be **slower with limits on**:
   forged hellos use up the shared cap (see the measurements in
   [CONTROLLER_BROKER_LIMITATIONS.md](CONTROLLER_BROKER_LIMITATIONS.md)).
6. **Broker**: **Oversized message to broker** and **Open many connections** show its limits.

Broker limits live in `mosquitto/mosquitto.conf`, which `generate.py` writes (edit `broker_config` there), and
take effect after `docker compose down -v && docker compose up -d`.

## Run a larger topology
```bash
python3 generate.py --branches 2 --publishers 4 --subscribers 14 --swarm-size 6
docker compose up -d --build
```
- `--branches B`: number of topic branches (0 = factory preset)
- `--publishers P` / `--subscribers S`: per branch; one shared `gateway` joins every branch
- `--swarm-size K`: devices hosted per container (each keeps its own connection and keys)
- `--interval T`: publish period in seconds

## Measure key-change cost from the command line
With the stack running:
```bash
python3 experiment.py --revocations 5 --out results.csv    # --no-rejoin to keep devices removed
```
Each row is one key change: type, LKH broadcast ciphertexts, private messages, bytes, one-per-member baseline and time until every member held the new key (empty if some member never did, e.g. it was offline).

## Tests
```bash
# attack tests against the real controller/device code, no Docker needed
cd docker_simulation && ../.venv/bin/python -m unittest test_security
# end-to-end and browser tests (default factory topology)
docker compose down -v && python3 generate.py && docker compose up -d --build
python3 e2e_test.py
docker compose down -v && docker compose up -d && sleep 15 && node ui_test.mjs   # Node >= 22 and Chrome
# formal verification
cd ../formal_verification/protocol && python3 run.py
# tree unit tests
cd ../.. && .venv/bin/python -m unittest tests.test_lkh
```

## Useful commands
```bash
docker compose logs -f controller           # onboarding / rekey events
docker compose logs -f dev-vendor           # one device (names: dev-<id> or swarm-*)
docker compose logs -f devicehost           # devices added from the page
TOKEN=$(docker compose exec -T dashboard python -m sim.token --raw)
auth="Authorization: Bearer $TOKEN"
curl -H "$auth" localhost:8000/api/controller                     # members, versions, tree
curl -H "$auth" -X POST localhost:8000/api/revoke -d '{"branch":"factory/line3/motor","device_id":"vendor"}'
curl -H "$auth" -X POST localhost:8000/api/join   -d '{"branch":"factory/line3/motor","device_id":"vendor"}'
curl -H "$auth" -X POST localhost:8000/api/attack -d '{"attack":"tamper"}'
curl -H "$auth" -X POST localhost:8000/api/refresh -d '{"branch":"factory/line3/motor"}'
docker compose exec mosquitto mosquitto_sub -t 'factory/#' -v     # what the broker carries
```

## Notes on the network controls
They run `tc netem` inside the containers (which have `NET_ADMIN`) and need the host kernel's `sch_netem` module. They affect a container's **outgoing** traffic only; devices sharing a swarm container are affected together. MQTT runs over TCP, so loss appears as extra delay.

## Troubleshooting
- `port is already allocated`: change the host side of `ports:` in `generate.py` (8000; bound to 127.0.0.1).
- Page open but "disconnected": `docker compose ps -a`, then `docker compose logs dashboard`.
- Devices stuck `onboarding`: `docker compose logs controller` (onboarding retries every 3 s).
- "Network setting failed": the kernel lacks `sch_netem`; try `sudo modprobe sch_netem`.
- After changing topology or pulling new code: `docker compose down -v` then `up -d --build`.
