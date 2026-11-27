# Implementation details and message flow

## 1. Layout
```
docker_simulation/
  generate.py            topology.json + docker-compose.yml generator
  Dockerfile             one image (python:3.12-slim) for all Python services
  mosquitto/             broker config (anonymous, no persistence)
  sim/common.py          topology, identity files, MQTT helpers, event emitter
  sim/provision.py       Ed25519 identities for controller + devices
  sim/controller.py      onboarding, LKH trees, revoke, join, resync, reset, HTTP API
  sim/devicehost.py      creates and runs devices added while live
  sim/device.py          publisher/subscriber device (swarm-capable)
  sim/attacker.py        active adversary + HTTP API
  sim/dashboard.py       event collector, metrics, experiment runner, UI/API
  dashboard/index.html   web UI
  experiment.py          host-side revoke/re-add experiment -> CSV
  e2e_test.py            end-to-end checks through the dashboard API
../src/                  crypto reused as-is: topic_keys, message_envelope, lkh_tree
```
Topology (`topology.json`): `branches` = branch path → member device ids;
`devices` = id → optional `publish {branch, topic, interval}` and `subscribe`.
Each branch has one LKH tree whose leaves are its members.

## 2. Trust model
- **Mosquitto and the attacker are untrusted**: they see topic names and bytes.
- The controller is trusted. Devices trust only the controller public key and
  their own key pair, provisioned out of band by `provision`.
- Keys on the wire are only ever encrypted: branch keys under a per-device
  ML-KEM-derived session key, LKH updates under LKH node keys.

## 3. Message flow
### 3.1 Bootstrap (per device, on start)
1. Device connects, subscribes to `_bootstrap/<id>/onboarding-response`, `.../branch-key-update`
   and `_bootstrap/<branch>/lkh-rekey` (+ `<branch>/#` if it consumes telemetry).
2. Device → `_bootstrap/<id>/onboarding-request`: ML-KEM-512 public key,
   signed with its Ed25519 identity. Retried every 3 s until answered.
3. Controller verifies the signature against the pre-provisioned public key,
   runs ML-KEM `encaps`, derives the session key (HKDF-SHA256, bound to the
   device id), and replies with the KEM ciphertext signed by the controller.
4. Device verifies the controller signature, `decaps`, derives the same session key.
5. For every branch the device belongs to, the controller sends
   `branch-key-update`: the device's LKH **path keys** + root key, AES-GCM
   under the session key with AAD (device, branch, version).
6. Device installs the credential and returns an encrypted `branch-key-ack`.

### 3.2 Telemetry
Publisher: topic key = HKDF-derive(branch root key → topic path); payload
encrypted with AES-256-GCM; AAD binds topic, sender id, key version and
sequence. Sequence starts at the wall-clock millisecond so a restarted
publisher never goes backwards. Subscribers (any holder of the branch key)
derive the same topic key and decrypt. Check order on receipt:
malformed → key version ahead/behind → authentication → replay.

### 3.3 Revocation (LKH)
1. `POST /api/revoke {branch, device_id}` → dashboard → controller.
2. Controller rotates every key on the revoked leaf's path to the root and
   builds a package of AES-GCM ciphertexts (each new node key wrapped under
   the sibling subtree's key); at most 2·⌈log₂N⌉−1 entries.
3. Controller broadcasts it once on `_bootstrap/<branch>/lkh-rekey`.
4. Each remaining member decrypts bottom-up and gets the new root key;
   the revoked device cannot decrypt any entry (`rekey_failed`).
5. Publishers/subscribers switch to the new key version immediately;
   anything at the old version is rejected (`stale_version`), anything
   ahead of the held version triggers a resync request.

### 3.4 Resync (missed broadcast / late start)
A device that sees a version gap, a message from a newer version, or has no
credential sends an encrypted `resync-request` (rate-limited, 5 s). The
controller serves the current path keys to current members and **denies**
revoked devices (`resync_denied`).

### 3.5 Join (add a member)
1. The page posts `/api/join {branch, device_id, role}`. For a new name, the dashboard asks `devicehost`, which creates an identity key and calls the controller; for an existing device the dashboard calls the controller directly.
2. `LkhTree.add_member` reuses an empty leaf or splits the shallowest one, and replaces every key on the new path.
3. The controller sends path keys privately to the moved member (and to the newcomer if it already has a session), then broadcasts each new key encrypted under the node's old key.
4. A new device onboards (3.1) and receives its path keys.

### 3.6 Simulation controls
`_sim/control/<id|controller|all>` carries `offline`, `online`, `restart`, `reset`, `report` and `netem`. *Offline* makes a device ignore all traffic and stop publishing; on *online* it asks for current keys on every branch. *Restart* forgets all secrets except the identity key and onboards again. *Reset* (page button) stops added devices, rebuilds the controller trees, clears the attacker and dashboard, and restarts every device.

### 3.7 Attacks
The attacker holds no keys. `replay` resends a captured packet (→ `replay`
rejection, or `stale_version` after a rekey); `tamper` flips a ciphertext bit
(→ `auth_failed`); `redirect` republishes under another topic (→ `auth_failed`,
topic is in the AAD); `forge` sends random ciphertext (→ `auth_failed`).

## 4. Observability
Components publish JSON events on `_sim/events/<source>` (kind, timestamps, key **fingerprints**, never keys). The dashboard also subscribes to the telemetry and bootstrap topics to show what the broker sees. It derives per-device state, rejection counts, end-to-end latency, and per-change convergence time (controller announcement → last member reporting the new version). Subscribers send a rate-limited **plaintext sample** directly to the dashboard over HTTP for the "broker vs device" view. All of this is demo and measurement scaffolding that a real deployment must not have. `TCP_NODELAY` is set on clients and broker so TCP buffering does not add ~40 ms to key changes.

## 5. Verification (Docker 29, one host)
- `e2e_test.py`: 67 checks pass (onboarding, revoke, re-add, new publisher/subscriber, second-branch join, input validation, offline/resync, restart, four attacks, delay emulation, experiment, scaling, reset). Delay was exercised; packet loss was not.
- Headless Chrome with real mouse input: 36 checks pass, no JavaScript errors, no horizontal page overflow at 400 px.
- 37-device topology (2 branches): 24 key changes all reached every member in 2.6–11.2 ms; revocations used 5–9 broadcast ciphertexts against 18 one-per-member; a live join left no device out of sync.
- Computed scaling (real tree code): at 1024 members a revocation needs 19 ciphertexts against 1023.
- Unit tests: tree join/revoke including randomized churn, plus the pre-existing suites.

## 6. Limitations (state these in the paper)
- Single Docker host: timings are not a hardware or network benchmark.
- Trees do not shrink or rebalance; empty leaves are reused; minimum 2 members.
- LKH saves little for small groups (at 4 members it equals one-per-member).
- A join needs private messages in addition to the broadcast.
- In-flight messages can be rejected during a key change.
- Rekey broadcasts and resync requests are not signed; forged broadcasts are rejected but can trigger rate-limited resyncs.
- Control topics, HTTP APIs, shared provisioning volume, anonymous Mosquitto and the plaintext demo channel are simulation shortcuts.
- Controller state is in memory; restarting that container loses trees and sessions (use Reset, or `down -v` and `up`).
