# Implementation details and message flow

## 1. Layout
```
docker_simulation/
  generate.py            topology.json + docker-compose.yml generator
  Dockerfile             one image (python:3.12-slim) for all Python services
  mosquitto/             broker config (anonymous, no persistence)
  sim/common.py          topology, identity files, MQTT helpers, event emitter
  sim/provision.py       ML-DSA-44 identities for controller + devices
  sim/controller.py      onboarding, LKH trees, revoke, join, resync, reset, HTTP API
  sim/devicehost.py      creates and runs devices added while live
  sim/device.py          publisher/subscriber device (swarm-capable)
  sim/attacker.py        active adversary + HTTP API
  sim/dashboard.py       event collector, metrics, experiment runner, UI/API
  dashboard/index.html   web UI
  experiment.py          host-side revoke/re-add experiment -> CSV
  e2e_test.py            end-to-end checks through the dashboard API
  test_security.py       attack tests on controller/device code (no broker)
  ui_test.mjs            headless-browser test of the page
../src/                  shared crypto: pq_auth (ML-DSA), topic_keys, message_envelope, lkh_tree
```
Topology (`topology.json`): `branches` = branch path → member device ids;
`devices` = id → optional `publish {branch, topic, interval}` and `subscribe`.
Each branch has one LKH tree whose leaves are its members.

## 2. Algorithms and trust model
| Purpose | Algorithm |
|---|---|
| Key establishment | ML-KEM-512 (FIPS 203) |
| All signatures: onboarding, rekey broadcasts, telemetry | ML-DSA-44 (FIPS 204), `src/pq_auth.py` |
| Wrapping keys and encrypting data | AES-256-GCM |
| Session and topic key derivation | HKDF-SHA-256 / HMAC-SHA-256 |

- **Mosquitto and the attacker are untrusted.** Group members are also not trusted to speak for each
  other or for the controller.
- The controller is trusted. Devices start with the controller's public key and their own key pair.

## 3. Message flow
### 3.1 Onboarding (per device, on start; retried every 3 s)
1. Device -> `onboarding-hello`. Controller -> `onboarding-challenge`: fresh random value, single use, 60 s.
2. Device -> `onboarding-request`: ML-KEM public key + challenge, signed with its ML-DSA key.
3. Controller verifies and **consumes** the challenge, runs `encaps`, derives
   `session = HKDF(secret, device, challenge)` and returns a response whose signature covers
   device, challenge, KEM public key and KEM ciphertext.
4. Device accepts only the answer to the challenge it is waiting for, then `decaps`.
5. For each branch: `branch-key-update` with the LKH path keys and the **publisher directory**
   (who may publish on which topic, with their ML-DSA public keys), AES-GCM under the session key.
   The associated data holds the key version and a strictly increasing **counter**.
6. Device refuses counters it has already seen, installs, and sends an encrypted ack.

### 3.2 Telemetry
Publisher encrypts with the topic key (AES-256-GCM, topic/sender/version/sequence bound) and **signs**
topic + envelope with ML-DSA. A subscriber checks, in order: format, key version, sender is a registered
publisher, topic is that publisher's topic, signature, decryption, replay.

### 3.3 Revoke
The controller replaces every key on the leaving member's path and broadcasts **one message signed with
ML-DSA**: branch, key version, wrapped keys, publisher directory changes. Devices verify the signature
before using anything in it. A client also refuses a package that does not deliver a new root.

### 3.4 Join
Reuse an empty leaf or split one; replace every key on its path; send path keys privately to the moved
member and the newcomer; broadcast (signed) each new key wrapped under that node's old key, plus the new
publisher's public key if it publishes.

### 3.5 Refresh
Replace **every** tree key and send each member its new path under its session key. Nothing is broadcast
and nothing is wrapped under old keys, so a stolen old key becomes useless. Cost: one message per member.

### Resync
A device with a version gap, newer traffic or no credential sends an encrypted, counted request. The
controller refuses replays and revoked devices.

### 3.6 Simulation controls
`_sim/control/<id|controller|all>` carries `offline`, `online`, `restart`, `reset`, `report`, `netem`, `attack_forge_rekey` and `attack_impersonate`. *Offline* makes a device ignore all traffic and stop publishing; on *online* it asks for current keys on every branch. *Restart* forgets all secrets except the identity key and onboards again. *Reset* (page button) stops added devices, rebuilds the controller trees, clears the attacker and dashboard, and restarts every device.

### 3.7 Attacks
| Attack | Who | Rejected as |
|---|---|---|
| replay | outsider | `replay` (or `stale_version` after a rekey) |
| tamper, forge | outsider | `bad_signature` |
| redirect to another topic | outsider | `wrong_topic` |
| forge rekey | member or revoked member | `rekey_bad_signature` |
| impersonate a sensor | member | `bad_signature` |

## 4. Observability
Components publish JSON events on `_sim/events/<source>` (kind, timestamps, key **fingerprints**, never keys). The dashboard also subscribes to the telemetry and bootstrap topics to show what the broker sees. It derives per-device state, rejection counts, end-to-end latency, and per-change convergence time (controller announcement → last member reporting the new version). Subscribers send a rate-limited **plaintext sample** directly to the dashboard over HTTP for the "broker vs device" view. All of this is demo and measurement scaffolding that a real deployment must not have. `TCP_NODELAY` is set on clients and broker so TCP buffering does not add ~40 ms to key changes.

## 5. Verification (30 Nov 2026, Docker on one host)
- `test_security.py`: 14 attack tests pass; disabling signatures, single-use challenges or either counter
  makes the matching test fail.
- `e2e_test.py`: 75 checks pass. `ui_test.mjs`: 42 checks pass with no JavaScript errors.
- ProVerif: 16 models, 41 properties, 16 controls, all as expected
  (`../formal_verification/protocol/README.md`).
- 37-device topology: 16 key changes each reached every member in 3.5-9.2 ms.
- Delay emulation tested; packet loss not tested.

### Cost of post-quantum authentication (measured here)
| | Before (classical / unsigned) | Now |
|---|---|---|
| Telemetry message on the wire | about 214 B | about 3,450 B |
| Onboarding request / response | about 1.2 KB | about 4.4 KB |
| Revoke broadcast, 3-member branch | 168 B | 3,517 B |
| Revoke broadcast, 1,024 members | 3,211 B | 6,548 B |
| End-to-end latency, median (5 devices) | about 1.4 ms | about 12 ms |

ML-DSA-44 on this PC: signing about 9.5 ms, verifying about 0.17 ms. These are desktop figures, not
device benchmarks.

## 6. Limitations (state these in the paper)
- Single Docker host: timings are not a hardware or network benchmark.
- Telemetry signatures make messages about 16 times larger; a lighter design (for example signing batches)
  is future work.
- Trees do not shrink or rebalance; minimum 2 members; LKH saves little for small groups.
- A refresh costs one private message per member, and does not help if session or identity keys leaked.
- A removed member can read traffic captured before its removal.
- In-flight messages can be rejected during a key change.
- Onboarding hello/challenge messages are unsigned: an attacker can delay onboarding (denial of service).
- The controller is a single trusted point; its state is in memory and a restart loses it.
- Control topics, HTTP APIs, shared provisioning volume, anonymous Mosquitto and the plaintext demo channel
  are simulation shortcuts.
- `../network_implementation/` is the older demo: classical signatures and unsigned rekeying.
