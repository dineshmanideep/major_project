# Security Findings and Fixes — MP-1 Post-Quantum MQTT Group Key Management

Status on 30 November 2026. Applies to `docker_simulation/` and `c_device/`.

## 1. Found with ProVerif (and while building its models)

| # | Finding | Severity | Fix | Status |
|---|---|---|---|---|
| P1 | The two original `.pv` models did not compile, so their claimed results were never verified | High (reporting) | Replaced by new models; correction notes added to the old documents | Fixed |
| P2 | A revoked member could forge a group key; reproduced on the code, 7 of 7 members accepted it | **Critical** | ML-DSA-44 signature on every rekey broadcast | Fixed |
| P3 | A current member could forge a join package and move others to its own key | High | Same signature | Fixed |
| P4 | A replayed onboarding response gave a device a wrong session key | Medium | Fresh controller challenge; signature covers the challenge and the device's KEM key | Fixed |
| P5 | An onboarding request could be replayed, overwriting the session | Medium | Single-use challenge | Fixed |
| P6 | A group member could impersonate another sensor | High | ML-DSA-44 signature on every message; publisher directory from the controller | Fixed |
| P7 | Key deliveries and resync requests could be replayed | Low | Strictly increasing counters | Fixed (tested; counters are not formally proved) |
| P8 | A join does not recover from a leaked old group key | Medium | New **refresh** operation sends new keys under session keys | Mitigated: a join alone still does not recover |
| P9 | A package without a new root key could still advance a device's key version (found by code testing) | Low | The client now requires a new root key | Fixed |

Results: [protocol/PROVERIF_RESULTS.md](protocol/PROVERIF_RESULTS.md)

## 2. Found with Scyther

| # | Finding | Severity | Fix | Status |
|---|---|---|---|---|
| S1 | The device's onboarding signatures did not name the controller, so a message could be relayed to a controller the device did not mean. Keys stayed secret | Low in this setup (one pinned controller) | Signed hello and request include the controller's key identifier | Fixed, verified with both tools |

Results: [scyther/SCYTHER_RESULTS.md](scyther/SCYTHER_RESULTS.md)

## 3. Found by checking the controller and management side

| # | Finding | Severity | Fix | Status |
|---|---|---|---|---|
| C1 | Any device container could read the controller's secret key | **Critical** | One read-only key volume per container | Fixed |
| C2 | Any device container could read other devices' secret keys | **Critical** | Same | Fixed |
| C3 | Any device could call the controller API, for example to revoke another device | **Critical** | API tokens; controller port no longer published | Fixed |
| C4 | Dashboard, device host and attacker interfaces had no authentication | High | Operator login and API tokens | Fixed |
| C5 | Anyone on the broker could send commands such as "go offline" | High | Commands signed by the operator, with time window and increasing number | Fixed |
| C6 | Anyone could publish fake dashboard events | Medium | Per-component HMAC; duplicates dropped | Fixed |
| C7 | Unauthenticated requests could flood onboarding and delay a device | Medium | Signed hello with increasing number | Fixed for this route |
| C8 | The controller processed any number and size of messages | Medium | Size and rate limits before cryptography, per-device limits after authentication | Mitigated |
| C9 | Management APIs had no request, connection or login-attempt limits | Medium | Request, connection, failed-login and timeout limits | Fixed |

## 4. Not fixed (known limits)

- A compromised controller, dashboard or host exposes everything.
- The controller is a single point of failure and loses its trees and sessions on restart.
- A freshly restarted component can accept one captured command, hello or sensor message again, because
  replay state is held in memory.
- Flooding the broker can still deny service; a sustained flood of one message type can still delay that
  type at the controller. Measured: during a hello flood a restarting device rejoined in about 2.7 s with the
  controller limits on and 0.7-0.9 s with them off (baseline 36 ms).
- An on-path attacker can delay onboarding (the challenge message is unsigned).
- Management tokens travel over plain HTTP inside the simulation network.
- Keys are plain files or process memory, with no hardware protection.
- The demo-only plaintext sample endpoint of the dashboard is unauthenticated.
- A removed member can still read traffic captured before its removal.
- A group member can read all traffic of its group.
- `network_implementation/` and `src/pqc_onboarding.py` are older demos without these fixes.
- Counters and time windows are covered by tests only, not by formal proofs.
- The ESP32 firmware has never been built or tested.

## 5. Attacks blocked

Blocked in tests and/or formal models, assuming the controller and its key are not compromised, the
cryptographic algorithms are sound, and the component under attack has not just restarted.

- Broker or outsider eavesdropping
- Message tampering
- Message forgery by an outsider
- Topic redirection
- Sensor message replay
- Sensor impersonation by a group member
- Rekey forgery by a revoked member
- Join forgery by an insider
- Rekey message modification
- Cross-branch rekey replay
- Revoked member reading new traffic
- New member reading past traffic
- Revoked and new member collusion
- Reading new traffic with a stolen old group key after a refresh
- Onboarding forgery (man-in-the-middle)
- Onboarding request replay
- Onboarding response replay
- Onboarding relay to another controller
- Challenge requests by anyone but the device itself
- Key delivery replay
- Resync request replay
- Resync by a revoked member
- Device identity replacement
- Key theft from another container
- Unauthorised controller API access
- Unauthorised dashboard access
- Oversized message processing
- Token guessing at high speed
- Forged control command
- Control command replay
- Forged dashboard event
