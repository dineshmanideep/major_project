# ProVerif verification of the Docker simulation protocol

```bash
cd formal_verification/protocol
python3 run.py        # builds ProVerif 2.05 in Docker on first run, then checks everything
```
Full results: **[PROVERIF_RESULTS.md](PROVERIF_RESULTS.md)** (regenerated on every run).
A second tool, Scyther, is in [../scyther/](../scyther/SCYTHER_RESULTS.md). It found that the device's
onboarding signatures named no controller; this is fixed (`controller_binding.pv`, `before_controller_binding.pv`).

`CURRENT` = the protocol as the code implements it now. `BEFORE` = the original, vulnerable design,
kept as evidence; those queries are **expected to fail**.

## Current protocol
| Property | Result | Model |
|---|---|---|
| Data under the onboarding session key is secret; both sides agree on the key | holds | `onboarding.pv` |
| Onboarding requests cannot be replayed | holds | `onboarding.pv` |
| Devices install only root keys the controller sent; acks and resync requests are genuine | holds | `credential.pv` |
| A revoked member cannot read data under the new key, **and cannot make members accept a key** | holds | `revoke.pv` |
| A malicious current member cannot forge a join | holds | `join_insider.pv` |
| A newcomer cannot read earlier traffic (empty-leaf and split joins) | holds | `join_backward.pv`, `join_split.pv` |
| A revoked member and a newcomer together cannot read the period in between | holds | `join_collusion.pv` |
| After a refresh, stolen old tree keys are useless | holds | `refresh.pv` |
| Outsiders cannot read or forge telemetry; sibling topic keys give nothing | holds | `telemetry_outsider.pv`, `topic_isolation.pv` |
| A group member cannot impersonate another sensor | holds | `telemetry_insider.pv` |

Intended "failures": a newcomer reads traffic after joining; a revoked member can read traffic from before
its removal; group members read group traffic; a **join** alone does not heal a leaked key (a refresh does).

## Before and after
| Weakness found in the original design | Fix | Before | After |
|---|---|---|---|
| Revoked member forges a group key (reproduced on the code: 7 of 7 members) | ML-DSA-44 signature on every rekey broadcast | `before_revoke.pv` fails | `revoke.pv` holds |
| Member forges a join | same | `before_join_insider.pv` fails | `join_insider.pv` holds |
| Replayed onboarding response gives a wrong session key | challenge; signature covers challenge and KEM key | `before_onboarding.pv` fails | `onboarding.pv` holds |
| Onboarding request replay | single-use challenge | `before_onboarding.pv` fails | `onboarding.pv` holds |
| Member impersonates a sensor | ML-DSA-44 signature on every message; publisher directory from the controller | `before_telemetry_insider.pv` fails | `telemetry_insider.pv` holds |
| Leaked key survives joins | `refresh` operation (private delivery) | `join_leaked_key.pv` fails | `refresh.pv` holds |
| Replayed key delivery / resync | strictly increasing counter | – | **not proved here**; tested in `docker_simulation/test_security.py` |

The `before_*` onboarding model uses Ed25519 as the original code did; symbolically any unforgeable
signature behaves the same.

## Limits of the verification (state these in the paper)
- Symbolic model: ML-KEM, ML-DSA, AES-GCM and HKDF are assumed perfect. This says nothing about
  implementation bugs or side channels.
- Fixed small trees (4 leaves) and one operation per model; **not** a proof for arbitrary group sizes or
  long sequences of changes.
- Counter-based replay refusal (key deliveries, resync, telemetry sequence numbers, publisher directory
  updates) is **not** verified by ProVerif; it is covered by tests.
- The signed hello, signed commands and event MACs are modelled in `hello.pv`, `control.pv`, `events.pv`,
  without their counters.
- Single-use of challenges is modelled by the controller creating a fresh one per session; the code's pool of
  up to 8 pending challenges with expiry is not modelled.
- `credential.pv` assumes the session key established by onboarding.
- The older models `../mp1_protocol.pv` and `../../classical_simulation/classical_protocol.pv` do not compile.
