# ProVerif verification of the Docker simulation protocol

```bash
cd formal_verification/protocol
python3 run.py        # builds ProVerif 2.05 in Docker on first run, then checks everything
```
Last run (29 Nov 2026): **14 models, 43 properties, 13 control tests, all results as expected.**
"Expected" includes properties that are expected to **fail**: they are real weaknesses.

`CURRENT` = the protocol as the code implements it. `PROPOSED` = a fix that is **not yet in the code**.

## Results that hold (current protocol)
| Property | Model |
|---|---|
| Data under the onboarding session key stays secret | `onboarding_current.pv` |
| Controller accepts only requests the device made | `onboarding_current.pv` |
| Devices install only root keys the controller sent; acks and resync requests are genuine | `credential.pv` |
| A revoked member cannot read data protected by the controller's new root key | `lkh_revoke_current.pv` |
| A newcomer cannot read traffic from before it joined (empty-leaf join and split join) | `lkh_join_backward.pv`, `lkh_join_split.pv` |
| A revoked member and a newcomer together cannot read the period between revoke and join | `lkh_join_collusion.pv` |
| An outsider cannot read or forge telemetry; a sibling topic key gives nothing | `telemetry_outsider.pv`, `topic_isolation.pv` |

## Weaknesses found (current protocol)
| # | Weakness | Severity | Model | Proposed fix | Fix verified |
|---|---|---|---|---|---|
| 1 | **A revoked member can forge a rekey package** under an old key that members still hold. Members accept its root key and then publish data it can read. Needs only the ability to publish and to arrive before the genuine package. Reproduced on the real code: 7 of 7 members accepted the forged key. | **Critical** | `lkh_revoke_current.pv` | Controller signs every package (branch + version + entries) | `lkh_revoke_fixed.pv` |
| 2 | Any current member can forge a join package and move others to its own root key | High | `lkh_join_insider_current.pv` | Same signature | `lkh_join_insider_fixed.pv` |
| 3 | Onboarding response does not cover the device's KEM key: a replayed response gives the device a wrong session key (ML-KEM does not fail on the wrong key) | Medium (denial of service) | `onboarding_current.pv` | Controller challenge; both signatures cover challenge and KEM key | `onboarding_fixed.pv` |
| 4 | Onboarding requests can be replayed, overwriting the controller's session for the device | Medium (denial of service) | `onboarding_current.pv` | Same challenge | `onboarding_fixed.pv` |
| 5 | A group member can impersonate another sensor | Medium (design) | `telemetry_insider.pv` | Per-publisher signatures | not modelled |
| 6 | Key deliveries and resync requests can be replayed (no key disclosure shown) | Low | `credential.pv` | Counters in the associated data | not modelled |
| 7 | A join does not recover from a leaked old root key (no post-compromise security) | Inherent to this LKH join | `lkh_join_leaked_key.pv` | Re-key with fresh secrets not wrapped under old keys | not modelled |

## Join logic: what was checked
- Secrecy of the join is sound in these models: all keys on the new path are fresh, and the newcomer learns no earlier key.
- Its weakness is **authentication** (rows 1 and 2): join entries are encrypted under the node's old key, which every member holds, and the client accepts any entry that opens.
- In a split join the moved member depends on its private message. If it processes only the broadcast, it advances its version without knowing its new leaf; at a later change it fails and resyncs. The controller sends the private message first.
- Fixed in code: a client now refuses a package that does not deliver a new root, so its version cannot be advanced without one (`tests/test_lkh.py`). This does **not** fix rows 1 or 2.

## How to read the output
- `holds` / `fails` is ProVerif's verdict; `run.py` compares it with the expected verdict.
- "sanity" lines check that the honest protocol can complete, so a proof is not true merely because nothing happens.
- Control runs leak a key on purpose and require the secrecy proof to break.

## Limits of the verification (state these in the paper)
- Symbolic model: cryptographic primitives are assumed perfect.
- Fixed small trees (4 leaves) and one revoke or join step per model; **not** a proof for arbitrary group sizes or long sequences of changes.
- Replay protection of telemetry (sequence numbers) is **not** verified; ProVerif handles such counters poorly. It is covered by unit tests only.
- `credential.pv` assumes the session key established by onboarding.
- The older models `../mp1_protocol.pv` and `../../classical_simulation/classical_protocol.pv` do not compile.
