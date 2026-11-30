# Key flow and code walkthrough

How each key is **generated**, **delivered**, **used** and **rotated**, with links to the exact code.
Line numbers match the code on 30 Nov 2026; function names stay valid if lines move.

All public-key operations are post-quantum: **ML-KEM-512** (key establishment) and **ML-DSA-44** (signatures).

| Short name | File |
|---|---|
| controller | [sim/controller.py](sim/controller.py) |
| device | [sim/device.py](sim/device.py) |
| common | [sim/common.py](sim/common.py) |
| auth | [../src/pq_auth.py](../src/pq_auth.py) |
| lkh | [../src/lkh_tree.py](../src/lkh_tree.py) |
| topic_keys | [../src/topic_keys.py](../src/topic_keys.py) |
| envelope | [../src/message_envelope.py](../src/message_envelope.py) |

## 1. The keys

| Key | Size | Made by | Used for |
|---|---|---|---|
| Identity key pair, ML-DSA-44 | public 1,312 B | `provision` (once) | signing onboarding messages, rekey broadcasts, telemetry |
| ML-KEM-512 key pair | public 800 B, ciphertext 768 B | each device at start | establishing a shared secret |
| Session key | 32 B | both sides, HKDF of that secret | private controller → device messages |
| LKH node keys | 32 B each | controller, random | delivering new root keys cheaply; node 1 = branch root key |
| Topic key | 32 B | derived on demand | the only key that encrypts telemetry |

## 2. Key generation

| What | Code | Explanation |
|---|---|---|
| Identities | [common:47-51](sim/common.py#L47-L51) | ML-DSA key pair written to the provisioning volume |
| ML-DSA wrapper | [pq_auth:25-28](../src/pq_auth.py#L25-L28) | `ml_dsa_44.keygen()` |
| ML-KEM pair | [device:71](sim/device.py#L71) | secret half never leaves the device |
| Session key | [common:66-70](sim/common.py#L66-L70) | HKDF bound to device id **and challenge** |
| Tree keys | [lkh_tree:93](../src/lkh_tree.py#L93), [lkh_tree:104](../src/lkh_tree.py#L104) | one random key per leaf and internal node |
| Topic key | [topic_keys:42-53](../src/topic_keys.py#L42-L53) | one HMAC-SHA-256 step per topic segment |

## 3. Signatures — [pq_auth:31-34](../src/pq_auth.py#L31-L34)

- `canonical(label, content)` builds the exact bytes that are signed: a version tag, a **label** and
  sorted compact JSON. The label means a signature made for one purpose can never pass as another.
- [pq_auth:37-38](../src/pq_auth.py#L37-L38) signs; [pq_auth:41-48](../src/pq_auth.py#L41-L48) returns `False` for anything invalid.
- Labels in use: `onboard-request`, `onboard-response`, `rekey`, `telemetry`.

## 4. Tree generation — [lkh_tree:84-140](../src/lkh_tree.py#L84-L140)

1. Sort the members; create one leaf per member with a random key.
2. Pair nodes level by level, giving each parent a random key; an odd node is promoted unchanged.
3. Number nodes breadth-first from the root (id 1).

```
8 members                                   3 members
              1                                     1
       2             3                           2     3 (d2)
    4     5       6     7                     4     5
   d0 d1 d2 d3   d4 d5 d6 d7   (ids 8-15)    d0     d1
```
Each member holds only its leaf-to-root path ([lkh_tree:142-152](../src/lkh_tree.py#L142-L152)).

## 5. Onboarding

```
Device                                  broker                                Controller
  |-- onboarding-hello ----------------------------------------------------->| new random challenge
  |<-------------------------------------------- onboarding-challenge -------|
  | sign(challenge, KEM public key)                                           |
  |-- onboarding-request --------------------------------------------------->| verify, consume challenge
  |                                                                           | encaps -> session key
  |<-- onboarding-response (ciphertext, signature over challenge+key+ct) ----|
  | verify, decaps -> session key                                             |
```

| Step | Code | What happens |
|---|---|---|
| Hello | [device:194-196](sim/device.py#L194-L196) | device asks to onboard |
| Challenge | [controller:132-146](sim/controller.py#L132-L146) | known devices get a fresh value; up to 8 pending, 60 s life |
| Request | [device:198-213](sim/device.py#L198-L213) | ML-DSA signature over device id, challenge, KEM public key |
| Verify | [controller:148-166](sim/controller.py#L148-L166) | signature first, then the challenge is removed so it works **once** |
| Encapsulate | [[sim/controller.py|ciphertext, shared_secret = ml_kem_512.encaps|self.resync_seen[device_id] = 0]] | shared secret → session key; counters reset |
| Respond | [controller:174-183](sim/controller.py#L174-L183) | signature covers the device's own KEM key, then branch keys are sent |
| Accept | [device:229-250](sim/device.py#L229-L250) | only the answer to the pending challenge, with a valid signature |

## 6. Delivering branch keys (private, per device)

**Controller** [controller:196-224](sim/controller.py#L196-L224)
- refuses devices that are not tree members (`update_denied`);
- body: the device's path keys plus the **publisher directory**
  ([controller:191-194](sim/controller.py#L191-L194): who may publish on which topic, with their ML-DSA public keys);
- increments the per-device **counter** and encrypts with AES-GCM under the session key; the associated
  data ([common:73-79](sim/common.py#L73-L79)) covers device, branch, counter and version.

**Device** [device:258-297](sim/device.py#L258-L297)
- decrypts; **rejects a counter it has already seen** (replay);
- subscribes to the branch if newly added; stores path keys and the directory;
- sends an encrypted `installed` ack, verified at [controller:226-239](sim/controller.py#L226-L239).

## 7. Telemetry

**Publish** [device:385-403](sim/device.py#L385-L403)
1. Topic key = [topic_keys:56-66](../src/topic_keys.py#L56-L66) from the branch root.
2. [message_envelope:82-114](../src/message_envelope.py#L82-L114): AES-256-GCM; topic, sender, version and sequence are authenticated.
3. [device:380-382](sim/device.py#L380-L382): ML-DSA signature over topic + envelope.

**Receive** [[sim/device.py|def _handle_telemetry|key_version=version, seq=envelope["sequence"], latency_ms=latency_ms)]] — checks in order:

| Check | Rejection |
|---|---|
| valid JSON envelope | `malformed` |
| key version equals the held one | `key_version_ahead` (asks to resync) or `stale_version` |
| sender is a registered publisher | `unknown_sender` |
| topic is that publisher's topic | `wrong_topic` |
| ML-DSA signature | `bad_signature` |
| AES-GCM decryption | `auth_failed` |
| sequence strictly increasing | `replay` |

The group key proves "a member wrote this"; the **signature** proves *which* member.

## 8. Revocation

Example, 8 members, remove `d0` (path 4 → 2 → 1):
```
new 4 under key of node 9 (d1)      new 2 under key of node 5 (d2,d3)     new 2 under NEW 4 (d1)
new 1 under key of node 3 (d4-d7)   new 1 under NEW 2 (d1,d2,d3)
```

| Step | Code | What happens |
|---|---|---|
| Controller | [controller:316-329](sim/controller.py#L316-L329) | updates the tree, records the change |
| Tree | [lkh_tree:158-240](../src/lkh_tree.py#L158-L240) | new random key for every node on the path, wrapped for the remaining members |
| Sign & send | [pq_auth:51-59](../src/pq_auth.py#L51-L59) and [controller:293-314](sim/controller.py#L293-L314) | one broadcast: branch, version, entries, publisher changes, **signature** |
| Verify | [pq_auth:62-76](../src/pq_auth.py#L62-L76) | signature, branch and version checked before anything is used |
| Device | [device:299-331](sim/device.py#L299-L331) | applies directory changes; ignores old versions; resyncs on a gap |
| Unwrap | [lkh_tree:350-386](../src/lkh_tree.py#L350-L386) | opens whatever its keys allow, repeating so chains resolve; **requires a new root** |

The revoked device holds none of the wrapping keys, and cannot forge a broadcast because it has no
controller signing key.

## 9. Join — [controller:331-366](sim/controller.py#L331-L366)

[lkh_tree:262-326](../src/lkh_tree.py#L262-L326):
1. Reuse the shallowest empty leaf, otherwise split the shallowest leaf (that member moves down).
2. Give every node on the new path a fresh key (the newcomer cannot read earlier traffic).
3. Wrap each new key under the node's **old** key for existing members.
4. The controller sends path keys privately to the moved member and newcomer **first**, then the signed broadcast.

## 10. Refresh — [controller:368-377](sim/controller.py#L368-L377)

[lkh_tree:242-252](../src/lkh_tree.py#L242-L252) replaces every key. Each member receives its new path
under its session key; nothing is wrapped under old keys, so a stolen old key is useless afterwards.
Cost: one private message per member.

## 11. Resync
Device [device:333-347](sim/device.py#L333-L347): encrypted, counted, at most one per 5 s per branch.
Controller [controller:241-262](sim/controller.py#L241-L262): refuses replayed counters, then sends keys to members only.

## 12. Topics

| Topic | Direction | Protection |
|---|---|---|
| `_bootstrap/<id>/onboarding-hello`, `-challenge` | both | none (no secrets) |
| `_bootstrap/<id>/onboarding-request`, `-response` | both | ML-DSA signature |
| `_bootstrap/<id>/branch-key-update`, `-ack`, `resync-request` | both | AES-GCM under session key |
| `_bootstrap/<branch>/lkh-rekey` | controller → group | ML-DSA signature; keys AES-GCM wrapped |
| `<branch>/…` | publisher → subscribers | AES-GCM + ML-DSA |
| `_sim/events/*`, `_sim/control/*` | simulation only | none |

## 13. Where each security property comes from

| Property | Mechanism | Evidence |
|---|---|---|
| Broker learns no plaintext or keys | AES-GCM everywhere | `telemetry_outsider.pv` |
| Onboarding cannot be forged or replayed | signatures + single-use challenge | `onboarding.pv`, `test_security.py` |
| Revoked member loses access and cannot push keys | path rekey + signed broadcast | `revoke.pv` |
| Newcomer cannot read the past | fresh path keys | `join_backward.pv`, `join_split.pv` |
| Member cannot impersonate a sensor | per-publisher signature | `telemetry_insider.pv` |
| Leaked key can be healed | refresh | `refresh.pv` |

ProVerif models and their limits: [../formal_verification/protocol/README.md](../formal_verification/protocol/README.md).
Costs and known limitations: [IMPLEMENTATION.md](IMPLEMENTATION.md).
