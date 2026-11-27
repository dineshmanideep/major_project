# Key flow and code walkthrough

How every key is **generated**, **organised in the tree**, **transferred**, **used** and **rotated**, with a clickable link to the exact code and a line-by-line explanation. Line numbers refer to the files as committed with this document.

Files referenced (paths relative to this folder):

| Short name | File |
|---|---|
| controller | [sim/controller.py](sim/controller.py) |
| device | [sim/device.py](sim/device.py) |
| common | [sim/common.py](sim/common.py) |
| provision | [sim/provision.py](sim/provision.py) |
| devicehost | [sim/devicehost.py](sim/devicehost.py) |
| lkh | [../src/lkh_tree.py](../src/lkh_tree.py) |
| topic_keys | [../src/topic_keys.py](../src/topic_keys.py) |
| envelope | [../src/message_envelope.py](../src/message_envelope.py) |
| dist | [../src/simulated_key_distribution.py](../src/simulated_key_distribution.py) (AAD helpers only) |

---

## 1. The five kinds of keys

| # | Key | Size | Created by | Where it lives | Purpose |
|---|---|---|---|---|---|
| 1 | **Identity key** (Ed25519) | 32 B | `provision` once | device + controller each hold their own private key; the other side holds the public key | Authenticates onboarding messages (signatures) |
| 2 | **ML-KEM key pair** (ML-KEM-512) | pk 800 B, ct 768 B | device creates the pair; controller encapsulates | device holds the secret key in memory | Establishes a shared secret with the controller, post-quantum |
| 3 | **Session key** | 32 B | both sides derive it from the ML-KEM shared secret with HKDF | controller `sessions[device]`, device `self.session` | Encrypts everything the controller sends privately to that device (branch keys, acks, resync) |
| 4 | **LKH node keys** | 32 B each | controller, `os.urandom`, when the tree is built or rotated | controller holds all; each device holds only its leaf-to-root **path** | Wrap new keys during revocation. **Node 1 (root) is the branch root key** |
| 5 | **Topic key** | 32 B | derived by whoever needs it from the branch root key (HKDF-style chain, one step per topic segment) | never stored or transmitted | AES-256-GCM key for one concrete topic |

The broker only ever sees: public keys, KEM ciphertexts, signatures, and AES-GCM ciphertexts. No private or symmetric key crosses the network in the clear.

```
Ed25519 identities (provisioned)       signs
        │                                 │
ML-KEM-512 encaps/decaps ──► shared secret ──HKDF──► SESSION KEY (per device)
                                                         │ encrypts
                                                         ▼
                              LKH path keys (leaf … root) ── node 1 = BRANCH ROOT KEY
                                                         │ HKDF chain per topic segment
                                                         ▼
                                                 TOPIC KEY ──AES-256-GCM──► telemetry
```

---

## 2. Key generation, step by step

### 2.1 Identity keys (before anything runs) — [provision.py](sim/provision.py)
- [provision.py:19-24](sim/provision.py#L19-L24): for the controller and for every device in `topology.json`, generate `Ed25519PrivateKey.generate()` and write raw bytes to the shared volume (skipped if the file already exists).
- [common.py:48-55](sim/common.py#L48-L55) `save_identity`: writes `<name>.key` (private, raw 32 B) and `<name>.pub` (public, raw 32 B).
- [common.py:58-64](sim/common.py#L58-L64) `load_private` / `load_public`: read them back.
- Models "factory provisioning": afterwards the controller knows every device public key, each device knows the controller public key.

### 2.2 ML-KEM key pair — created by each device at start
- [device.py:71](sim/device.py#L71): `self.kem_public, self.kem_secret = ml_kem_512.keygen()`. The public key is sent in the onboarding request; the secret key never leaves the process.

### 2.3 Session key — derived on both sides
- [common.py:72-76](sim/common.py#L72-L76) `session_key(shared_secret, device_id)`: `HKDF(SHA-256, length=32, salt=None, info="MP1-PQC-DISTRIBUTION-v1" || device_id)`. The `info` binds the key to the device id, so two devices never share a session key even if secrets collided.
- Controller side: [controller.py:135-137](sim/controller.py#L135-L137) (`encaps` → shared secret → `session_key`).
- Device side: [device.py:215-217](sim/device.py#L215-L217) (`decaps` → shared secret → `session_key`).

### 2.4 LKH node keys — created while building the tree
- [lkh.py:93](../src/lkh_tree.py#L93): every **leaf** gets `os.urandom(32)`.
- [lkh.py:104](../src/lkh_tree.py#L104): every **internal node** gets `os.urandom(32)`.
- On revocation, new keys are created for every node on the revoked leaf's path: [lkh.py:181](../src/lkh_tree.py#L181).
- The controller creates one tree per branch at start: [controller.py:57](sim/controller.py#L57).

### 2.5 Topic keys — derived, never sent
- [topic_keys.py:42-53](../src/topic_keys.py#L42-L53) `derive_child_key`: one HKDF-Expand block, `HMAC-SHA256(parent_key, "MP1-TOPIC-KDF-v1" || len(segment) || segment || 0x01)`.
- [topic_keys.py:56-66](../src/topic_keys.py#L56-L66) `derive_topic_key(held_key, held_path, requested_topic)`: walks from the branch root down to the requested topic, one segment at a time.

---

## 3. Tree generation (LKH), line by line

Code: `LkhTree.__init__` [lkh.py:70-78](../src/lkh_tree.py#L70-L78) and `_build` [lkh.py:84-140](../src/lkh_tree.py#L84-L140). One tree per branch; **leaves = members** of that branch.

| Lines | What happens |
|---|---|
| [85](../src/lkh_tree.py#L85) | De-duplicate and sort member ids so the tree is deterministic. |
| [86-87](../src/lkh_tree.py#L86-L87) | A tree needs at least 2 members. |
| [89-94](../src/lkh_tree.py#L89-L94) | Create one leaf node per member with a fresh random 32-byte key; `node_id=-1` means "not numbered yet". |
| [96-111](../src/lkh_tree.py#L96-L111) | Build bottom-up. Take the current level two nodes at a time: if there is a pair, create a parent with a random key, `members_in_subtree` = union of both children, and remember the children ([105-107](../src/lkh_tree.py#L105-L107)). If one node is left over on an odd level it is **promoted unchanged** to the next level ([109-110](../src/lkh_tree.py#L109-L110)). Repeat until one node remains = the root. |
| [113-118](../src/lkh_tree.py#L113-L118) | The root becomes node id **1**. |
| [120-140](../src/lkh_tree.py#L120-L140) | Breadth-first walk assigns ids: children of node *k* get the next free ids, `left_id`/`right_id`/`parent_id` are filled in, and every leaf is recorded in `member_leaf[member] = node_id` ([124-125](../src/lkh_tree.py#L124-L125)). |

Because the walk is breadth-first and children are numbered in order, ids are stable and the same on controller and devices (devices receive `{node_id: key}`).

**Real output** (produced by running the code):

8 members `d0…d7` — perfectly balanced, height 3:
```
                         1
              2                     3
         4         5           6         7
       8   9    10   11     12   13    14   15
       d0  d1   d2   d3     d4   d5    d6   d7
```
Path keys held by each device (leaf → root): `d0:[8,4,2,1]`, `d1:[9,4,2,1]`, `d2:[10,5,2,1]`, … `d7:[15,7,3,1]`. Each device stores **log₂N + 1 = 4 keys**, the controller stores all 15.

3 members `d0,d1,d2` — odd count, so `d2` is promoted:
```
        1
     2     3(d2)
   4(d0) 5(d1)
```
Node 2 covers `{d0,d1}`; `d2`'s leaf is a direct child of the root (path `[3,1]`).

In the Docker simulation the members come from `topology.json` → `branches` (see [generate.py](generate.py)); the controller builds the trees in its constructor ([controller.py:57](sim/controller.py#L57)).

---

## 4. Key transfer 1 — onboarding (ML-KEM + signatures)

```
Device                         Mosquitto (untrusted)                  Controller
  │ keygen ML-KEM                                                        │
  │ sign(request)                                                        │
  │── _bootstrap/<id>/onboarding-request ───────────────────────────────►│ verify signature (device pub key)
  │   {device_id, kem_public_key, signature}                             │ encaps(kem_public) → (ct, ss)
  │                                                                      │ session = HKDF(ss, device_id)
  │◄── _bootstrap/<id>/onboarding-response ──────────────────────────────│ sign(ct)
  │   {device_id, kem_ciphertext, signature}                             │
  │ verify signature (controller pub key)                                │
  │ ss = decaps(ct); session = HKDF(ss, device_id)                       │
```

**Device sends** — [device.py:183-190](sim/device.py#L183-L190) `_send_onboarding_request`
- [184](sim/device.py#L184): sign `canonical("request", device_id, kem_public)` with the Ed25519 identity key. [common.py:67-69](sim/common.py#L67-L69) `canonical` = `"MP1-PQC-ONBOARD-v1" || kind || len(id) || id || value`, so a request signature can never be reused as a response signature (different `kind`) or for another device (id included).
- [185-189](sim/device.py#L185-L189): JSON with base64 `kem_public_key` and `signature`.
- [190](sim/device.py#L190): publish with QoS 1 on `_bootstrap/<id>/onboarding-request`.
- Retry: [device.py:193-205](sim/device.py#L193-L205) resends every 3 s while `self.session is None`.

**Controller handles** — [controller.py:120-146](sim/controller.py#L120-L146) `_handle_onboarding`
- [121-123](sim/controller.py#L121-L123): unknown device ids are rejected (not on the pre-provisioned list).
- [125-130](sim/controller.py#L125-L130): parse JSON, check version and that the `device_id` field matches the topic, base64-decode with `validate=True`, then **verify the signature** with that device's public key. Any failure → `onboard_rejected`, nothing else happens.
- [135](sim/controller.py#L135): `ml_kem_512.encaps(kem_public)` returns `(ciphertext, shared_secret)`.
- [136-137](sim/controller.py#L136-L137): store `sessions[device_id] = HKDF(shared_secret, device_id)`.
- [138-143](sim/controller.py#L138-L143): sign `canonical("response", device_id, ciphertext)` with the controller identity key and publish the response.
- [145-146](sim/controller.py#L145-L146): immediately send the branch credentials (Section 5).

**Device finishes** — [device.py:207-220](sim/device.py#L207-L220) `_handle_onboarding_response`
- [210-211](sim/device.py#L210-L211): ignore responses addressed to other devices.
- [214](sim/device.py#L214): verify the controller signature. A man-in-the-middle cannot substitute its own KEM ciphertext because it cannot sign it.
- [215-217](sim/device.py#L215-L217): `decaps` with the local secret key, derive the same session key.

Result: both sides hold the same 32-byte session key; the broker saw only public data.

---

## 5. Key transfer 2 — branch credential (LKH path keys) to a device

Triggered by onboarding ([controller.py:145-146](sim/controller.py#L145-L146)) or by a resync request (Section 8).

**Controller builds and sends** — [controller.py:148-173](sim/controller.py#L148-L173) `_send_branch_update`
- [150-153](sim/controller.py#L150-L153): need a session key for the device, else nothing to encrypt with.
- [154-156](sim/controller.py#L154-L156): **membership check** — a revoked device is not in `tree.members`, so it gets no keys (`update_denied`).
- [157](sim/controller.py#L157): current tree version.
- [158-161](sim/controller.py#L158-L161): plaintext body = base64 of the root key and `{node_id: key}` for the device's path from `tree.get_path_keys` ([lkh.py:142-152](../src/lkh_tree.py#L142-L152): follows `parent_id` from the leaf to the root).
- [162-163](sim/controller.py#L162-L163): fresh random 12-byte nonce, AES-256-GCM under the **session key** with AAD from [dist:46-54](../src/simulated_key_distribution.py#L46-L54) = `"MP1-SIM-KEY-UPDATE-v1" || len+device_id || len+branch || version(8 B)`. The AAD ties the ciphertext to this device, branch and version, so it cannot be replayed to another device or relabelled as another version.
- [164-170](sim/controller.py#L164-L170): envelope `{v, branch, key_version, nonce, ciphertext}` published on `_bootstrap/<id>/branch-key-update` (QoS 1).

**Device installs and acknowledges** — [device.py:223-253](sim/device.py#L223-L253) `_handle_branch_update`
- [224-225](sim/device.py#L224-L225): ignore if no session key yet.
- [235-239](sim/device.py#L235-L239): if the branch is new to this device (it has just been added to it), subscribe to its rekey and telemetry topics. This is safe because only the controller can produce a message that decrypts under the session key (the decryption above has already succeeded).
- [233](sim/device.py#L233): AES-GCM decrypt with the session key and the same AAD; a wrong key, wrong device or tampered byte raises and is caught at [252-253](sim/device.py#L252-L253).
- [234](sim/device.py#L234): `{node_id: key}` map of the path.
- [240-244](sim/device.py#L240-L244): create `LkhClient` ([lkh.py:317-336](../src/lkh_tree.py#L317-L336)); an older version never replaces a newer one ([242](sim/device.py#L242)). `client.root_key` = `path_keys[1]` = **branch root key**.
- [246-251](sim/device.py#L246-L251): send an encrypted `"installed"` ack under the session key (AAD from [dist:57-58](../src/simulated_key_distribution.py#L57-L58)); the controller verifies it at [controller.py:175-188](sim/controller.py#L175-L188) and records `(device, branch, version)`.

---

## 6. Using the keys — encrypting and decrypting telemetry

### 6.1 Publisher — [device.py:296-313](sim/device.py#L296-L313) `_publish_loop`
- [300](sim/device.py#L300): wake up every `interval` seconds.
- [304-306](sim/device.py#L304-L306): need a credential for the publishing branch.
- [307](sim/device.py#L307): `sequence` increases for every message (starts at wall-clock ms so a restart never goes backwards, [device.py:76](sim/device.py#L76)).
- [308](sim/device.py#L308): plaintext reading with an embedded timestamp (used to measure end-to-end latency).
- [309-310](sim/device.py#L309-L310): `encrypt_payload(plaintext, topic, root_key, branch, sender, key_version, sequence)` — see [envelope:82-115](../src/message_envelope.py#L82-L115):
  1. [derive_topic_key](../src/topic_keys.py#L56-L66) walks from the branch root key down the topic segments (for `factory/line3/motor/speed` held at `factory/line3/motor`, it derives one child key, `speed`).
  2. A fresh 96-bit nonce, then AES-256-GCM with AAD from [envelope:56-80](../src/message_envelope.py#L56-L80) = `protocol version || topic || sender || key_version || sequence`.
- [312-313](sim/device.py#L312-L313): JSON envelope `{protocol_version, key_version, sequence, sender_id, nonce, ciphertext, tag}` published on the topic.

### 6.2 Subscriber — [device.py:316-348](sim/device.py#L316-L348) `_handle_telemetry`
Checks happen in this order, cheapest first:
1. [317-320](sim/device.py#L317-L320): which branch does this topic belong to.
2. [325-331](sim/device.py#L325-L331): JSON parses and `key_version` is an int, else `malformed`.
3. [332-335](sim/device.py#L332-L335): version **ahead** of ours → we missed a rekey: reject and ask for a resync.
4. [336-337](sim/device.py#L336-L337): version **behind** ours → `stale_version` (old key, e.g. a revoked publisher or in-flight message).
5. [339](sim/device.py#L339): `decrypt_payload` ([envelope:118-150](../src/message_envelope.py#L118-L150)) derives the same topic key and verifies the GCM tag over the AAD. A modified ciphertext, a different topic (redirect attack) or a forged sender fails here → `auth_failed`.
6. [340](sim/device.py#L340): `ReplayProtector.accept` ([envelope:30-40](../src/message_envelope.py#L30-L40)) requires a strictly increasing sequence per (topic, sender, version) → `replay`.
7. [343-348](sim/device.py#L343-L348): success event with the measured latency.

A subscriber holding the branch key can derive every topic key below it and none outside it ([topic_keys.py:60-61](../src/topic_keys.py#L60-L61) rejects topics outside the held branch).

---

## 7. Key rotation — revocation with LKH

### 7.1 Worked example (8 members, revoke `d0`) — real output
Path from `d0`'s leaf: parents `4 → 2 → 1`. Every key on that path is replaced. The package is:
```
node 4 new key  wrapped under key of node 9   (d1's leaf key)
node 2 new key  wrapped under key of node 5   (subtree {d2,d3}, unchanged)
node 2 new key  wrapped under NEW key of node 4  (so d1 can chain: 9 → 4 → 2)
node 1 new key  wrapped under key of node 3   (subtree {d4..d7}, unchanged)
node 1 new key  wrapped under NEW key of node 2  (chain for d1,d2,d3)
```
5 ciphertexts = 2·⌈log₂8⌉ − 1. A flat scheme needs 7 (one per remaining member). `d0` holds only old keys `{8,4,2,1}`: it cannot open any entry, because every wrapping key is either a key it never held (9, 5, 3) or a *new* key.

How each remaining member recovers the root:
- `d1`: holds 9 → opens "4 under 9" → holds new 4 → opens "2 under new 4" → holds new 2 → opens "1 under new 2".
- `d2`,`d3`: hold 5 → open "2 under 5" → new 2 → open "1 under new 2".
- `d4…d7`: hold 3 → open "1 under 3" directly.

### 7.2 Controller side — [controller.py:255-268](sim/controller.py#L255-L268) `revoke`
- [257-260](sim/controller.py#L257-L260): look up the branch tree and take a snapshot (fingerprints only) for the tree view.
- [262](sim/controller.py#L262): `tree.revoke_member(device_id)` — returns the new root key and the package.
- [266](sim/controller.py#L266): record what changed and which node wraps which ([`_record`](sim/controller.py#L216-L235)).
- [267](sim/controller.py#L267): [`_broadcast`](sim/controller.py#L237-L253) serialises the package and sends it **once** on `_bootstrap/<branch>/lkh-rekey` (QoS 1), and reports its size next to the one-per-member baseline.

### 7.3 `LkhTree.revoke_member` — [lkh.py:158-240](../src/lkh_tree.py#L158-L240)
| Lines | What happens |
|---|---|
| [164-167](../src/lkh_tree.py#L164-L167) | Member must exist; the tree needs at least 2 members left. |
| [169-171](../src/lkh_tree.py#L169-L171) | Increase `key_version` (forward secrecy marker). |
| [173-178](../src/lkh_tree.py#L173-L178) | Collect the ids from the leaf's parent up to the root = nodes the revoked member knew. |
| [180-182](../src/lkh_tree.py#L180-L182) | Generate a fresh random key for each of them. |
| [185-193](../src/lkh_tree.py#L185-L193) | Walk the path bottom-up; for each node load its children. |
| [194-199](../src/lkh_tree.py#L194-L199) | Decide which child contains the revoked member (`revoked_child`) and which is the `sibling_child`. |
| [201-213](../src/lkh_tree.py#L201-L213) | If the sibling subtree still has members, wrap this node's new key under the **sibling's key** — using the sibling's *new* key if that node is also on the path ([203](../src/lkh_tree.py#L203)). AAD from [lkh.py:32-42](../src/lkh_tree.py#L32-L42) binds branch, target node, wrapping node and version. |
| [215-228](../src/lkh_tree.py#L215-L228) | If the revoked child is an internal node that still has other members, also wrap the new key under that child's **new** key (this is the chain used by `d1` above). |
| [230-233](../src/lkh_tree.py#L230-L233) | Install the new keys in the tree and drop the revoked member from every subtree set on the path. |
| [235-238](../src/lkh_tree.py#L235-L238) | Clear the leaf and remove the member from `member_leaf`. |
| [240](../src/lkh_tree.py#L240) | Return `(new_root_key, package)`. |

Each package entry: `{target_node_id, encrypting_node_id, key_version, nonce, ciphertext}`.

### 7.4 Device side — [device.py:255-279](sim/device.py#L255-L279) `_handle_rekey`, [lkh.py:338-372](../src/lkh_tree.py#L338-L372) `process_rekey_package`
- [device.py:260-264](sim/device.py#L260-L264): parse package; target version = highest `key_version` in it; malformed → `rekey_malformed`.
- [266-267](sim/device.py#L266-L267): already at or past this version → ignore (duplicates).
- [268-271](sim/device.py#L268-L271): version gap (missed a previous rekey) → request resync.
- [274](sim/device.py#L274): `process_rekey_package(package, target)`:
  - [lkh.py:343-345](../src/lkh_tree.py#L343-L345): copy current keys; loop until no progress.
  - [347-363](../src/lkh_tree.py#L347-L363): for each entry whose wrapping node key the client holds, try AES-GCM decrypt with the matching AAD; on success store the new key for the target node. Entries may arrive in any order because the loop repeats until nothing more can be opened — this is what lets the chain `9 → 4 → 2 → 1` resolve.
  - [367-368](../src/lkh_tree.py#L367-L368): nothing decrypted → `LkhError` (this is what the **revoked** device hits).
  - [370-372](../src/lkh_tree.py#L370-L372): commit the keys and version, return the new root.
- [275-278](sim/device.py#L275-L278): failure → `rekey_failed`, then a resync request.
- From now on `client.root_key` is the new branch root key, so topic keys and telemetry use the new key and version.

---

### 7.5 Adding a member (join) — [lkh.py:250-314](../src/lkh_tree.py#L250-L314) `add_member`

| Lines | What happens |
|---|---|
| [268-270](../src/lkh_tree.py#L268-L270) | Prefer an **empty leaf** (left by a revocation), the shallowest one. |
| [272-283](../src/lkh_tree.py#L272-L283) | Otherwise **split** the shallowest leaf: it becomes an internal node with two new children, the old member (moved down) and the newcomer. |
| [286-287](../src/lkh_tree.py#L286-L287) | Fresh leaf key (never one a previous occupant knew); increase the key version. |
| [290-294](../src/lkh_tree.py#L290-L294) | Walk from the leaf's parent to the root and give every node a new random key. This is **backward secrecy**: the newcomer cannot read earlier traffic. |
| [297-307](../src/lkh_tree.py#L297-L307) | Broadcast each new key encrypted under that node's **old** key, which only existing members hold. Skipped where only the moved member would benefit. |
| [314](../src/lkh_tree.py#L314) | Returns `(new_root, package, displaced_member)`. |

Example: `a,b,c,d` and `e` joins. Leaf of `a` (node 4) splits into nodes 8 (`a`) and 9 (`e`). Nodes 4, 2, 1 get new keys; `b`, `c`, `d` open the broadcast with the old keys they hold; `a` and `e` receive their path keys privately.

Controller side — [controller.py:270-298](sim/controller.py#L270-L298) `join`: loads the newcomer's identity public key from the provisioning volume ([277-285](sim/controller.py#L277-L285)), updates membership, then `_broadcast` sends the private path keys **first** ([250-251](sim/controller.py#L250-L251)) and the package after ([252](sim/controller.py#L252)), so the moved member learns its new leaf before it sees the broadcast. A brand-new device has no session yet; it receives its keys right after onboarding (Sections 4 and 5). New devices are created by [sim/devicehost.py](sim/devicehost.py).

## 8. Recovery — resync

A device that missed a broadcast, started late, or lost its credential asks again:
- Device: [device.py:282-293](sim/device.py#L282-L293) `_request_resync`: rate-limited to once per 5 s per branch ([284](sim/device.py#L284)); sends `"resync"` encrypted under the session key with AAD from [common.py:79-81](sim/common.py#L79-L81).
- Controller: [controller.py:190-206](sim/controller.py#L190-L206) `_handle_resync`: decrypt/verify ([199](sim/controller.py#L199)), check the device is configured for that branch ([203](sim/controller.py#L203)), then call `_send_branch_update` — which **refuses revoked devices** ([controller.py:154-156](sim/controller.py#L154-L156)) → `resync_denied`. Current members get their fresh path keys (same format as Section 5).
- Triggers: [device.py:204-205](sim/device.py#L204-L205) (no credential), [268-271](sim/device.py#L268-L271) (version gap), [332-335](sim/device.py#L332-L335) (telemetry from a newer version), [275-278](sim/device.py#L275-L278) (rekey failed).

---

## 9. Message topics and who may read them

| Topic | Direction | Payload |
|---|---|---|
| `_bootstrap/<id>/onboarding-request` | device → controller | signed ML-KEM public key |
| `_bootstrap/<id>/onboarding-response` | controller → device | signed ML-KEM ciphertext |
| `_bootstrap/<id>/branch-key-update` | controller → device | AES-GCM(session key) of path keys |
| `_bootstrap/<id>/branch-key-ack` | device → controller | AES-GCM(session key) `"installed"` |
| `_bootstrap/<id>/resync-request` | device → controller | AES-GCM(session key) `"resync"` |
| `_bootstrap/<branch>/lkh-rekey` | controller → all members | LKH package (each entry AES-GCM under a node key) |
| `<branch>/…/<sensor>` | publisher → subscribers | AES-GCM(topic key) envelope |
| `_sim/events/<source>` | everyone → dashboard | instrumentation JSON (fingerprints only, no keys) |
| `_sim/control/<id|controller|all>` | dashboard → parts | simulation commands: offline, online, restart, reset, report, netem |

Subscriptions are set up in [controller.py:78-87](sim/controller.py#L78-L87) and [device.py:105-114](sim/device.py#L105-L114).

---

## 10. Security properties — where each comes from

| Property | Mechanism | Code |
|---|---|---|
| Broker learns no plaintext/keys | all payloads AES-GCM; keys wrapped | Sections 5-7 |
| Onboarding not forgeable / MITM-proof | Ed25519 signatures over `canonical(...)` | [common.py:67-69](sim/common.py#L67-L69), [controller.py:130](sim/controller.py#L130), [device.py:214](sim/device.py#L214) |
| Post-quantum key establishment | ML-KEM-512 | [controller.py:135](sim/controller.py#L135), [device.py:215](sim/device.py#L215) |
| Topic isolation | one-way HKDF chain; topics outside the branch refused | [topic_keys.py:42-66](../src/topic_keys.py#L42-L66) |
| Message cannot be moved/relabelled | topic, sender, version, sequence in GCM AAD | [envelope:56-80](../src/message_envelope.py#L56-L80) |
| Replay protection | strictly increasing sequence per (topic, sender, version) | [envelope:30-40](../src/message_envelope.py#L30-L40), [device.py:340](sim/device.py#L340) |
| Revoked member loses access | every key on its path rotated; new keys never wrapped under keys it holds | [lkh.py:158-240](../src/lkh_tree.py#L158-L240) |
| Revoked member cannot re-obtain keys | membership check on update and resync | [controller.py:154-156](sim/controller.py#L154-L156) |
| O(log N) rekey cost | package ≤ 2·⌈log₂N⌉−1 entries | [lkh.py:185-228](../src/lkh_tree.py#L185-L228) |

## 11. Known limits of this implementation
- The tree never shrinks or rebalances: revocations leave empty leaves (reused by later joins), and a tree keeps at least 2 members.
- A join costs the private path-key messages on top of the broadcast.
- A revoked member keeps its **old** keys, so it can still read traffic captured before the revocation and can keep publishing at the old version; subscribers reject those messages as `stale_version`.
- Rekey broadcasts are authenticated only by AEAD under node keys, not signed; a forged broadcast is rejected but can trigger a rate-limited resync.
- The controller keeps all state in memory; there is no persistence or controller replication.
- Provisioning shares one volume across components, the dashboard control topics and APIs are unauthenticated, and the plaintext sample shown in the UI is a demo-only side channel (simulation shortcuts).

Line numbers will drift if the source files are edited; the function names stay valid anchors.
