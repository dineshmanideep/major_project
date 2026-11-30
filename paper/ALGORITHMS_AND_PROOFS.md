# Post-Quantum, Topic-Hierarchical Group Encryption for MQTT: Algorithms, Correctness and Security Analysis

LaTeX version: [algorithms_and_proofs.tex](algorithms_and_proofs.tex)

## 1. Notation and primitives

| Symbol | Meaning |
|---|---|
| $C$; $d,u,w,s$ | Key controller; devices |
| $b$; $t$; $\delta$ | Topic branch; topic below $b$; number of segments of $t$ below $b$ |
| $T_b$; $v$ | LKH key tree of branch $b$; its key version |
| $K_n^{v}$; $K_1^{v}$ | Key of tree node $n$ at version $v$; branch root key |
| $P_v(u)$ | Nodes on the path from the leaf of $u$ to the root at version $v$ |
| $M_v(n)$ | Members in the subtree of node $n$ at version $v$ |
| $N$, $N_{max}$, $L$, $h$ | Current members, largest membership so far, leaves, height of $T_b$ |
| $k_d$ | Session key shared by $d$ and $C$ |
| $(pk_x, sk_x)$ | ML-DSA-44 identity key pair of party $x$; $cid = SHA256(pk_C)$ |
| $D_b$ | Publisher directory: sender → (topic, verification key) |

**Primitives.** ML-KEM-512 [1] as (KeyGen, Encaps, Decaps); ML-DSA-44 [2] as (Sign, Vrfy);
AES-256-GCM [3] as $Seal_K(N,A,P)$ and $Open_K(N,A,C)$ with a random 96-bit nonce $N$ and associated data
$A$; HKDF-SHA-256 [4]; and $F_K(x)$ = HMAC-SHA256$(K,x)$ [5].

**Encodings.** For a label ℓ without zero bytes and a value $x$ built from strings, integers, lists and maps,
`⟨ℓ, x⟩ = "MP1-PQ-v2" ‖ 0 ‖ ℓ ‖ 0 ‖ J(x)`, where $J$ is canonical JSON (sorted keys, no whitespace, ASCII).
With `[y]m` the m-byte big-endian form of y, and `len(y) = [|y|]2 ‖ y`:

```
A_wrap(b,i,j,v) = "MP1-LKH-REKEY-v1" ‖ len(b) ‖ [i]4 ‖ [j]4 ‖ [v]8
A_msg(t,s,v,q)  = "MP1-MSG-v1" ‖ len(t) ‖ len(s) ‖ [v]8 ‖ [q]8
```

## 2. System model, threat model and goals

Entities are one controller $C$, devices (publishers, subscribers or both) and an MQTT broker. Each branch $b$
has an independent binary key tree $T_b$ in the logical key hierarchy (LKH) style [6, 7]. Identity keys are
generated at provisioning; every device receives $pk_C$ and $C$ receives every device public key over a
trusted channel.

**Adversary.** A quantum polynomial-time adversary with classical access to honest parties controls the broker
and the network: it reads, drops, delays, reorders, modifies and injects messages. It may *corrupt* devices,
obtaining every secret they ever hold. $C$ is trusted, keeps its state for the lifetime of the analysis (no
restart), and all parties have good randomness. Denial of service by blocking traffic is out of reach of any
end-to-end protocol and is not a security goal. The simulation's management interface and instrumentation
(which publishes truncated key fingerprints and demonstration plaintexts) are not part of the protocol
analysed here.

**Goals.**

- **G1** authenticated onboarding with secret session keys
- **G2** only keys chosen by $C$ are installed
- **G3** confidentiality against non-members, including *forward secrecy* (removed members read nothing new)
  and *backward secrecy* (new members read nothing old), also under collusion
- **G4** recovery from leaked tree keys
- **G5** topic-key isolation
- **G6** publisher authentication, even against group members
- **G7** replay rejection

## 3. Algorithms

### 3.1 Topic keys

```
Algorithm 1  TopicKey(K1, b, t)
 1: if t is not b or a descendant of b, or has empty or wildcard segments then return ⊥
 2: K ← K1; let x1..xδ be the segments of t below b
 3: for i = 1..δ do K ← F_K("MP1-TOPIC-KDF-v1" ‖ len(xi) ‖ 0x01)
 4: return K                                   ▷ one block of HKDF-Expand per level
```

### 3.2 Tree construction

```
Algorithm 2  BuildTree(b, U), |U| ≥ 2
 1: create one leaf per u ∈ U (sorted), each with K ←$ {0,1}^256
 2: while more than one node remains on the level do
      pair adjacent nodes under a new parent with a fresh random key; an unpaired node moves up unchanged
 3: number the nodes breadth-first from the root = 1; v ← 1
```

### 3.3 Onboarding and key delivery

```
Algorithm 3  Onboard(d, C)
 1: d (once per boot): (ek, dk) ← KeyGen()
 2: d → C: (d, τ, σ0 = Sign_skd ⟨onboard-hello, {d, cid, τ}⟩), τ strictly increasing
 3: C: if τ ≤ seen[d] or σ0 invalid or the rate limit refuses then abort
 4: C: seen[d] ← τ; c ←$ {0,1}^192, valid once for 60 s (at most 8 pending)
 5: C → d: c                                                        ▷ unsigned
 6: d → C: (c, ek, σ1 = Sign_skd ⟨onboard-request, {d, c, ek, cid}⟩)
 7: C: verify σ1; remove c from the pending set; abort if c was unknown, used or expired
 8: C: (ct, ss) ← Encaps(ek); k_d ← HKDF(ss, info = ⟨session, [d, c]⟩); reset counters of d
 9: C → d: (c, ct, σ2 = Sign_skC ⟨onboard-response, {d, c, ek, ct}⟩)
10: d: if c is not the pending challenge or σ2 invalid then abort
11: d: k_d ← HKDF(Decaps(dk, ct), info = ⟨session, [d, c]⟩); reset counters
12: C: for each branch b of d do SendPath(d, b)
```

```
Algorithm 4  SendPath(d, b) at C, and installation at d
 1: C: if d has no session or d ∉ M_v(1) then refuse
 2: C: ctr_d ← ctr_d + 1; B ← ({(n, K_n^v) : n ∈ P_v(d)}, D_b)
 3: C → d: Seal_kd(N, ⟨session-update, [d, b, ctr_d]⟩ ‖ [v]8, B)  together with (b, v, ctr_d)
 4: d: decrypt; reject if it fails or ctr_d does not exceed the last accepted counter
 5: d: if d holds no state for b, or v ≥ held version, then install path keys, version v and D_b
 6: d → C: Seal_kd(N', ⟨session-ack, [d, b, v]⟩, "installed")
```

### 3.4 Membership changes

`Wrap(i ← j; K, K', v)` is the entry `(i, j, v, N, Seal_K(N, A_wrap(b,i,j,v), K'))`: the new key K' of node i
under the key K of node j.

```
Algorithm 5  Revoke(b, w) at C
 1: if w ∉ M_v(1) or N ≤ 2 then abort
 2: v ← v + 1; let n1..nk be the ancestors of w's leaf, bottom-up (nk = 1)
 3: draw fresh keys K'_ni for all i; E ← [ ]
 4: for i = 1..k do
 5:    let c be the child of ni towards w, s the other child
 6:    if s has members then append Wrap(ni ← s; K_s, K'_ni, v)
 7:    if c has members other than w then append Wrap(ni ← c; K'_c, K'_ni, v)
 8: install the new keys; remove w; mark its leaf empty
 9: broadcast Signed(b, v, E, removed = {w})
```

```
Algorithm 6  Join(b, u) at C
 1: if u ∈ M_v(1) then abort
 2: if an empty leaf exists then ℓ ← the one of least (depth, id); x ← ⊥
 3: else take the leaf p of least (depth, id), occupied by x; give p two new children
         m (for x, fresh key) and ℓ (for u)
 4: draw a fresh key for ℓ; v ← v + 1; E ← [ ]
 5: for each ancestor n of ℓ, bottom-up do
 6:    K'_n ←$ {0,1}^256
 7:    if n has a member other than x (before adding u) then append Wrap(n ← n; K_n, K'_n, v)
 8:    K_n ← K'_n
 9: add u at ℓ
10: for y ∈ {x, u} \ {⊥} do SendPath(y, b)                    ▷ u: after onboarding
11: broadcast Signed(b, v, E, added = {u's publisher entry, if any})
```

```
Algorithm 7  Refresh(b) at C
 1: draw a fresh key for EVERY node of T_b; v ← v + 1
 2: for each u ∈ M_v(1) do SendPath(u, b)        ▷ nothing is wrapped under old tree keys
```

`Signed(b, v, E, Δ)` is the content `m = (b, v, E, Δ)` together with `σ = Sign_skC ⟨rekey, m⟩`.

```
Algorithm 8  ProcessRekey(d, b, (m, σ))
 1: if σ is invalid under pk_C, or m is malformed, names another branch, or has an entry whose
       version differs from v' = m.v then reject
 2: if v' < v_d then ignore
 3: apply the directory changes Δ to D_b
 4: if v' = v_d then stop                                    ▷ keys already installed
 5: if v' ≠ v_d + 1 then Resync(d, b) and stop
 6: H ← copy of held path keys; U ← ∅
 7: repeat for each (i, j, v', N, C) ∈ E with i ∉ U and j ∈ H do
 8:    if P ← Open_H[j](N, A_wrap(b,i,j,v'), C) ≠ ⊥ then H[i] ← P; U ← U ∪ {i}
 9: until a full pass adds nothing
10: if 1 ∉ U then Resync(d, b) else install H and v_d ← v'
```

```
Algorithm 9  Resync(d, b)
 1: d (at most once per 5 s and branch): r ← r + 1; send Seal_kd(N, ⟨session-resync, [d,b,r]⟩, "resync")
 2: C: verify; reject if r does not exceed the last seen counter or the rate limit refuses
 3: C: if b is a branch of d then SendPath(d, b)             ▷ refused for removed members
```

### 3.5 Telemetry

```
Algorithm 10  Publish(s, b, t, M)
 1: q ← q + 1; K_t ← TopicKey(K1^v, b, t); N ←$ {0,1}^96
 2: (C, tag) ← Seal_Kt(N, A_msg(t,s,v,q), M)
 3: e ← (1, v, q, s, N, C, tag); publish (e, Sign_sks ⟨telemetry, {t, e}⟩) on t
```

```
Algorithm 11  Receive(d, t, (e, σ))
 1: if e.v > v_d then reject and Resync;  if e.v < v_d then reject
 2: if e.s ∉ D_b or D_b[e.s].topic ≠ t then reject
 3: if σ is invalid under D_b[e.s].pk on ⟨telemetry, {t, e}⟩ then reject
 4: M ← Open_TopicKey(K1^vd, b, t)(e.N, A_msg(t, e.s, e.v, e.q), e.C ‖ e.tag); reject if ⊥
 5: if e.q ≤ last[t, e.s, e.v] then reject, else last[t, e.s, e.v] ← e.q; return M
```

### 3.6 Admission control at the controller

```
Algorithm 12  Admit(type, msg)
 1: drop if |msg| exceeds the size cap of its type
 2: drop if the shared token bucket of the type is empty      ▷ before parsing and cryptography
 3: authenticate the sender d (signature or session-key decryption); apply freshness checks
 4: drop if the bucket of (d, type) is empty; otherwise process
```

A bucket with rate $r$ and burst $B$ starts with $B$ tokens, gains $r$ per second up to $B$, and admits a
message only by removing one token.

## 4. Correctness

**Lemma 1 (Tree shape).** $T_b$ is a full binary tree with $2L-1$ nodes, $L \le N_{max}$, and height
$h \le \lceil \log_2 L \rceil \le \lceil \log_2 N_{max} \rceil$.

*Proof.* BuildTree creates $|U|$ leaves, every parent has two children, and each level has $\lceil m/2 \rceil$
nodes after one with $m$, so $h \le \lceil \log_2 L \rceil$ with $L = |U|$. Revoke and Refresh do not change
the shape. Join changes it only when there is no empty leaf, that is $L = N$; it then replaces one leaf by an
internal node with two leaves, so the tree stays full, $L$ becomes $N+1 \le N_{max}$, and the node count remains
$2L-1$. Let $H$ be the old height and split a leaf of minimum depth $d_{min}$. If $d_{min} < H$, the height
stays $H \le \lceil \log_2 L \rceil \le \lceil \log_2 (L+1) \rceil$. If $d_{min} = H$, all leaves have depth
$H$, so the full tree is perfect with $L = 2^H$; the new height is $H+1 = \lceil \log_2 (2^H+1) \rceil$ for
$H \ge 1$. ∎

The bound is in $N_{max}$: the tree does not shrink after removals.

**Theorem 1 (Correctness of revocation).** Let $d \ne w$ hold exactly its path keys at version $v$. After
Revoke$(b,w)$, ProcessRekey on the genuine broadcast leaves $d$ with exactly its path keys at version $v+1$.
The broadcast has at most $2k-1 \le 2h-1$ entries, where $k$ is the depth of $w$'s leaf, and $d$ performs at
most $h$ successful decryptions.

*Proof.* The shape is unchanged, so $P_{v+1}(d) = P_v(d)$. Let $a = n_\alpha$ be the lowest common ancestor
of $d$ and $w$. Nodes of $P(d)$ below $a$ are not ancestors of $w$: their keys are unchanged and no entry
targets them. We show by induction on $i \ge \alpha$ that $d$ obtains $K'_{n_i}$. For $i = \alpha$, $d$ lies in
the subtree of the sibling $s$, so $s$ has members and Wrap$(a \leftarrow s)$ is present; $K_s$ is unchanged and
held by $d$, so decryption succeeds. For $i > \alpha$, $d$ lies under the child $c = n_{i-1}$ on $w$'s side, so
$c$ has a member other than $w$ and Wrap$(n_i \leftarrow c; K'_c, K'_{n_i})$ is present; by induction $d$ holds
$K'_c$. (An attempt with the old key of $c$, if made first, fails except with negligible probability, and the
entry is retried on the next pass.) No entry targeting a node outside $P(d)$ can be opened, since it is wrapped
under a node key that $d$ does not hold. Each successful pass enlarges $U$, so the loop terminates, with
$1 \in U$. Finally, each $n_i$ contributes at most two entries and $n_1$ at most one, because its child towards
$w$ is $w$'s leaf. Entries are listed bottom-up, so one pass suffices for a genuine broadcast. ∎

**Theorem 2 (Correctness of join).** Let $d$ hold exactly its path keys at version $v$, with
$d \notin$ {x, u}. After processing the broadcast of Join$(b,u)$, $d$ holds exactly its path keys at $v+1$.
The broadcast has at most $h' \le h$ entries, where $h'$ is the depth of ℓ and $h$ the new height, and at most
two private messages are sent.

*Proof.* $d$ was not moved, so its path is unchanged. Only ancestors of ℓ receive new keys. For each such
$n \in P(d)$, $d$ is a member under $n$ other than $x$, so Wrap$(n \leftarrow n; K_n, K'_n)$ is present and $d$
holds $K_n$. The root is an ancestor of ℓ and lies on $P(d)$, hence $1 \in U$. Other keys on $P(d)$ are
unchanged. The counts follow from the loop (one entry per ancestor) and from the set {x, u}. ∎

**Proposition 1 (Convergence).** A member with a valid session that learns it is behind (a version gap, a
failed rekey, or a message with a higher version) obtains the current path keys, provided its resync request
and the reply are eventually delivered. The joining and the moved member obtain theirs by SendPath, whatever
the delivery order of broadcast and private message.

*Proof.* Resync carries a fresh counter and is answered by SendPath with the current keys. A private update is
installed when its version is at least the held one, so it overrides whatever the broadcast produced at the
same version; a broadcast arriving afterwards with that version changes no keys. After Refresh, correctness is
that of SendPath. ∎

A member that receives neither a later broadcast nor a later message cannot know it is behind.

## 5. Security analysis

### 5.1 Assumptions

- **A1.** ML-DSA-44 is existentially unforgeable under chosen-message attack (EUF-CMA); advantage $\varepsilon_{sig}$.
- **A2.** ML-KEM-512 is IND-CCA secure; advantage $\varepsilon_{kem}$.
- **A3.** HKDF-SHA-256 applied to a uniform secret gives pseudorandom output; advantage $\varepsilon_{kdf}$.
- **A4 (joint AEAD/PRF security).** For uniform $K$, an adversary with oracles for $Seal_K$ (random nonces),
  $Open_K$ and $F_K$ cannot distinguish them from an oracle that encrypts zeros of the same length, one that
  rejects every ciphertext it did not produce, and a random function; advantage $\varepsilon_J$ (it includes the
  nonce-collision term, about $q^2/2^{97}$ for $q$ encryptions under one key).

A4 is needed because a root key (and an inner topic key) is used both as an AES-GCM key and as an HMAC key. It
is stronger than the separate standard assumptions; deriving a distinct wrapping key would remove the need for
it.

**Lemma 2 (Domain separation).** (ℓ, x) ↦ ⟨ℓ, x⟩, $A_{wrap}$ and $A_{msg}$ are injective. Hence a signature or
ciphertext made for one purpose or context does not verify for another.

*Proof.* ℓ contains no zero byte, so it is delimited, and canonical JSON determines $x$. In both
associated-data formats the domain string is fixed and every other field has a fixed length or a length
prefix. ∎

### 5.2 Onboarding and key authenticity

**Theorem 3 (Authenticated onboarding).** For honest $d$ and $C$, except with probability at most

$$\varepsilon_{onb} \le q_c^2/2^{193} + (n_d+1)\varepsilon_{sig} + q_s(\varepsilon_{kem}+\varepsilon_{kdf})$$

(for $q_c$ challenges, $n_d$ devices and $q_s$ encapsulations): **(a)** $C$ accepts only requests that $d$
created for this controller, at most one per challenge; **(b)** if $d$ accepts $k_d$ for challenge $c$, then
$C$ computed the same $k_d$ for $(d,c)$; **(c)** $k_d$ is indistinguishable from random.

*Proof.* By a sequence of games. $G_1$ aborts if two challenges collide. $G_2$ aborts if $C$ accepts a
signature under $pk_d$ on a string $d$ never signed; a difference yields a forger. By Lemma 2 an accepted
request was therefore created by $d$ with this $c$, $ek$ and $cid$; $c$ is removed on first acceptance, giving
(a). $G_3$ aborts on the analogous forgery under $pk_C$; then the $(ct,c,ek)$ accepted by $d$ was signed by
$C$, which signs one response per challenge, and correctness of ML-KEM gives (b) up to its negligible
decapsulation failure probability (absorbed in $\varepsilon_{kem}$). $G_4$ replaces, one at a time, each shared
secret encapsulated to an honest $ek$ by a random string; the reduction needs decapsulation only for
ciphertexts that $C$ produced, which it generated itself or obtains from the IND-CCA oracle. $G_5$ replaces each
HKDF output by a random key, giving (c). ∎

**Theorem 4 (Key authenticity).** An honest member installs for $(b,v)$ only the keys and directory changes
that $C$ produced for $(b,v)$, except with probability
$\varepsilon_{auth} = \varepsilon_{onb} + \varepsilon_{sig} + n_d \varepsilon_J$. In particular no group member,
current or removed, can make another member accept a key of its choice.

*Proof.* Induction on installations. *Private update:* by Theorem 3 only $C$ and $d$ know $k_d$, and $d$ never
encrypts under the `session-update` label; ciphertext integrity and Lemma 2 imply $C$ created it for this
$(d,b,ctr,v)$, and the counter excludes replay. *Broadcast:* a valid signature on ⟨rekey, m⟩ was made by $C$,
which signs exactly one such message per $(b,v)$ since versions only increase. The entries are therefore
genuine, the keys used to open them are genuine by induction, and decryption returns the keys $C$ wrapped.
Membership of the signer in the group is irrelevant: group keys do not allow signing for $C$. ∎

### 5.3 Confidentiality

**Definition 1 (Selective group confidentiality).** The adversary first fixes the sequence of membership
operations, the set $Q$ of corrupted devices, a branch $b$, a version $v^*$ and a topic $t$, such that no device
in $Q$ is a member of $b$ at $v^*$. It then runs the protocol, controlling the network, and finally submits
equal-length $M_0, M_1$ to be published on $t$ under version $v^*$ by an honest publisher. It wins by guessing
which was encrypted.

For this schedule define the **wrap graph**: a directed edge κ → κ' whenever some message encrypts κ' under κ.
Its vertices are session keys and node keys. Let $Anc$ be the set of keys from which $K_1^{v^*}$ is reachable,
together with $K_1^{v^*}$ itself. For a node key κ let $H(\kappa)$ be the devices that are ever given κ by the
protocol, and $M(\kappa)$ the membership of its node's subtree while κ is current and that subtree is not empty.

**Lemma 3 (Key holders).** Every membership change of a subtree that still has, or gains, a member replaces that
node's key. Hence for every node key that is used while its subtree has members, $M(\kappa)$ is well defined
(constant) and $H(\kappa) \subseteq M(\kappa)$.

*Proof.* Revoke removes $w$ only from the subtrees of its leaf and ancestors; all ancestors get new keys, and
the leaf's key is not used while the leaf is empty. Join adds $u$ only to the subtrees of ℓ and its ancestors,
all of which get fresh keys. Moving $x$ from $p$ to $m$ leaves $x$ in the subtree of $p$ (whose key is replaced
as an ancestor of ℓ), and $m$ has a fresh key. Refresh replaces all keys. A key is delivered only to devices in
its node's subtree at that time. ∎

**Lemma 4 (No corrupted ancestor).** The wrap graph is acyclic, no device in $Q$ holds any node key in $Anc$,
and every session key in $Anc$ belongs to a device outside $Q$.

*Proof.* Every edge goes from a session key, from a key that existed before the operation, or from a new key of
a child to a new key of its parent, so there is no cycle. For an edge κ → κ' between node keys we show
$M(\kappa) \subseteq M(\kappa')$. Sibling entry in Revoke: the subtree of $s$ does not contain $w$, so its
members remain under the parent. Child entry: the members under $c$ after the removal are among those under the
parent. Entry in Join: the members under $n$ before the join are among those after it. By transitivity along a
path ending in $K_1^{v^*}$, and by Lemma 3,
$H(\kappa) \subseteq M(\kappa) \subseteq M(K_1^{v^*}) = M_{v^*}(1)$, and this set is disjoint from $Q$. A session
key $k_d$ has an edge to κ' only if $d \in M(\kappa')$, so likewise $d \in M_{v^*}(1)$ and $d \notin Q$. ∎

**Theorem 5 (Group confidentiality).** For every adversary of Definition 1,

$$Adv^{conf} \le 2 (\varepsilon_{onb} + \varepsilon_{auth} + (|Anc_+| + \delta + 1) \varepsilon_J)$$

where $Anc_+$ is $Anc$ including session keys.

*Proof.* First replace the session keys of honest devices by independent random keys (Theorem 3) and exclude
the events of Theorem 4. Order $Anc_+$ topologically, which is possible by Lemma 4, and process the keys
$\kappa_1, \dots, \kappa_m = K_1^{v^*}$ in this order. When $\kappa_i$ is processed, every ciphertext carrying it
is under an earlier key of $Anc_+$ and has already been replaced by an encryption of zeros; by Lemma 4 no
corrupted device holds it. So $\kappa_i$ is a uniform key used only inside the oracles of A4, and we replace
every encryption under it by an encryption of zeros (and, for the root, $F_{\kappa_i}$ by a random function).
The reduction chooses all other keys itself, gives honest devices their intended state directly, and answers
decryptions with the oracle. Each step costs $\varepsilon_J$. Now $K_1^{v^*}$ appears nowhere, so the first
topic-level key is uniform; repeating the step along the δ levels makes $K_t$ uniform and independent of the
view. One last application shows that the challenge ciphertext hides $M_b$. The factor 2 accounts for
performing the chain on both challenge messages. ∎

**Corollary 1 (Forward and backward secrecy, collusion).** A removed member reads nothing published under later
versions in which it is not a member; a newcomer reads nothing published under versions before its admission;
any coalition of such devices, none of them a member at $v^*$, learns nothing about traffic of $v^*$.

*Proof.* Each case satisfies the condition on $Q$ in Definition 1; apply Theorem 5. ∎

> **Scope.** Forward secrecy concerns messages that publishers encrypt *after installing* the new version. A
> publisher that has not yet received the rekey (for instance because the broker withholds it) still uses the
> old key, which the removed member can read. A device that remains a member and is corrupted reads everything
> its group reads.

**Corollary 2 (Healing by refresh).** Suppose all tree keys of versions ≤ $v$ leak, but no session key of a
current member. Then the guarantee of Theorem 5 holds again for every version at or after a Refresh performed
after $v$.

*Proof.* A refresh makes every node key fresh and sends it only under session keys. Later operations wrap only
under keys current at their time. Hence no leaked key lies in $Anc$ for a later version. ∎

A join does **not** heal: it sends the new key of a node under that node's old key, so a leaked $K_1^{v}$
reveals $K_1^{v+1}$ after a join.

**Theorem 6 (Topic isolation).** Let $t_1, t_2$ be topics of $b$, neither a prefix of the other. Given only the
key of $t_1$ and keys derived from it, an adversary cannot distinguish the key of $t_2$ from random or obtain
the key of an ancestor, except with advantage $O(\delta \varepsilon_J)$.

*Proof.* Let $a$ be the longest common prefix, and $x_1 \ne x_2$ the next segments towards $t_1, t_2$. By A4 the
keys on the path from $b$ down to $a$ can be replaced successively by random functions. The two children of $a$
are the values of a random function on the distinct inputs encoding $x_1$ and $x_2$, hence independent;
continuing down to $t_2$ keeps its key independent of the key of $t_1$. ∎

In the present deployment every member holds the root key; isolation applies to parties given only a sub-topic
key.

### 5.4 Authentication and replay

**Theorem 7 (Publisher authentication).** If an honest receiver accepts $(t,e)$ with $e.s = s$ for an honest
$s$, then $s$ published exactly $(t,e)$, except with probability $\varepsilon_{sig} + \varepsilon_{auth}$. This
holds even if the adversary controls the broker and knows all group keys. Moreover, once the receiver has
installed a version at which $w$ is removed, it accepts nothing from $w$.

*Proof.* By Theorem 4, $D_b[s]$ holds the genuine key $pk_s$ and topic of $s$. Acceptance requires a signature
under $pk_s$ on ⟨telemetry, {t, e}⟩; if $s$ never signed it, this is a forgery, and by Lemma 2 no signature of
another type can be reused. The removal of $w$ deletes $D_b[w]$, older versions are rejected, and $w$ cannot
sign as another publisher. ∎

**Proposition 2 (Replay rejection).** Between two restarts, a receiver accepts each tuple $(t,s,v,q)$ at most
once. Private updates and resync requests are accepted at most once per session.

*Proof.* Each acceptance requires a number strictly greater than the stored one and then stores it; the stored
value never decreases. Changing $q$, $v$, $s$ or $t$ breaks the signature (Theorem 7). Counters are bound into
the associated data of session messages. ∎

The state is in memory: after a restart one captured message may be accepted again.

### 5.5 Availability

**Proposition 3 (Bounded work and isolation of buckets).** **(a)** In any interval of length $T$ at most $B+rT$
messages of a type pass its shared bucket, which bounds the cryptographic work caused by floods. **(b)** Forged
messages never consume the bucket of a device $d$, and each genuine hello, onboarding request or resync request
of $d$ consumes at most one of its tokens, even if replayed.

*Proof.* (a) At most $B$ tokens are present at the start, at most $rT$ are added, and each admission removes
one. (b) The device bucket is charged only after authentication, which a forger passes with negligible
probability. A hello is charged only if its number is new, and the number is stored on admission; a request
consumes its single-use challenge before the charge; a resync stores its counter before the charge. ∎

**Not covered:** acknowledgements have no replay check, so replayed genuine acknowledgements can consume that
device's acknowledgement bucket (they affect only bookkeeping, not membership or keys); and a sustained flood
can exhaust the shared bucket of a type, delaying that type for all devices.

## 6. Complexity

$P$ is the number of publishers on the branch, $h \le \lceil \log_2 N_{max} \rceil$.

| Operation | Controller | Messages | Each other member |
|---|---|---|---|
| Revoke | ≤ 2h−1 AEAD, 1 sign | 1 broadcast, ≤ 2h−1 entries | 1 verify, ≤ h AEAD |
| Join | ≤ h+2 AEAD, 1 sign | 1 broadcast (≤ h entries), ≤ 2 private | 1 verify, ≤ h AEAD |
| Refresh | N AEAD | N private, each O(h+P) | 1 AEAD |
| One-per-member baseline | O(N) AEAD | O(N) | 1 AEAD |
| Onboarding | 2 verify, 1 Encaps, 1 sign | 4, then one private per branch | device: 2 sign, 1 verify, 1 Decaps |
| Publish / receive | – | + 2420 bytes of signature | 1 sign / 1 verify, δ HMAC, 1 AEAD |

**Storage:** $C$ keeps $2L-1$ node keys per branch; a member keeps at most $h+1$ node keys and $P$ public keys.

**Sizes (bytes):** ML-KEM-512 public key 800 and ciphertext 768; ML-DSA-44 public key 1312 and signature 2420;
wrapped key 48 plus a 12-byte nonce (before Base64 and JSON). Private updates carry the publisher directory, so
their size grows with $P$.

## 7. Automated verification

ProVerif 2.05 [9]: 21 models, 50 queries and 20 control tests, all with the expected result. Scyther 1.3.0 [10]:
15 models, 120 claims and 9 control tests, all as expected. These are symbolic analyses with perfect
cryptography and bounded models (for example, fixed four-leaf trees and one operation per model). Counters and
time windows are not proved there; Scyther reports a replay of the signed hello because it cannot express the
increasing counter. They complement, and do not mechanise, the proofs above.

## 8. Limitations

- The confidentiality theorem is *selective*. Adaptive security of tree-based group key schemes needs further
  techniques and incurs larger losses [8].
- The proofs are pen-and-paper reductions relying on A4.
- $C$ is trusted and a single point of failure; restarts are outside the model.
- No forward secrecy against corruption of a device that was a member: its keys, including those derived from
  its per-boot KEM key, expose the traffic of its membership period.
- Metadata (topics, sizes, timing, membership changes) is visible to the broker.
- The onboarding challenge is unsigned, so an on-path attacker can delay onboarding.
- The tree height depends on the largest membership reached.

## References

1. NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, FIPS 203, 2024.
2. NIST, *Module-Lattice-Based Digital Signature Standard*, FIPS 204, 2024.
3. M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, 2007.
4. H. Krawczyk and P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, RFC 5869, 2010.
5. H. Krawczyk, M. Bellare and R. Canetti, *HMAC: Keyed-Hashing for Message Authentication*, RFC 2104, 1997.
6. C. K. Wong, M. Gouda and S. S. Lam, "Secure group communications using key graphs," *IEEE/ACM Trans. Netw.*, 8(1):16–30, 2000.
7. D. Wallner, E. Harder and R. Agee, *Key Management for Multicast: Issues and Architectures*, RFC 2627, 1999.
8. S. Panjwani, "Tackling adaptive corruptions in multicast encryption protocols," *TCC 2007*, LNCS 4392, pp. 21–40.
9. B. Blanchet, "Modeling and verifying security protocols with the applied pi calculus and ProVerif," *Found. Trends Priv. Secur.*, 1(1–2):1–135, 2016.
10. C. Cremers, "The Scyther tool: verification, falsification, and analysis of security protocols," *CAV 2008*, LNCS 5123, pp. 414–418.
