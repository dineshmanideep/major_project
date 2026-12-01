# Controller and Broker Limitations — Existing Gaps and Proposed Solutions

Status on 1 December 2026. **Implemented: B3, C1 and C4.** Everything else is not started. Pick items by their ID.

Effort: **S** small, **M** medium, **L** large.

## A. Broker

| ID | Current limitation | Solution | Effort | What still remains | Status |
|---|---|---|---|---|---|
| **B1** | Anonymous: anyone can connect | Username and password per component, created by the provisioner | S–M | A compromised device can still connect as itself | Not started |
| **B2** | Anyone can publish or subscribe to any topic | Access rules (ACL): each device only its own bootstrap, control, event and branch topics; revocation removes access | M | The broker operator can ignore its own rules | Not started |
| **B3** | No size or connection limits | Set maximum packet size, connections, queued and in-flight messages | S | Floods within the limits; filling the connection slots blocks reconnecting clients | **Implemented** |
| **B4** | No per-client rate limit | As far as known, Mosquitto has none built in (check the current version). Options: a plugin, container firewall rules, or a broker with rate limiting such as EMQX | M–L | Large distributed floods | Not started |
| **B5** | Plain TCP: topic names and traffic patterns are visible | TLS with certificates; a post-quantum hybrid key exchange if the TLS library supports it (needs checking) | M | The broker itself still sees topic names | Not started |
| **B6** | Single broker; if it stops, everything stops | Reconnect with backoff, plus a second broker or a cluster | L | More moving parts | Not started |
| **B7** | Broker can drop or delay messages | Cannot be prevented. **Detect** it: signed controller heartbeat with the current key version, so devices notice missed rekeys and resync | S–M | A fully hostile broker can always block traffic | Not started |

## B. Controller: flooding and abuse

| ID | Current limitation | Solution | Effort | What still remains | Status |
|---|---|---|---|---|---|
| **C1** | Every incoming message is processed; signature checks cost CPU | **Rate limit** per device and message type (token bucket), plus a global cap; drop early on size and format | S | Without broker identities (B1, B2) the cap before authentication is shared: a sustained flood of one message type can still delay that type for everyone | **Implemented** |
| **C2** | One thread handles all messages, so a flood delays rekeys | Separate queues with priority for revocation and a bounded worker pool | M | CPU is still finite | Not started |
| **C3** | Repeated failures are only logged | Count failures, back off or block a source temporarily, show alerts on the dashboard | S | Needs B1 and B2 to know the real source | Not started |
| **C4** | No limit on management API calls | Rate limits and request timeouts; slow down failed logins | S | Limits are per client address; a distributed flood is not covered | **Implemented** |
| **C5** | No record of who did what | Append-only, hash-chained **audit log** of joins, revokes and refreshes | S | A compromised controller can stop logging | Not started |

## C. Controller: restart, availability and keys

| ID | Current limitation | Solution | Effort | What still remains | Status |
|---|---|---|---|---|---|
| **C6** | A restart loses trees and sessions | Save state **encrypted** to disk after every change and reload it | M | Needs a protected storage key | Not started |
| **C7** | After a restart, old commands, hellos and messages can be accepted once | Save the last-seen numbers and replay state (controller and devices) | S–M | Rolling back the saved file; needs protected storage | Not started |
| **C8** | Single point of failure | Standby controller sharing the encrypted state, with only one active at a time | L | Needs reliable failover | Not started |
| **C9** | A compromised controller exposes everything | Split trust (threshold keys) or a hardware security module | L | Group keys still live in the controller; fully removing this means a different protocol such as MLS | Not started |
| **C10** | Keys are plain files | Encrypt key files with a passphrase or secret supplied at start; HSM or TPM in real hardware | S–M | A running process still holds keys in memory | Not started |
| **C11** | Long-lived keys unless someone acts | **Automatic refresh** on a timer or after N messages | S | Costs one message per member | Not started |
| **C12** | The controller's own keys never change | Controller key rotation, announced and signed by the old key | M | Doesn't help if the old key was already stolen | Not started |

## D. Management traffic

| ID | Current limitation | Solution | Effort | What still remains | Status |
|---|---|---|---|---|---|
| **M1** | Tokens travel over plain HTTP | HTTPS between the management services, or a separate network the devices can't reach | S–M | A compromised host | Not started |
| **M2** | Demo plaintext endpoint is unauthenticated | Authenticate it, or add a switch that turns the demo off | S | – | Not started |
| **M3** | Onboarding challenge is unsigned | Controller signs the challenge | S | An on-path attacker can still block it | Not started |

## What cannot be fully solved

State these in the paper as assumptions.

- A **hostile broker blocking traffic**: it can be detected and replaced, but never prevented.
- A **fully compromised controller**: it holds the group keys by design.
- **Very large floods**: need network-level protection.

## Recommended bundles

| Bundle | Items | Why |
|---|---|---|
| **1. Best value** | B1, B2, B3, C1, C3, C4 | Stops most flooding and impersonation; rate limits only work well with broker identities |
| **2. Survives restarts** | C6, C7, C10, C5 | Closes the restart and replay gaps |
| **3. Detection and hygiene** | B7, C11, M2, M3 | Small changes, useful results |
| **Optional** | B5, M1, C2 | Adds transport protection |
| **Future work** | B4, B6, C8, C9, C12 | Large effort, little research value |

## Effects on the rest of the project

- **C and ESP32 code:** changes to B1, B2, B5 and C7 affect them too.
- **Formal models:** new protocol messages (B7, C12, M3) need updated ProVerif and Scyther models.
- **Trust model:** the protocol must stay secure with an untrusted broker. Broker identities and rules
  protect availability; they must not become something confidentiality depends on.
- **Paper result:** measure rekey delay and controller load under a real flood, before and after rate
  limiting.

Related: [IMPLEMENTATION.md](IMPLEMENTATION.md) and
[../formal_verification/SECURITY_FINDINGS.md](../formal_verification/SECURITY_FINDINGS.md).

## What was implemented

**C1, controller message limits** (`sim/limits.py`, `ControllerLimits`)

| Message | Maximum size | All senders (per second, burst) | One authenticated device (per second, burst) |
|---|---|---|---|
| onboarding hello | 4,096 B | 500, 1,000 | 0.5, 6 |
| onboarding request | 6,144 B | 200, 600 | 0.5, 6 |
| key acknowledgement | 1,024 B | 2,000, 4,000 | 20, 100 |
| resync request | 1,024 B | 500, 1,000 | 1, 10 |

Size and the shared cap are checked before parsing or cryptography. The per-device cap is charged only after
the sender is authenticated, so forged messages cannot use up a device's allowance. Refusals are reported at
most once a second and counted on the page.

**C4, HTTP API limits** (`LimitedServer`, `JsonHandler` in `sim/common.py`)

| Limit | Value |
|---|---|
| Requests per client address | controller 100/s (burst 300); dashboard 50/s (burst 300); others 50/s (burst 200) |
| Wrong credentials | 10, then one per 6 s (answer 429); a correct token is never blocked by this |
| Concurrent connections | 64 |
| Idle or slow client | disconnected after 10 s |
| Request body | 64 KB |

Health checks are exempt from the request limit.

**B3, broker limits** (`broker_config` in `generate.py`): message 524,288 B, packet 600,000 B, connections 300
(more for very large topologies), 20 in-flight and 10,000 queued messages and 16 MB queued per client. There is
still no per-client rate limit (B4) and no login (B1).

**Web page.** The *Rate limits* tab shows every value and count, lets the operator change or switch off the
controller and API limits, runs floods, and shows broker statistics. Broker limits are read-only there.

## Measured effect of the controller limits

Median of 5 runs, 5 devices, all containers on one host, 1 December 2026. The flood was running when timing
started; its speed is set by the attacker container.

| Test | Forged flood | Limits on | Limits off |
|---|---|---|---|
| Refresh a branch's keys | none | 3.1 ms | 3.0 ms |
| Refresh | 20,000 hellos | 2.1 ms | 2.0 ms |
| Restart a device until it holds keys | none | 36 ms | 35 ms |
| Restart | 20,000 hellos in its name | 2,778 ms | 744 ms |
| Restart | 50,000 hellos in its name | 2,734 ms | 899 ms |
| Restart | 20,000 resync requests | 34 ms | 41 ms |

- **The message limits did not make members faster here.** During a hello flood they made rejoining slower: forged
  hellos use up the shared cap of 500 per second, so the real device's hello is dropped and it retries 3 s later.
- With limits off the controller kept up with the flood, so signature checks were not the bottleneck at this rate.
- **Do not claim in the paper that rate limiting improves availability.** What is shown is a bound on the work a
  flood causes. Fixing the shared cap needs broker identities (B1, B2); raising it is a partial measure.
- The default values were chosen by estimate and are not tuned.

