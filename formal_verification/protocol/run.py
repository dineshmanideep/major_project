#!/usr/bin/env python3
"""Run every ProVerif model and compare the results with what is expected.

  python3 run.py            # builds the Docker image if needed, runs everything

"holds" / "fails" below is what ProVerif must report. Models marked CURRENT
describe the code as it is; some are EXPECTED to fail (they document real
weaknesses). Models marked PROPOSED describe fixes that are not yet in the code.
Control runs deliberately leak a key and require the secrecy proof to break,
which shows that the proofs are not empty.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = "mp1-proverif"
HOLDS, FAILS = "holds", "fails"


def secret(name):
    return f"not attacker({name}[])"


REACH = "not event(Reached"          # must be "false": the honest run is reachable

MODELS = [
    ("onboarding_current.pv", "CURRENT", "Onboarding (ML-KEM + Ed25519)", [
        (secret("probeCtrl"), HOLDS, "data sent by the controller under the session key stays secret"),
        (secret("probeDev"), HOLDS, "data sent by the device under the session key stays secret"),
        ("event(DevKey(i,k", FAILS, "device and controller agree on the session key"),
        ("event(CtrlAccept(dev[],p)) ==> event(DevRequest", HOLDS, "controller only accepts requests the device made"),
        ("inj-event(CtrlAccept", FAILS, "each request is accepted only once (no replay)")]),
    ("onboarding_fixed.pv", "PROPOSED", "Onboarding with controller challenge", [
        (secret("probeCtrl"), HOLDS, "controller data stays secret"),
        (secret("probeDev"), HOLDS, "device data stays secret"),
        ("event(DevKey(i,k", HOLDS, "device and controller agree on the session key"),
        ("event(CtrlAccept(dev[],p,h)) ==> event(DevRequest", HOLDS, "controller only accepts real requests"),
        ("inj-event(CtrlAccept", HOLDS, "no replay")]),
    ("credential.pv", "CURRENT", "Key delivery, acknowledgement, resync", [
        (secret("secretUnderRoot"), HOLDS, "delivered root key protects data"),
        ("event(DevInstall(brMotor[],v_2,k)) ==> event(CtrlSend", HOLDS, "device installs only keys the controller sent"),
        ("inj-event(DevInstall", FAILS, "a key delivery cannot be replayed within a session"),
        ("event(CtrlAck(v_2)) ==> event(DevInstall", HOLDS, "an accepted ack means the device installed the key"),
        ("event(CtrlResync) ==> event(DevResync)", HOLDS, "resync requests come from the device"),
        ("inj-event(CtrlResync)", FAILS, "a resync request cannot be replayed")]),
    ("lkh_revoke_current.pv", "CURRENT", "Revocation (revoked member is the attacker)", [
        (secret("secretBefore"), FAILS, "revoked member cannot read traffic from BEFORE removal (not a goal)"),
        (secret("secretAfterGenuine"), HOLDS, "revoked member cannot read data under the controller's new key"),
        (secret("secretByMember"), FAILS, "data published by members after rekey stays secret"),
        ("event(MemberRoot", FAILS, "members only accept a root key created by the controller")]),
    ("lkh_revoke_fixed.pv", "PROPOSED", "Revocation with signed packages", [
        (secret("secretAfterGenuine"), HOLDS, "revoked member cannot read data under the new key"),
        (secret("secretByMember"), HOLDS, "data published by members after rekey stays secret"),
        ("event(MemberRoot", HOLDS, "members only accept a root key created by the controller")]),
    ("lkh_join_backward.pv", "CURRENT", "Join: dishonest newcomer", [
        (secret("secretBeforeJoin"), HOLDS, "newcomer cannot read traffic from before it joined"),
        (secret("secretAfterJoin"), FAILS, "newcomer reads traffic after joining (intended)"),
        (secret("K1"), HOLDS, "newcomer does not learn the previous root key"),
        (secret("K2"), HOLDS, "newcomer does not learn the previous subgroup key")]),
    ("lkh_join_split.pv", "CURRENT", "Join by splitting a leaf: dishonest newcomer", [
        (secret("secretBeforeJoin"), HOLDS, "newcomer cannot read earlier traffic"),
        (secret("secretOldD1Channel"), HOLDS, "newcomer cannot use the moved member's old leaf key"),
        (secret("secretAfterJoin"), FAILS, "newcomer reads traffic after joining (intended)"),
        (secret("K5"), HOLDS, "old leaf key of the moved member stays secret"),
        (secret("K8"), HOLDS, "new leaf key of the moved member stays secret")]),
    ("lkh_join_collusion.pv", "CURRENT", "Join: revoked member + newcomer collude", [
        (secret("secretBeforeJoin"), HOLDS, "pooled keys still cannot read the period between revoke and join")]),
    ("lkh_join_leaked_key.pv", "CURRENT", "Join after an old root key leaked", [
        (secret("secretAfterJoin"), FAILS, "a join heals a leaked key (post-compromise security)")]),
    ("lkh_join_insider_current.pv", "CURRENT", "Join: malicious current member", [
        ("event(MemberRoot", FAILS, "members only accept a root key created by the controller")]),
    ("lkh_join_insider_fixed.pv", "PROPOSED", "Join with signed packages", [
        ("event(MemberRoot", HOLDS, "members only accept a root key created by the controller")]),
    ("telemetry_outsider.pv", "CURRENT", "Telemetry against an outsider", [
        (secret("secretSpeed"), HOLDS, "telemetry stays secret"),
        (secret("root"), HOLDS, "root key stays secret"),
        ("event(Accepted", HOLDS, "accepted messages were sent by the claimed sensor")]),
    ("topic_isolation.pv", "CURRENT", "Holder of a sibling topic key", [
        (secret("secretSpeed"), HOLDS, "cannot read the other topic"),
        (secret("root"), HOLDS, "cannot recover the branch key"),
        ("event(Accepted", HOLDS, "cannot forge on the other topic")]),
    ("telemetry_insider.pv", "CURRENT", "Telemetry against a malicious group member", [
        ("event(Accepted", FAILS, "a member cannot impersonate another sensor")]),
]

# (model, text to find, leaked code inserted after it, query that must now FAIL)
CONTROLS = [
    ("onboarding_current.pv", "event DevRequest(dev, pk);", " out(c, sk);", secret("probeDev")),
    ("onboarding_current.pv", "event DevRequest(dev, pk);", " out(c, sk);", secret("probeCtrl")),
    ("onboarding_fixed.pv", "event DevRequest(dev, pk, ch);", " out(c, sk);", secret("probeDev")),
    ("credential.pv", "process ", "out(c, kS) | ", secret("secretUnderRoot")),
    ("lkh_revoke_current.pv", "event CtrlRoot(K1n);", " out(c, K1n);", secret("secretAfterGenuine")),
    ("lkh_revoke_fixed.pv", "event CtrlRoot(K1n);", " out(c, K1n);", secret("secretAfterGenuine")),
    ("lkh_revoke_fixed.pv", "event CtrlRoot(K1n);", " out(c, K1n);", secret("secretByMember")),
    ("lkh_join_backward.pv", "    out(c, spk(skC));\n", "    out(c, K1);\n", secret("secretBeforeJoin")),
    ("lkh_join_collusion.pv", "    out(c, spk(skC));\n", "    out(c, K1);\n", secret("secretBeforeJoin")),
    ("lkh_join_split.pv", "    out(c, sessN);\n", "    out(c, K1);\n", secret("secretBeforeJoin")),
    ("lkh_join_split.pv", "    out(c, sessN);\n", "    out(c, K5);\n", secret("secretOldD1Channel")),
    ("telemetry_outsider.pv", "process\n", "    out(c, root);\n", secret("secretSpeed")),
    ("topic_isolation.pv", "process\n", "    out(c, root);\n", secret("secretSpeed")),
]


def proverif(directory: Path, name: str) -> list[tuple[str, str]]:
    done = subprocess.run(["docker", "run", "--rm", "-v", f"{directory}:/models:ro", IMAGE, "-lib", "lib", name],
                          capture_output=True, text=True, timeout=600)
    if "Error" in done.stdout:
        sys.exit(f"{name} did not compile:\n{done.stdout[-800:]}")
    results = []
    for line in done.stdout.splitlines():
        match = re.match(r"RESULT (.*) (is true|is false|cannot be proved)\.", line)
        if match and not line.startswith("RESULT (but"):
            verdict = {"is true": HOLDS, "is false": FAILS, "cannot be proved": "unknown"}[match.group(2)]
            results.append((match.group(1), verdict))
    return results


def find(results, key):
    if key.startswith("event("):
        hits = [v for q, v in results if q.startswith(key)]
    elif key.startswith("inj-event("):
        hits = [v for q, v in results if q.startswith(key)]
    else:
        hits = [v for q, v in results if q.startswith(key)]
    if len(hits) != 1:
        return f"query not found ({len(hits)} matches)"
    return hits[0]


def main() -> None:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        print("building ProVerif image (first run only)...")
        subprocess.run(f"docker build -t {IMAGE} - < '{HERE.parent / 'Dockerfile'}'", shell=True, check=True)
    bad = 0
    for name, status, title, checks in MODELS:
        results = proverif(HERE, name)
        print(f"\n[{status}] {title}  ({name})")
        for key, expected, text in checks:
            got = find(results, key)
            ok = got == expected
            bad += not ok
            print(f"  {'ok ' if ok else 'BAD'} {got:6} {text}")
        for query, verdict in results:
            if query.startswith(REACH):
                bad += verdict != FAILS
                print(f"  {'ok ' if verdict == FAILS else 'BAD'} sanity: the honest protocol run is reachable")
    print("\n[CONTROL] leaking a key must break the matching secrecy proof")
    import shutil
    import tempfile
    for name, anchor, leak, query in CONTROLS:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp).chmod(0o755)
            shutil.copy(HERE / "lib.pvl", tmp)
            source = (HERE / name).read_text()
            assert source.count(anchor) >= 1, (name, anchor)
            (Path(tmp) / name).write_text(source.replace(anchor, anchor + leak, 1))
            got = find(proverif(Path(tmp), name), query)
        bad += got != FAILS
        print(f"  {'ok ' if got == FAILS else 'BAD'} {name}: {query} -> {got}")
    total = sum(len(m[3]) for m in MODELS)
    print(f"\n{len(MODELS)} models, {total} properties, {len(CONTROLS)} controls: "
          + ("all results as expected" if not bad else f"{bad} UNEXPECTED result(s)"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
