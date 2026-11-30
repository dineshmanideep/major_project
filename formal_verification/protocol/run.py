#!/usr/bin/env python3
"""Run every ProVerif model and compare the results with what is expected.

  python3 run.py            # builds the Docker image if needed, runs everything

"holds" / "fails" below is what ProVerif must report. Models marked CURRENT
describe the code as it is (some queries are expected to fail because the goal
is not intended). Models marked BEFORE reproduce the original, vulnerable
design and are expected to fail.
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
    ("onboarding.pv", "CURRENT", "Onboarding (ML-KEM-512 + ML-DSA-44 + challenge)", [
        (secret("probeCtrl"), HOLDS, "controller data under the session key stays secret"),
        (secret("probeDev"), HOLDS, "device data under the session key stays secret"),
        ("event(DevKey(i,k", HOLDS, "device and controller agree on the session key"),
        ("event(CtrlAccept(dev[],p,h)) ==> event(DevRequest", HOLDS, "controller only accepts real requests"),
        ("inj-event(CtrlAccept", HOLDS, "an onboarding request cannot be replayed")]),
    ("credential.pv", "CURRENT", "Key delivery, acknowledgement, resync", [
        (secret("secretUnderRoot"), HOLDS, "delivered root key protects data"),
        ("event(DevInstall(brMotor[]", HOLDS, "device installs only keys the controller sent"),
        ("event(CtrlAck(v_2)) ==> event(DevInstall", HOLDS, "an accepted ack means the device installed the key"),
        ("event(CtrlResync(", HOLDS, "resync requests come from the device")]),
    ("revoke.pv", "CURRENT", "Revocation with signed packages (revoked member is the attacker)", [
        (secret("secretBefore"), FAILS, "revoked member cannot read traffic from BEFORE removal (not a goal)"),
        (secret("secretAfterGenuine"), HOLDS, "revoked member cannot read data under the new key"),
        (secret("secretByMember"), HOLDS, "data published by members after rekey stays secret"),
        ("event(MemberRoot", HOLDS, "members only accept a root key created by the controller")]),
    ("join_insider.pv", "CURRENT", "Join: malicious current member", [
        ("event(MemberRoot", HOLDS, "members only accept a root key created by the controller")]),
    ("join_backward.pv", "CURRENT", "Join: dishonest newcomer", [
        (secret("secretBeforeJoin"), HOLDS, "newcomer cannot read traffic from before it joined"),
        (secret("secretAfterJoin"), FAILS, "newcomer reads traffic after joining (intended)"),
        (secret("K1"), HOLDS, "newcomer does not learn the previous root key"),
        (secret("K2"), HOLDS, "newcomer does not learn the previous subgroup key")]),
    ("join_split.pv", "CURRENT", "Join by splitting a leaf: dishonest newcomer", [
        (secret("secretBeforeJoin"), HOLDS, "newcomer cannot read earlier traffic"),
        (secret("secretOldD1Channel"), HOLDS, "newcomer cannot use the moved member's old leaf key"),
        (secret("secretAfterJoin"), FAILS, "newcomer reads traffic after joining (intended)"),
        (secret("K5"), HOLDS, "old leaf key of the moved member stays secret"),
        (secret("K8"), HOLDS, "new leaf key of the moved member stays secret")]),
    ("join_collusion.pv", "CURRENT", "Join: revoked member + newcomer collude", [
        (secret("secretBeforeJoin"), HOLDS, "pooled keys cannot read the period between revoke and join")]),
    ("join_leaked_key.pv", "CURRENT", "Join after an old root key leaked", [
        (secret("secretAfterJoin"), FAILS, "a JOIN heals a leaked key (it does not: use refresh)")]),
    ("refresh.pv", "CURRENT", "Refresh after all old tree keys leaked", [
        (secret("secretAfterRefresh"), HOLDS, "traffic after a refresh is secret again"),
        (secret("K1new"), HOLDS, "the new root key stays secret")]),
    ("telemetry_outsider.pv", "CURRENT", "Signed telemetry against an outsider", [
        (secret("secretSpeed"), HOLDS, "telemetry stays secret"),
        (secret("root"), HOLDS, "root key stays secret"),
        ("event(Accepted", HOLDS, "accepted messages were sent by the claimed sensor")]),
    ("telemetry_insider.pv", "CURRENT", "Signed telemetry against a malicious group member", [
        (secret("secretSpeed"), FAILS, "a group member can read group traffic (intended)"),
        ("event(Accepted", HOLDS, "a member cannot impersonate another sensor")]),
    ("topic_isolation.pv", "CURRENT", "Holder of a sibling topic key", [
        (secret("secretSpeed"), HOLDS, "cannot read the other topic"),
        (secret("root"), HOLDS, "cannot recover the branch key"),
        ("event(Accepted", HOLDS, "cannot forge on the other topic")]),
    ("controller_binding.pv", "CURRENT", "Onboarding with a second, hostile controller", [
        ("event(CtrlAccept(spk(skC[]),", HOLDS, "the controller accepts only requests the device addressed to it")]),
    ("hello.pv", "CURRENT", "Signed onboarding hello", [
        ("event(CtrlChallenge(dev[],n_2)) ==> event(DevHello", HOLDS, "only the device itself can make the controller issue a challenge"),
        ("inj-event(CtrlChallenge", FAILS, "a recorded hello cannot be replayed (code uses a counter, not modelled)")]),
    ("control.pv", "CURRENT", "Operator-signed commands", [
        ("event(Obeyed", HOLDS, "a device obeys only commands the operator issued"),
        ("inj-event(Obeyed", FAILS, "a recorded command cannot be replayed (code checks time and number, not modelled)")]),
    ("events.pv", "CURRENT", "Authenticated dashboard events", [
        ("event(Accepted(vendor[]", HOLDS, "a compromised component cannot forge another's events"),
        ("inj-event(Accepted", FAILS, "an event cannot be replayed (code drops duplicates, not modelled)"),
        (secret("master"), HOLDS, "the master secret stays secret")]),
    ("before_controller_binding.pv", "BEFORE", "Original request naming no controller", [
        ("event(CtrlAccept(spk(skC[]),", FAILS, "the controller accepts only requests the device addressed to it")]),
    ("before_onboarding.pv", "BEFORE", "Original onboarding (kept as evidence)", [
        ("event(DevKey(i,k", FAILS, "device and controller agree on the session key"),
        ("inj-event(CtrlAccept", FAILS, "an onboarding request cannot be replayed")]),
    ("before_revoke.pv", "BEFORE", "Original revocation, unsigned packages", [
        (secret("secretByMember"), FAILS, "data published by members after rekey stays secret"),
        ("event(MemberRoot", FAILS, "members only accept a root key created by the controller")]),
    ("before_join_insider.pv", "BEFORE", "Original join, unsigned packages", [
        ("event(MemberRoot", FAILS, "members only accept a root key created by the controller")]),
    ("before_telemetry_insider.pv", "BEFORE", "Original telemetry, no publisher signatures", [
        ("event(Accepted", FAILS, "a member cannot impersonate another sensor")]),
]

# (model, text to find, leaked code inserted after it, query that must now FAIL)
CONTROLS = [
    ("onboarding.pv", "event DevRequest(dev, pk, ch);", " out(c, sk);", secret("probeDev")),
    ("onboarding.pv", "event DevRequest(dev, pk, ch);", " out(c, sk);", secret("probeCtrl")),
    ("onboarding.pv", "process\n", "    out(c, skC);\n", "event(DevKey(i,k"),
    ("credential.pv", "process ", "out(c, kS) | ", secret("secretUnderRoot")),
    ("revoke.pv", "event CtrlRoot(K1n);", " out(c, K1n);", secret("secretAfterGenuine")),
    ("revoke.pv", "event CtrlRoot(K1n);", " out(c, K1n);", secret("secretByMember")),
    ("revoke.pv", "    out(c, spk(skC));\n", "    out(c, skC);\n", "event(MemberRoot"),
    ("join_insider.pv", "    out(c, spk(skC));\n", "    out(c, skC);\n", "event(MemberRoot"),
    ("join_backward.pv", "    out(c, spk(skC));\n", "    out(c, K1);\n", secret("secretBeforeJoin")),
    ("join_collusion.pv", "    out(c, spk(skC));\n", "    out(c, K1);\n", secret("secretBeforeJoin")),
    ("join_split.pv", "    out(c, sessN);\n", "    out(c, K1);\n", secret("secretBeforeJoin")),
    ("join_split.pv", "    out(c, sessN);\n", "    out(c, K5);\n", secret("secretOldD1Channel")),
    ("refresh.pv", "    out(c, (K1, K2, K5));\n", "    out(c, sessD1);\n", secret("secretAfterRefresh")),
    ("telemetry_outsider.pv", "process\n", "    out(c, root);\n", secret("secretSpeed")),
    ("telemetry_insider.pv", "process\n", "    out(c, skA);\n", "event(Accepted"),
    ("topic_isolation.pv", "process\n", "    out(c, root);\n", secret("secretSpeed")),
    ("controller_binding.pv", "    out(c, (spk(skC), spk(skD)));\n", "    out(c, skD);\n",
     "event(CtrlAccept(spk(skC[]),"),
    ("hello.pv", "    out(c, spk(skD));\n", "    out(c, skD);\n", "event(CtrlChallenge(dev[],n_2)) ==> event(DevHello"),
    ("control.pv", "    out(c, spk(skOp));\n", "    out(c, skOp);\n", "event(Obeyed"),
    ("events.pv", "process\n", "    out(c, kdf(master, vendor));\n", "event(Accepted(vendor[]"),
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


def write_report(report, controls, total, bad) -> None:
    import datetime
    version = subprocess.run(["docker", "run", "--rm", IMAGE, "-help"], capture_output=True, text=True).stdout
    found = re.search(r"Proverif [0-9.]+[0-9]", version)
    version = found.group(0) if found else "ProVerif"
    lines = ["# ProVerif Verification Results — MP-1 Post-Quantum MQTT Group Key Management", "",
             f"*Generated by `run.py` on {datetime.date.today().isoformat()}. Do not edit by hand.*", "",
             f"**Tool:** {version}  ",
             f"**Run:** {len(MODELS)} models, {total} properties, {len(controls)} control tests — "
             + ("**every result is as expected.**" if not bad else f"**{bad} UNEXPECTED result(s).**"), "",
             "## How to read this", "",
             "- **holds**: ProVerif proved the property in this model. **fails**: it found (or could not exclude) a violation.",
             "- **Expected** is what the design intends. Some properties are *meant* to fail (for example, a new member",
             "  reads traffic after joining); the description says so.",
             "- `CURRENT` models describe the code as it is. `BEFORE` models describe the original vulnerable design.", ""]
    for wanted, heading in (("CURRENT", "## Results for the current protocol"), ("BEFORE", "## Results for the original design (evidence)")):
        lines += [heading, ""]
        for name, _, title, _ in [m for m in MODELS if m[1] == wanted]:
            lines += [f"### {title} — `{name}`", "", "| Property | Expected | Result |", "|---|---|---|"]
            lines += [f"| {text} | {exp} | {'✅' if exp == got else '❌'} **{got}** |"
                      for n, _, _, text, exp, got, _ in report if n == name]
            lines.append("")
    lines += ["## Control tests (the proofs are not empty)", "",
              "Each run leaks one key on purpose; the matching property must then fail.", "",
              "| Model | Leaked | Property that broke | Result |", "|---|---|---|---|"]
    lines += [f"| `{n}` | `{leak}` | `{q}` | {'✅' if got == FAILS else '❌'} {got} |" for n, leak, q, got in controls]
    lines += ["", "## Exact queries", "", "| Model | ProVerif query | Result |", "|---|---|---|"]
    lines += [f"| `{n}` | `{q}` | {got} |" for n, _, _, _, _, got, q in report]
    lines += ["", "## Limits", "", "See [README.md](README.md). In short: symbolic model with perfect cryptography; fixed 4-leaf",
              "trees and one operation per model; counters, time windows and duplicate removal are not proved here",
              "(they are tested in `docker_simulation/test_security.py`); the controller's key is assumed secret.", ""]
    (HERE / "PROVERIF_RESULTS.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        print("building ProVerif image (first run only)...")
        subprocess.run(f"docker build -t {IMAGE} - < '{HERE.parent / 'Dockerfile'}'", shell=True, check=True)
    bad = 0
    report, control_rows = [], []
    for name, status, title, checks in MODELS:
        results = proverif(HERE, name)
        print(f"\n[{status}] {title}  ({name})")
        for key, expected, text in checks:
            got = find(results, key)
            ok = got == expected
            bad += not ok
            print(f"  {'ok ' if ok else 'BAD'} {got:6} {text}")
            query = next((q for q, _ in results if q.startswith(key)), key)
            report.append((name, status, title, text, expected, got, query))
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
        control_rows.append((name, leak.strip(), query, got))
    total = sum(len(m[3]) for m in MODELS)
    write_report(report, control_rows, total, bad)
    print(f"\n{len(MODELS)} models, {total} properties, {len(CONTROLS)} controls: "
          + ("all results as expected" if not bad else f"{bad} UNEXPECTED result(s)"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
