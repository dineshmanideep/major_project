#!/usr/bin/env python3
"""Run every Scyther model, compare with the expected results, and write SCYTHER_RESULTS.md.

  python3 run.py          # builds the Docker image if needed
"""
from __future__ import annotations

import datetime
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODELS_DIR = HERE / "models"
IMAGE = "mp1-scyther"
BOUND = "--max-runs=7"
OK, FAIL = "Ok", "Fail"

MEANING = {"Secret": "the value stays secret", "Alive": "the partner really took part",
           "Weakagree": "the partner took part and meant to talk to us", "Niagree": "both agree on every message",
           "Nisynch": "messages happened as intended, in order", "Reachable": "sanity: the honest run is possible"}


def every(role: str, claims: str, expected: str = OK) -> dict:
    return {f"{role},{claim}": expected for claim in claims.split()}


# (file, group, title, {"Role,Claim_label": expected}, note)
MODELS = [
    ("onboarding.spdl", "CURRENT", "Onboarding and first key delivery, as implemented", {
        **every("D", "Secret_D1 Secret_D2 Alive_D3 Weakagree_D4 Reachable_D7"), **every("D", "Niagree_D5 Nisynch_D6", FAIL),
        **every("C", "Secret_C1 Secret_C2 Alive_C3 Weakagree_C4 Reachable_C7"),
        **every("C", "Niagree_C5 Nisynch_C6", FAIL)},
     "Secrecy and weak agreement hold. The four agreement failures come from one cause: Scyther cannot express "
     "the code's increasing counter, so it replays the signed hello. Without the hello every claim holds."),
    ("key_delivery.spdl", "CURRENT", "Branch-key delivery, acknowledgement, resync", {
        **every("C", "Secret_C1 Alive_C2 Niagree_C3 Nisynch_C4 Reachable_C5"),
        **every("D", "Secret_D1 Niagree_D2 Nisynch_D3 Reachable_D4"),
        # second protocol in the same file: resync request
        "D,Reachable_D1": OK, **every("C", "Alive_C1 Niagree_C2 Reachable_C3")},
     "`D,Reachable_D1` and `C,*_C1`–`C3` listed last belong to the resync protocol in the same file."),
    ("rekey_revoke.spdl", "CURRENT", "Signed revocation broadcast", {
        **every("C", "Secret_C1 Reachable_C2"),
        **every("M", "Secret_M1 Alive_M2 Niagree_M3 Nisynch_M4 Reachable_M5")}, ""),
    ("refresh.spdl", "CURRENT", "Refresh after the old group key was stolen", {
        **every("C", "Secret_C1 Reachable_C2"), **every("M", "Secret_M1 Niagree_M2 Reachable_M3")}, ""),
    ("rekey_insider.spdl", "CURRENT", "Signed join broadcast against an insider", {
        **every("C", "Reachable_C1"), **every("M", "Alive_M1 Reachable_M4"),
        **every("M", "Niagree_M2 Nisynch_M3 Secret_M5", FAIL)},
     "Secrecy is not expected (an insider holds the old key). Agreement fails because the broadcast names no "
     "receiver; see the audience diagnostic, where it holds."),
    ("telemetry_outsider.spdl", "CURRENT", "Signed telemetry against an outsider", {
        **every("P", "Secret_P1 Reachable_P2"),
        **every("S", "Secret_S1 Alive_S2 Niagree_S3 Nisynch_S4 Reachable_S5")}, ""),
    ("telemetry_insider.spdl", "CURRENT", "Signed telemetry against a malicious member", {
        **every("P", "Reachable_P1"), **every("S", "Alive_S1 Reachable_S4"), **every("S", "Niagree_S2 Nisynch_S3", FAIL)},
     "The failing trace delivers a genuine message to a different subscriber, which is normal for a broadcast. "
     "The sender is not forged: see the audience diagnostic."),
    ("management.spdl", "CURRENT", "Operator-signed commands and authenticated events", {
        "O,Reachable_O1": OK, **every("D", "Alive_D1 Niagree_D2 Nisynch_D3 Reachable_D4 Reachable_D1"),
        **every("B", "Alive_B1 Niagree_B2 Nisynch_B3 Reachable_B4")},
     "Non-injective only: Scyther's claims here do not detect replay of a genuine command or event."),
    ("onboarding_no_hello.spdl", "DIAGNOSTIC", "Implemented onboarding without the hello", {
        **every("D", "Secret_D1 Secret_D2 Alive_D3 Weakagree_D4 Niagree_D5 Nisynch_D6 Reachable_D7"),
        **every("C", "Secret_C1 Secret_C2 Alive_C3 Weakagree_C4 Niagree_C5 Nisynch_C6 Reachable_C7")},
     "Every claim holds."),
    ("telemetry_insider_audience.spdl", "DIAGNOSTIC", "Telemetry with the audience named", {
        **every("P", "Reachable_P1"), **every("S", "Alive_S1 Niagree_S2 Nisynch_S3 Reachable_S4")}, ""),
    ("rekey_insider_audience.spdl", "DIAGNOSTIC", "Join broadcast with the audience named", {
        **every("C", "Reachable_C1"), **every("M", "Alive_M1 Niagree_M2 Nisynch_M3 Reachable_M4"),
        "M,Secret_M5": FAIL}, "The insider cannot forge a join; it can read it (expected)."),
    ("before_controller_binding.spdl", "BEFORE", "Request that names no controller", {
        **every("D", "Secret_D1 Secret_D2 Alive_D3 Weakagree_D4 Niagree_D5 Nisynch_D6 Reachable_D7"),
        **every("C", "Secret_C1 Secret_C2 Alive_C3 Reachable_C7"), **every("C", "Weakagree_C4 Niagree_C5 Nisynch_C6", FAIL)},
     "The controller cannot tell that the device meant to talk to it. Fixed in the current protocol."),
    ("before_onboarding.spdl", "BEFORE", "Original onboarding", {
        **every("D", "Niagree_D1 Nisynch_D2", FAIL), "D,Reachable_D3": OK, **every("C", "Secret_C1 Reachable_C2")}, ""),
    ("before_rekey.spdl", "BEFORE", "Original unsigned rekey", {
        "C,Reachable_C1": OK, **every("M", "Alive_M1 Niagree_M2 Secret_M3", FAIL), "M,Reachable_M4": OK},
     "An insider forges a group key."),
    ("before_telemetry.spdl", "BEFORE", "Original telemetry without publisher signatures", {
        "P,Reachable_P1": OK, **every("S", "Alive_S1 Niagree_S2", FAIL), "S,Reachable_S3": OK},
     "A member impersonates the publisher."),
]

# (model, role header after which a key is leaked, leak statement, claim that must now FAIL)
CONTROLS = [
    ("onboarding_no_hello.spdl", "  role C\n  {\n", "send_!9(C, C, sk(C));", "D,Secret_D1"),
    ("key_delivery.spdl", "  role C\n  {\n", "send_!9(C, C, k(C,D));", "D,Secret_D1"),
    ("rekey_revoke.spdl", "  role C\n  {\n", "send_!9(C, C, sk(C));", "M,Niagree_M3"),
    ("rekey_revoke.spdl", "  role C\n  {\n", "send_!9(C, C, k(C,M));", "M,Secret_M1"),
    ("refresh.spdl", "  role C\n  {\n", "send_!9(C, C, k(C,M));", "M,Secret_M1"),
    ("telemetry_outsider.spdl", "  role P\n  {\n", "send_!9(P, P, sk(P));", "S,Niagree_S3"),
    ("telemetry_outsider.spdl", "  role P\n  {\n", "send_!9(P, P, k(P,S));", "S,Secret_S1"),
    ("telemetry_insider_audience.spdl", "  role P\n  {\n", "send_!9(P, P, sk(P));", "S,Niagree_S2"),
    ("management.spdl", "  role O\n  {\n", "send_!9(O, O, sk(O));", "D,Niagree_D2"),
]


def scyther(directory: Path, name: str) -> dict[str, tuple[str, str]]:
    done = subprocess.run(["docker", "run", "--rm", "-v", f"{directory}:/models:ro", IMAGE, BOUND, name],
                          capture_output=True, text=True, timeout=600)
    text = re.sub(r"\x1b\[[0-9;]*m", "", done.stdout)
    results = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if parts[0] == "claim" and len(parts) >= 6:
            role = parts[1].split(",", 1)[1]
            results[f"{role},{parts[2]}"] = (parts[4], parts[5].strip("[] "))
    if not results:
        sys.exit(f"{name} produced no results:\n{done.stdout[-600:]}{done.stderr[-600:]}")
    return results


def main() -> None:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        print("building the Scyther image (first run only)...")
        subprocess.run(f"docker build -t {IMAGE} - < '{HERE / 'Dockerfile'}'", shell=True, check=True)
    bad, total, rows, control_rows = 0, 0, {}, []
    for name, group, title, expected, _ in MODELS:
        results = scyther(MODELS_DIR, name)
        unexpected = sorted(set(results) ^ set(expected))
        if unexpected:
            print(f"BAD {name}: claims differ from the expectation list: {unexpected}")
            bad += 1
        rows[name] = []
        print(f"\n[{group}] {title} ({name})")
        for claim, want in expected.items():
            got, comment = results.get(claim, ("missing", ""))
            total += 1
            bad += got != want
            rows[name].append((claim, want, got, comment))
            print(f"  {'ok ' if got == want else 'BAD'} {claim:20} {got:5} {comment}")
    print("\n[CONTROL] leaking a key must make the claim fail")
    for name, anchor, leak, claim in CONTROLS:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp).chmod(0o755)
            source = (MODELS_DIR / name).read_text()
            assert anchor in source, (name, anchor)
            (Path(tmp) / name).write_text(source.replace(anchor, anchor + f"    {leak}\n", 1))
            shutil.copymode(MODELS_DIR / name, Path(tmp) / name)
            got = scyther(Path(tmp), name).get(claim, ("missing", ""))[0]
        bad += got != FAIL
        control_rows.append((name, leak, claim, got))
        print(f"  {'ok ' if got == FAIL else 'BAD'} {name}: {leak} -> {claim} {got}")
    summary = f"{len(MODELS)} models, {total} claims, {len(CONTROLS)} control tests"
    print(f"\n{summary}: " + ("all results as expected" if not bad else f"{bad} UNEXPECTED"))
    write_report(rows, control_rows, summary, bad)
    sys.exit(1 if bad else 0)


def write_report(rows, controls, summary, bad) -> None:
    lines = ["# Scyther Verification Results — MP-1 Post-Quantum MQTT Group Key Management", "",
             f"*Generated by `run.py` on {datetime.date.today().isoformat()}. Do not edit by hand.*", "",
             "**Tool:** [Scyther](https://people.cispa.io/cas.cremers/scyther/) v1.3.0, built from source, "
             f"`{BOUND}`  ", f"**Run:** {summary} — "
             + ("**every result is as expected.**" if not bad else f"**{bad} UNEXPECTED result(s).**"), "",
             "## Summary", "",
             "| Area | Finding |", "|---|---|",
             "| Session key and delivered root key (onboarding, delivery) | secret |",
             "| Revocation and refresh | new key secret, from the controller |",
             "| Telemetry | outsiders cannot read or forge; members cannot forge a publisher's signature |",
             "| Commands and events | only the operator / the component itself can produce them |",
             "| Weakness found and **fixed** | the device's onboarding signatures named no controller "
             "(`before_controller_binding.spdl`); they now do, and weak agreement holds (`onboarding.spdl`) |",
             "| Modelling limit | counters are not expressible: replay of the signed hello is reported although the "
             "code refuses old numbers (tested in `test_security.py`) |", "",

             "## How to read the results", "",
             "- **Ok / proof of correctness**: no attack exists, for any number of sessions.",
             "- **Ok / no attack within bounds**: none found up to the run bound; not a full proof.",
             "- **Fail**: Scyther found an attack trace. *Expected* shows what this model should report.", "",
             "| Claim | Meaning |", "|---|---|"]
    lines += [f"| `{k}` | {v} |" for k, v in MEANING.items()]
    for group, heading in (("CURRENT", "Current protocol"), ("DIAGNOSTIC", "Diagnostic models (isolate the cause of a failure)"),
                           ("BEFORE", "Original design (evidence)")):
        lines += ["", f"## {heading}"]
        for name, g, title, _, note in MODELS:
            if g != group:
                continue
            lines += ["", f"### {title} — [`{name}`](models/{name})", ""]
            if note:
                lines += [note, ""]
            lines += ["| Role, claim | Meaning | Expected | Result | Scyther comment |", "|---|---|---|---|---|"]
            for claim, want, got, comment in rows[name]:
                kind = claim.split(",")[1].split("_")[0]
                lines.append(f"| {claim} | {MEANING.get(kind, kind)} | {want} | "
                             f"{'✅' if want == got else '❌'} **{got}** | {comment} |")
    lines += ["", "## Control tests (the results are not empty)", "",
              "| Model | Leaked | Claim | Result (must fail) |", "|---|---|---|---|"]
    lines += [f"| `{n}` | `{leak}` | {claim} | {'✅' if got == FAIL else '❌'} {got} |" for n, leak, claim, got in controls]
    lines += ["", "## What is idealised or not modelled", "",
              "- ML-KEM-512 is modelled as public-key encryption and ML-DSA-44 as a perfect signature.",
              "- No counters, time windows, single-use challenge pool or replay tables.",
              "- No LKH tree: a rekey is one wrapped key. Join/revoke over a tree is covered by the "
              "[ProVerif models](../protocol/PROVERIF_RESULTS.md).",
              "- The models are hand-written abstractions; nothing here checks the Python or C code.", "",
              "## Reproduce", "", "```bash", "cd formal_verification/scyther", "python3 run.py", "```", ""]
    (HERE / "SCYTHER_RESULTS.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
