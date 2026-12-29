"""Synthetic offline decision fixture. Only use under TemporaryDirectory in tests."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import zipfile

import ga_check as ga
import mount_matrix
from compiler_inventory import pins
from delivery import decision, encode, sha
from ga_manifest import prepare as manifest
from ga_operator import archived_hash
from ga_pilot import fingerprint
from rebuild import snapshot
from stability import audit
from stability_pair import bind
from test_stability import metrics, periodic, sample, StabilityTests

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs/evidence/ga-dev"


def synthetic_zip(root):
    # Build a small inert, non-executed test ELF and use the actual packager.
    tree = root / "synthetic"
    tree.mkdir()
    sources = snapshot(tree)
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    header += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0, 120, 120, 4096)
    for name in ("knix", "knix-bootstrap", "example.elf"):
        (tree / name).write_bytes(header + name.encode())
    for command in (["git", "init", "-q"], ["git", "add", "."],
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                     "commit", "--no-gpg-sign", "-qm", "synthetic test data"]):
        subprocess.run(command, cwd=tree, check=True)
    subprocess.run([sys.executable, ROOT / "scripts/package.py", ".", "--target", ga.TARGET,
                    "--sample", "example.elf"], cwd=tree, check=True, capture_output=True)
    archive, = (tree / "build/packages").glob("*.zip")
    raw = archive.read_bytes()
    with zipfile.ZipFile(archive) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
    files = manifest["files"]
    record = json.loads((DATA / "writev/rebuild.json").read_bytes())
    rebuild = record["targets"][ga.TARGET]
    host_pin = pins()["/".join(rebuild["host"])]
    k_ver = host_pin["name"].split("-")[1]
    rebuild["tools"]["k"] = {"version": f"k {k_ver} (synthetic)", "sha256": host_pin["compiler_sha256"]}
    rebuild.update(dirty=False, sources=sources, source_sha256=sha(encode(sources)), commit=manifest["commit"],
                   zip_sha256=sha(raw), sbom_sha256=files.pop("sbom.spdx.json"), matches=files)
    (root / "package.zip").write_bytes(raw)
    (root / "rebuild.json").write_bytes(encode(rebuild))
    binding, inv = ga.inspect_payload(raw, encode(rebuild), ga.TARGET, manifest["commit"], False)
    (root / "dependencies.json").write_bytes(encode(inv))
    return binding, inv


def long_run(root, mode):
    exclusive = mode == "exclusive"
    folder = root / mode
    build = folder / "build"
    build.mkdir(parents=True)
    evidence = folder / "evidence"
    evidence.mkdir()
    for name in ("knix", "knix-bootstrap"):
        shutil.copy(root / "synthetic" / name, build)
    for name in ("concurrent.elf", "lifecycle.elf"):
        (build / name).write_bytes(name.encode())
    hashes = {name: sha((build / name).read_bytes()) for name in ("knix", "knix-bootstrap", "concurrent.elf")}

    def write(name, rows, append=False):
        with (evidence / (name + ".jsonl")).open("a" if append else "w") as stream:
            for row in rows:
                if exclusive and row.get("mode") != "native" and not (
                        "minutes" in row or (name == "resident" and "status" in row)):
                    row["workspace"] = "exclusive"
                print(json.dumps(row), file=stream)
    write("concurrency", map(metrics, (1, 8, 32, 64)))
    write("preflight", [periodic(0), dict(status="PASS", minutes=0, sha256=hashes)])
    write("repeat", StabilityTests.rounds(1))
    write("resident", [sample(1)])
    write("endurance", [periodic(0)])
    first = audit(evidence, build, partial=True, exclusive=exclusive)
    (root / (mode + "-anchor.json")).write_bytes(encode(first))
    write("repeat", StabilityTests.rounds(2))
    middle = audit(evidence, build, previous=first, partial=True, exclusive=exclusive)
    write("repeat", StabilityTests.rounds(10000))
    write("resident", map(sample, range(2, 4321)), True)
    write("resident", [dict(seconds=259200, status="PASS")], True)
    write("endurance", map(periodic, range(1, 10081)), True)
    write("endurance", [dict(status="PASS", minutes=10080, sha256=hashes)], True)
    return middle, audit(evidence, build, previous=first, exclusive=exclusive)


def sign(key, namespace, raw):
    return subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", namespace, "-f", key],
                          input=raw, capture_output=True, check=True).stdout


def prepare(root, limits, samples, *, with_findings=False):
    trust = root / "trust"
    trust.mkdir()
    binding, inv = synthetic_zip(root)
    rebuild = json.loads((root / "rebuild.json").read_bytes())
    reproduced = dict(schema=1, target=ga.TARGET, dirty=False, binding=binding,
                      source_sha256=inv["source_sha256"], tools=rebuild["tools"],
                      repacked_sha256=binding["zip_sha256"], rebuilt_sha256=binding["rebuild_sha256"],
                      sbom_sha256=rebuild["sbom_sha256"], status="BYTE_IDENTICAL")
    (root / "reproduction.json").write_bytes(encode(reproduced))
    directory = DATA / "ga-check/linux-x64"
    host = json.loads((directory / "linux-host.json").read_bytes())
    operator = json.loads((directory / "operator-ubuntu.json").read_bytes())
    native = json.loads((directory / "operator-elf.json").read_bytes())
    host["direct_sha256"] = operator["direct_sha256"] = sha(encode(inv))
    operator["operator_sha256"] = inv["files"]["knixctl.py"]["sha256"]
    host["roots"] = {name: inv["files"][name] for name in ("knix", "knix-bootstrap")}
    host["libraries"] = {}  # Static ELF test fixture.
    native["operator_inventory_sha256"] = sha(encode(operator))
    sources = json.loads((directory.parent / "rehearsal/linux-x64/operator-sources.json").read_bytes())
    sources["native_sha256"] = sha(encode(native))
    (root / "operator-sources.json").write_bytes(encode(sources))
    for name, report in (("linux-host", host), ("operator-ubuntu", operator), ("operator-elf", native)):
        (root / (name + ".json")).write_bytes(encode(report))
    binary = inv["files"]["knix"]["sha256"]
    previous = (DATA / "writev/linux-x64")
    old = json.loads((previous / "git.json").read_bytes())["results"]["abort"]["upgrade"]["create"]["controller"]
    current = json.loads((previous / "git.json").read_bytes())["results"]["abort"]["guest"]["create"]["controller"]
    for path in [*previous.glob("sqlite-*.json"), previous / "git.json", previous / "recovery.json"]:
        name = "exclusive.json" if path.name == "recovery.json" else path.name
        (root / name).write_text(path.read_text().replace(current, binary))
    shutil.copy(previous / "applications.json", root)
    (root / "host.json").write_bytes(encode(dict(system="Linux", arch="x86_64", page_bytes=4096,
                                                uid=1000, dev=False, smoke=False)))
    records = {}
    for mode, values in samples.items():
        def item(ns):
            return dict(elapsed_ns=ns, rss=200, exit=0, timing="pidfd", rss_samples=1, sampler_fallbacks=0,
                        stderr=sha(b""), input_workspace=sha(b"data"), stdout=sha(b"test"), workspace=sha(b"test"))
        rows = [item(ns) for ns in values["elapsed_ns"]]
        stop = dict(item(100000000), exit=-9 if mode == "native" else 124)
        stop.update(marker_sha256=sha(b""), workspace=sha(b"interrupted"),
                    kill_sent_ns=100000000 if mode == "native" else None,
                    stderr=sha(b"" if mode == "native" else b"knix: guest timed out\n"))
        rows.append(dict(item(5000000), interruption=stop, input_workspace=stop["workspace"]))
        records[mode] = rows
    expected = dict(schema=1, pilot_id="test", image=sha(b"test"), dataset=sha(b"data"),
                    spec_sha256=sha(b"test-spec"), run=dict(stdout=sha(b"test"), workspace=sha(b"test")),
                    recover=dict(stdout=sha(b"test"), workspace=sha(b"test")))
    (root / "expectations.json").write_bytes(encode(expected))
    pilot = dict(schema=5, zip_sha256=inv["zip_sha256"], pilot_id="test", controller=binary,
                 spec_sha256=expected["spec_sha256"], expectations_sha256=fingerprint(expected),
                 bootstrap=inv["files"]["knix-bootstrap"]["sha256"],
                 image=sha(b"test"), dataset=sha(b"data"), cancel_ms=100, records=records)
    (root / "pilot.json").write_bytes(encode(pilot))
    (root / "measurements.json").write_bytes(encode(ga.validate_pilot(pilot, inv, "test", expected)))
    vector = json.loads((DATA / "host-vectors/after.json").read_bytes())
    (root / "host-vectors.elf").write_bytes(b"synthetic")
    vector.update(controller=binary, bootstrap=inv["files"]["knix-bootstrap"]["sha256"],
                  zip_sha256=binding["zip_sha256"], fixture=sha(b"synthetic"))
    (root / "package-vectors.json").write_bytes(encode(vector))
    partial, complete = zip(long_run(root, "standard"), long_run(root, "exclusive"))
    middle = bind(inv, *partial, True)
    (root / "intermediate.json").write_bytes(encode(middle))
    (root / "pair-history.json").write_bytes(encode([middle]))
    pair = bind(inv, *complete, False)
    anchors = [json.loads((root / (m + "-anchor.json")).read_bytes()) for m in ("standard", "exclusive")]
    (root / "pair-initial.json").write_bytes(encode(bind(inv, *anchors, True)))
    (root / "pair-final.json").write_bytes(encode(pair))
    proofs = DATA / "ga-check/linux-x64"
    report = json.loads((proofs / "release-proofs.json").read_bytes())
    file_proof = json.loads((proofs / "report.json").read_bytes())
    bundle = report["proof_bundle"]
    bundle.update(controller=binary, source_sha256=inv["source_sha256"])
    bundle["generated"]["linux"] = file_proof["generated"]
    report.update(dirty=False, commit=binding["commit"], proof_bundle_sha256=sha(encode(bundle)))
    report["packages"][ga.TARGET].update(binding=binding, generated=file_proof["generated"],
                                         files=json.loads((root / "rebuild.json").read_bytes())["matches"])
    (root / "release-proofs.json").write_bytes(encode(report))
    (root / "file-proof.json").write_bytes(encode(file_proof))
    from ga_models import ARTIFACTS, SUITES
    for name in ARTIFACTS:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(proofs.parent / "extended" / name, root / name)
    for suite in SUITES:
        path = root / suite / "report.json"
        result = json.loads(path.read_bytes())
        if suite == "grants":
            result["decimal_sha256"] = sha((root / "decimal/report.json").read_bytes())
        else:
            key = "baseline_sha256" if suite in ("linux-arm64", "decimal") else "release_sha256"
            result[key] = sha(encode(report))
            if suite == "linux-arm64":
                result["binding"]["commit"] = binding["commit"]
                result["dirty"] = False
            else:
                result["arm_sha256"] = sha((root / "linux-arm64/report.json").read_bytes())
        path.write_bytes(encode(result))
    shutil.copy(proofs / "solver-logs.json.gz", root)
    shutil.copy(proofs / "slo-proof.json", root)
    shutil.copy(proofs.parent / "checkpoint-proof.json", root)
    shutil.copy(proofs.parent / "cancellation-proof.json", root)
    shutil.copy(proofs.parent / "rehearsal/verified/resident-proof.json", root)
    if isinstance(limits["min_jobs_sec"], dict):
        shutil.copy(proofs.parent / "rate-proof.json", root)
    shutil.copy(proofs / "logs.json.gz", root / "file-solver-logs.json.gz")
    prior = dict(schema=1, status="OFFLINE_REPLAY", source_status="PREFIX_ONLY",
                 inputs=middle["standard"]["inputs"], target=inv["target"], commit=inv["commit"],
                 zip_sha256=inv["zip_sha256"],
                 checkpoint_sha256=[sha((root / n).read_bytes()) for n in ("pair-initial.json", "intermediate.json")])
    (root / "prior.json").write_bytes(encode(prior))
    manifest(root, binding["commit"], draft=True, prior_replay=root / "prior.json")
    for gate, (role, names) in ga.GATES.items():
        row = json.loads((root / (gate + ".json")).read_bytes())
        row["checks"] = dict.fromkeys(names.split(), "PASS")
        for field in ga.PRODUCT_REFS.get(gate, ()):
            row[field] = "synthetic-" + field
        if gate == "O31":
            row.update(support_from="2025-01-01", support_until="2099-01-01")
        if gate == "O35":
            row.update(review_ref="synthetic-review", findings=[])
            if with_findings:
                row["findings"] = [
                    dict(id="F1", owner_ref="synthetic-owner", target=ga.TARGET, severity="high",
                         disposition="closed", fix_commit=binding["commit"], retest="PASS"),
                    dict(id="F2", owner_ref="synthetic-owner", target=ga.TARGET, severity="low",
                         disposition="accepted", fix_commit=None, retest=None),
                ]
        if "pilot_id" in row:
            row["pilot_id"] = "test"
        if gate == "O39":
            row.update(previous_controller=old, previous_commit="1"*40, previous_zip_sha256="2"*64)
        (root / (gate + ".json")).write_bytes(encode(row))
        (root / (gate + ".log")).write_text("synthetic test")
    mounts = dict(rows=mount_matrix.expected_rows(mount_matrix.capacity()))
    mounts.update(controller=binary, fixture=inv["files"]["example.elf"]["sha256"])
    (root / "mounts.json").write_bytes(encode(mounts))
    logs = {}
    for trials in ga.TRIALS.values():
        for name, tool, marker in trials:
            text = (mount_matrix.marker(mount_matrix.capacity()) if name == "mounts" else marker).encode()
            if name in ("O32", "O33"):
                log = DATA / "ga-check/rehearsal/linux-x64/operator-run" / (name + ".log")
                prefix = b"diagnostics evidence " if name == "O32" else b"operator evidence "
                row, = [json.loads(line[len(prefix):]) for line in log.read_bytes().splitlines()
                        if line.startswith(prefix)]
                if name == "O32":
                    row["controller"] = binary
                else:
                    row["tool"] = inv["files"]["knixctl.py"]["sha256"]
                    for item in row["reports"].values():
                        report = item["report"]
                        for key, file in (("controller", "knix"), ("bootstrap", "knix-bootstrap"),
                                          ("image", "example.elf")):
                            if key + "_sha256" in report:
                                report[key + "_sha256"] = inv["files"][file]["sha256"]
                        item["archived_sha256"] = archived_hash(report)
                text = log.read_bytes().splitlines()
                text[-2] = prefix + json.dumps(row).encode()
                if name == "O33":
                    text[0] = b"rc-" + binding["commit"][:12].encode() + b" linux-x64 checksums verified"
                text = b"\n".join(text) + b"\n"
            if name == "O39":
                receipt = dict(schema=1, target=ga.TARGET, switch_exits=[71, 72], rollback_ns=1,
                               previous=dict(commit="1"*40, zip_sha256="2"*64, controller=old),
                               current=dict(commit=binding["commit"], zip_sha256=binding["zip_sha256"], controller=binary),
                               quarantined=sha(b"changed"), probes=[])
                for active in ("old", "old", "old", "new", "old"):
                    receipt["probes"].append(dict(active=active, controller=old if active == "old" else binary,
                                                  config=sha(b'{"input":"knix"}'), persist=sha(b"original")))
                text = b"rollback evidence " + json.dumps(receipt).encode() + b"\n" + text
            if name == "entry":
                entry = json.loads((previous / "entry.json").read_bytes())
                entry["controller"] = binary
                text = encode(entry)
            (root / (name + ".log")).write_bytes(text)
            logs[name] = dict(test=tool, elapsed_ns=10**11 if name == "O33" else 1, sha256=sha(text), exit=0)
    (root / "runtime.json").write_bytes(encode(dict(schema=1, binding=binding, previous_controller=old,
                                                   previous_commit="1"*40, previous_zip_sha256="2"*64, logs=logs)))
    roles = {role for role, _ in ga.GATES.values()}
    for role in roles:
        key = trust / role
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        with (trust / "allowed_signers").open("a") as out:
            out.write("knix-" + role + " " + key.with_suffix(".pub").read_text())
    (trust / "delivery_signers").write_text("knix-release " + (trust / "release.pub").read_text())
    (trust / "min-generation").write_text("1")
    catalog = decision(ga.TARGET, 1, int(time.time()) + 300, binding)
    (root / "delivery.json").write_bytes(catalog)
    (root / "delivery.json.sig").write_bytes(sign(trust / "release", "knix-delivery", catalog))
    (root / "slo.json").write_bytes(encode(limits))
    manifest(root, binding["commit"], source=root / "synthetic")
    raw = (root / "rc.json").read_bytes()
    for role in roles:
        (root / (role + ".sig")).write_bytes(sign(trust / role, "knix-ga", raw))
    return raw
