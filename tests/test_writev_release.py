"""Replay package and early stability evidence for the writev snapshot revision."""
from archive_inputs import archived
import json
from pathlib import Path
import unittest
import re
import gzip
from compare_solver_logs import compare, properties, read as solver_logs
from proof_release import link

from apps import CASES as APPS
from audit_sqlite import audit_pair as sqlite_pair
from test_git_recovery import audit_pair as git_pair
from check_entry_matrix import check as check_entries
from output_proof.guest import CASES, expected, summary
from stability import LOGS, digest, summarize, matrix, endurance
from qualification import lifecycle
from stability_pair import bind, encode

DATA = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev"
RUN = DATA / "writev"
PAIR = RUN / "stability"


def read(file):
    return json.loads(file.read_bytes())


class WritevRebuild(unittest.TestCase):
    def test_rebuild(self):
        records = read(RUN / "rebuild.json")
        base = read(DATA / "provenance/rebuild.json")["sources"]
        change = "src/application/guest_io.k"
        fixed = read(DATA / "output/snapshot/native.json")["files"][change]
        self.assertNotEqual(base[change], fixed)
        self.assertEqual(records["sources"], {**base, change: fixed})
        self.assertEqual(set(records["targets"]), {"linux-x64", "linux-arm64", "windows-x64", "macos-arm64"})
        for name, report in records["targets"].items():
            inventory = read(RUN / (name + ".json"))
            self.assertIs(report["dirty"], True)
            self.assertEqual(inventory["rebuild_sha256"], digest(encode(dict(report, sources=records["sources"]))))
            self.assertEqual(report["source_sha256"], digest(encode(records["sources"])))
            for key in ("target", "source_sha256", "zip_sha256", "commit", "sbom_sha256"):
                self.assertEqual(inventory[key], report[key])
            for file, checksum in report["matches"].items():
                if file == "README.md":
                    self.assertEqual(records["sources"]["docs/candidate.md"], checksum)
                else:
                    self.assertEqual(inventory["files"][file]["sha256"], checksum)
            windows = name == "windows-x64"
            if not windows:
                host = read(RUN / (name + "-host.json"))
                self.assertEqual(host["direct_sha256"], digest(encode(inventory)))
            if name == "macos-arm64":
                self.assertEqual(host["controller"], report["matches"]["knix"])
                check_entries(read(RUN / "macos-arm64-entry.json"), report)
                continue
            if windows:
                check_entries(read(RUN / "windows-x64-entry.json"), report)
            binaries = report["matches"]
            controller = binaries["knix.exe" if windows else "knix"]
            quota = read(RUN / (name + "-quota.json"))
            self.assertEqual(quota["controller"], controller)
            self.assertEqual(quota["results"], [summary(c, *expected(c, windows)) for c in CASES])
            for suite in ("decimal", "grants"):
                results = read(RUN / f"{name}-{suite}.json")
                old = read(DATA / suite / (name + ".json"))
                self.assertEqual(results, dict(old, controller=controller, sample=binaries["example.elf"]))

    def test_release_bindings(self):
        build = read(RUN / "rebuild.json")
        report = read(RUN / "release-proofs.json")
        bundle = report["proof_bundle"]
        self.assertEqual(digest(encode(bundle)), report["proof_bundle_sha256"])
        records, bindings = {}, {}
        for target in ("linux-x64", "windows-x64"):
            records[target] = dict(build["targets"][target], sources=build["sources"])
            inventory = read(RUN / (target + ".json"))
            bindings[target] = dict(commit=report["commit"], zip_sha256=inventory["zip_sha256"],
                                    rebuild_sha256=inventory["rebuild_sha256"],
                                    dependencies_sha256=digest(encode(inventory)))
        win = read(DATA / "provenance/release-proofs.json")["packages"]["windows-x64"]
        packages = link(records, bindings, bundle, win["generated"], win["files"]["knix.exe"])
        self.assertEqual(packages, report["packages"])
        linux = read(DATA / "output/snapshot/native.json")["files"]
        self.assertEqual(linux["build/knix.c"], bundle["generated"]["linux"])
        logs = solver_logs(RUN / "release-proofs.json")
        self.assertEqual(len(logs), 46)
        for pattern, expected in ((r"\*\* 0 of (\d+) failed", 838), (r"\*\* (\d+) of \d+ covered", 64)):
            self.assertEqual(sum(int(n) for text in logs.values() for n in re.findall(pattern, text)), expected)
        self.assertEqual(sum("VERIFICATION FAILED" in text for text in logs.values()), 10)

    def test_arm64_proofs(self):
        release = RUN / "release-proofs.json"
        arm = RUN / "linux-arm64/report.json"
        base, replay = read(release), read(arm)
        self.assertEqual(replay["baseline_sha256"], digest(release.read_bytes()))
        self.assertEqual(replay["controller_c"], base["proof_bundle"]["generated"]["linux"])
        self.assertEqual(replay["reports"], base["proof_bundle"]["reports"])
        self.assertEqual(compare(solver_logs(release), solver_logs(arm)), 924)
        record = read(RUN / "rebuild.json")["targets"]["linux-arm64"]
        inventory = read(RUN / "linux-arm64.json")
        self.assertEqual(replay["files"], record["matches"])
        self.assertEqual(replay["binding"], dict(
            commit=record["commit"], zip_sha256=record["zip_sha256"],
            rebuild_sha256=inventory["rebuild_sha256"], dependencies_sha256=digest(encode(inventory))))

    def test_resource_proofs(self):
        def logs(directory, report):
            items = json.loads(gzip.decompress((directory / "logs.json.gz").read_bytes()))
            self.assertEqual(report["logs"], {key: digest(v.encode()) for key, v in items.items()})
            return items

        release = RUN / "release-proofs.json"
        arm = RUN / "linux-arm64/report.json"
        generated = read(release)["proof_bundle"]["generated"]
        for suite in ("decimal", "grants", "output", "output/vector", "output/table"):
            directory = RUN / suite
            report = read(directory / "report.json")
            original = read(DATA / suite / "report.json")
            observed = logs(directory, report)
            reference = logs(DATA / suite, original)
            self.assertEqual(set(reference), set(observed))
            if suite == "grants":
                self.assertEqual(report["decimal_sha256"], digest((RUN / "decimal/report.json").read_bytes()))
            else:
                key = "baseline_sha256" if suite == "decimal" else "release_sha256"
                self.assertEqual(report[key], digest(release.read_bytes()))
                self.assertEqual(report["arm_sha256"], digest(arm.read_bytes()))
            if suite.startswith("output"):
                model = {"output": "meter", "output/vector": "vector", "output/table": "table"}[suite]
                folder = DATA / "output/snapshot" / model
                snapshot = read(folder / "report.json")
                self.assertEqual(report["files"], snapshot["files"])
                reference.update(logs(folder, snapshot))
                original["targets"].update(snapshot["targets"])
            else:
                self.assertEqual(report["files"], original["files"])
            if suite == "decimal":
                for key in ("results", "model_sha256"):
                    self.assertEqual(report[key], original[key])
            else:
                for name, row in original["targets"].items():
                    row["generated"] = generated[name.split("-")[0]]
                self.assertEqual(report["targets"], original["targets"])
            for key, text in observed.items():
                arch = "arm64" if "arm64" in key else "x86_64"
                actual = properties(text, arch)
                prior = properties(reference[key], arch)
                if suite == "output/table" and key.startswith("windows-x64/"):
                    # Linux snapshot edits moved shared checks in the C harness.
                    # Accept relocated lines only if their full source text is identical.
                    old = (DATA / "output/baseline/table.c.txt").read_text().splitlines()
                    new = archived("tests/output_proof/table.c").decode().splitlines()
                    self.assertEqual(len(actual), len(prior))
                    for i, (a, b) in enumerate(zip(prior, actual)):
                        if a == b:
                            continue
                        before, = re.findall(r"\bline (\d+) ", a)
                        after, = re.findall(r"\bline (\d+) ", b)
                        self.assertEqual(old[int(before)-1], new[int(after)-1])
                        prior[i] = a.replace("line " + before + " ", "line " + after + " ")
                self.assertEqual(actual, prior)

    def test_linux_integration(self):
        previous = read(DATA / "provenance/rebuild.json")["targets"]
        current = read(RUN / "rebuild.json")["targets"]
        old = {t: previous[t]["matches"]["knix"] for t in ("linux-x64", "linux-arm64")}
        self.assertEqual(sqlite_pair(RUN, old, current, True)["cases"], 32)
        for target in old:
            folder = RUN / target
            record = current[target]
            files = record["matches"]
            check_entries(read(folder / "entry.json"), record)
            git_pair(target, read(folder / "git.json"), old[target], files["knix"])
            self.assertEqual(read(folder / "applications.json"), {
                name: {case: dict(status="PASS", reason="") for case in cases.split()}
                for name, cases in APPS.items()})
            rows = [dict(read_only=n, no_workspace=42, deny_shared=126, deny_exclusive=126,
                         allow_shared=0, conflict=126, exclusive=0) for n in range(16)]
            rows.append(dict(read_only=16, no_workspace=42, full=126, full_shared=126))
            self.assertEqual(read(folder / "mounts.json"), dict(
                controller=files["knix"], fixture=files["example.elf"], rows=rows))

    def test_arm64_lifecycle(self):
        folder = RUN / "linux-arm64"
        hashes = {}
        for line in (folder / "binaries.sha256").read_text().splitlines():
            sha, path = line.split()
            hashes[Path(path).name] = sha
        expected_hashes = read(RUN / "rebuild.json")["targets"]["linux-arm64"]["matches"]
        for key in ("knix", "knix-bootstrap"):
            self.assertEqual(hashes[key], expected_hashes[key])
        for mode in ("standard", "exclusive"):
            def rows(suite):
                return [json.loads(line) for line in (folder / f"{mode}-{suite}.jsonl").read_bytes().splitlines()]
            batches, repeats = rows("concurrency"), rows("repeat")
            matrix(batches)
            self.assertEqual(lifecycle(repeats, False), 500)
            for row in batches + repeats:
                exclusive = mode == "exclusive" and row.get("mode") != "native"
                self.assertEqual(row.get("workspace"), "exclusive" if exclusive else None)

    def test_progress_only(self):
        inventory = read(RUN / "linux-x64.json")
        window = json.loads(gzip.decompress((PAIR / "first-window.json.gz").read_bytes()))
        floor = {}
        identity = {}
        for checkpoint in ("anchor", "first", "second", "third", "fourth", "fifth"):
            if checkpoint != "anchor":
                pair = (read(PAIR / (checkpoint + ".json")) if checkpoint in ("first", "second")
                        else window["history"][checkpoint])
                self.assertEqual(pair, bind(inventory, pair["standard"], pair["exclusive"], True))
            for mode in ("standard", "exclusive"):
                report = read(PAIR / (mode + "-anchor.json")) if checkpoint == "anchor" else pair[mode]
                self.assertEqual(set(report["logs"]), set(LOGS))
                self.assertEqual(identity.setdefault(mode, report["inputs"]), report["inputs"])
                data = {}
                for name, meta in report["logs"].items():
                    raw = window["logs"][mode][name].encode()
                    n = meta["bytes"]
                    self.assertLessEqual(floor.get((mode, name), 1), n)
                    self.assertLessEqual(n, len(raw))
                    if checkpoint == "second":
                        self.assertEqual(raw[:n], (PAIR / mode / (name + ".jsonl")).read_bytes())
                    if checkpoint == "fifth":
                        self.assertEqual(n, len(raw))
                        self.assertGreaterEqual(report["resident_seconds"], 1800)
                    self.assertEqual(raw[n-1:n], b"\n")
                    self.assertEqual(digest(raw[:n]), meta["sha256"])
                    data[name] = [json.loads(line) for line in raw[:n].splitlines()]
                    floor[mode, name] = n
                base = {key: report[key] for key in ("schema", "logs", "inputs")}
                inputs = {k: v for k, v in base["inputs"].items() if k != "lifecycle.elf"}
                endurance(data["preflight"], inputs, minutes=0)
                self.assertEqual(report, summarize(data, dict(base), False, True, mode == "exclusive"))
                with self.assertRaises(ValueError):
                    summarize(data, dict(base), False, False, mode == "exclusive")


if __name__ == "__main__":
    unittest.main()
