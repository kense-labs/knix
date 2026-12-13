"""Compare real Git merge conflict recovery across independent Linux controllers."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ENV = """
set -eu
export HOME="$PWD" PATH=/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$PWD/.gitconfig"
export LC_ALL=C GIT_PAGER=cat GIT_EDITOR=true GIT_MERGE_AUTOEDIT=no
export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'
"""
CREATE = """
git init -q --object-format=sha1 -b main repo
cd repo
git config user.name Knix
git config user.email test@example.invalid
printf 'base\\n' > price.txt
printf 'retain\\n' > stable.txt
git add price.txt stable.txt
git commit -qm base
git checkout -qb topic
printf 'topic\\n' > price.txt
git commit -qam topic
git checkout -q main
printf 'main\\n' > price.txt
git commit -qam main
git rev-parse HEAD topic
"""
CONFLICT = "cd repo\ngit merge --no-edit topic\n"
RECOVER = """
cd repo
git status --porcelain=v1
git ls-files -u
"""
FINISH = """
git rev-list --parents -1 HEAD
git rev-parse 'HEAD^{tree}'
git status --porcelain=v1
"""
ACTIONS = {
    "abort": "git merge --abort\n",
    "resolve": "printf 'resolved\\n' > price.txt\ngit add price.txt\ngit commit -qm resolved\n",
}
REOPEN = "cd repo\ngit fsck --full --strict --no-progress\n" + FINISH


def sha(data):
    return hashlib.sha256(data).hexdigest()


def invoke(work, binary, exclusive, script, expected):
    cmd = []
    if binary:
        cmd = [binary, "run", "--mem-limit", "256", "--max-fds", "128", "--max-procs", "16",
               "--timeout", "30000"]
        for directory in ("/usr", "/lib", "/lib64", "/bin"):
            if Path(directory).is_dir():
                cmd.extend(["--ro-dir", directory, directory])
        cmd.extend(["--rw-exclusive" if exclusive else "--rw", work, "--cwd", "/work", "--"])
    proc = subprocess.run([*cmd, Path("/bin/sh").resolve(), "-c", ENV + script], cwd=work,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, capture_output=True, timeout=45)
    if proc.returncode != expected or proc.stderr:
        raise RuntimeError((binary, proc.returncode, proc.stdout[:200], proc.stderr[:500]))
    return dict(controller=sha(binary.read_bytes()) if binary else "native", exclusive=exclusive,
                exit=proc.returncode, stdout=proc.stdout.decode())


def inspect(work, phase, action, heads):
    repo = work / "repo"
    meta = repo / ".git"
    if (list(meta.rglob("*.lock")) or (repo / "stable.txt").read_bytes() != b"retain\n"
            or {p.name for p in repo.iterdir()} != {".git", "stable.txt", "price.txt"}):
        raise ValueError("unexpected worktree or leftover lock")
    price = (repo / "price.txt").read_bytes()
    merging = phase == "conflict"
    resolved = phase in ("recover", "reopen") and action == "resolve"
    expected = b"<<<<<<< HEAD\nmain\n=======\ntopic\n>>>>>>> topic\n" if merging else (
        b"resolved\n" if resolved else b"main\n")
    if price != expected or (meta / "MERGE_HEAD").exists() != merging:
        raise ValueError((phase, "invalid conflict state", price))
    if merging and (meta / "MERGE_HEAD").read_text().strip() != heads[1]:
        raise ValueError("wrong pending parent")
    if not merging and any((meta / name).exists() for name in ("MERGE_MSG", "MERGE_MODE", "AUTO_MERGE")):
        raise ValueError("stale merge metadata")
    # A separate native reader validates the on-disk index without refreshing it.
    index = invoke(work, None, False, "cd repo\ngit ls-files --stage\ngit rev-list --parents -1 HEAD\n", 0)
    lines = index["stdout"].splitlines()
    parents = lines.pop().split()
    if (resolved and parents[1:] != heads) or (not resolved and parents[0] != heads[0]):
        raise ValueError("unexpected branch history")
    if [line.split()[2:] for line in lines] != (
            [["1", "price.txt"], ["2", "price.txt"], ["3", "price.txt"]] if merging else
            [["0", "price.txt"]]) + [["0", "stable.txt"]]:
        raise ValueError("unexpected index stages")
    auto = meta / "AUTO_MERGE"
    return dict(auto_merge=auto.read_text().strip() if auto.exists() else None, head=parents[0], index=sha(index["stdout"].encode()), price=sha(price), merging=merging)


def exercise(work, current, writer, reader, action):
    work.mkdir()
    history = {}
    for phase, binary, script in (("create", writer, CREATE), ("conflict", writer, CONFLICT),
                                  ("recover", reader, RECOVER + ACTIONS[action] + FINISH),
                                  ("reopen", reader, REOPEN)):
        entry = invoke(work, binary, bool(binary and binary == current), script, int(phase == "conflict"))
        if phase == "create":
            heads = entry["stdout"].splitlines()
            if len(set(heads)) != 2:
                raise ValueError("missing commits")
        if phase == "conflict" and "CONFLICT (content)" not in entry["stdout"]:
            raise ValueError("missing merge conflict")
        if phase == "recover" and not entry["stdout"].startswith("UU price.txt\n"):
            raise ValueError("missing conflict on restart")
        entry.update(inspect(work, phase, action, heads))
        history[phase] = entry
    native = invoke(work, None, False, REOPEN, 0)
    auto = history["conflict"]["auto_merge"]
    expected = f"dangling tree {auto}\n" if auto else ""
    expected += "\n".join(history["recover"]["stdout"].splitlines()[-2:]) + "\n"
    if native["stdout"] != history["reopen"]["stdout"] or native["stdout"] != expected:
        raise ValueError("unclean repository or native reopen mismatch")
    return history


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knix", type=Path, required=True)
    parser.add_argument("--previous-package", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    current = args.knix.resolve(strict=True)
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cases = dict(native=(None, None), guest=(current, current))
        if args.previous_package:
            from package_smoke import stage
            old, _ = stage(args.previous_package, root / "old")
            if old.read_bytes() == current.read_bytes():
                raise ValueError("identical controllers")
            cases.update(upgrade=(old, current), rollback=(current, old))
        for action in ACTIONS:
            records = results[action] = {}
            for case, (writer, reader) in cases.items():
                history = exercise(root / (case+"-"+action), current, writer, reader, action)
                records[case] = history
                for phase, row in history.items():
                    for key in row.keys() - {"controller", "exclusive"}:
                        if row[key] != records["native"][phase][key]:
                            raise ValueError((action, case, phase, key))
                print(action, case, "passed", flush=True)
    report = dict(git=subprocess.check_output(["/usr/bin/git", "--version"], text=True).strip(),
                  binary=sha(Path("/usr/bin/git").read_bytes()), results=results)
    with args.report.open("x") as stream:
        print(json.dumps(report, indent=2), file=stream)
