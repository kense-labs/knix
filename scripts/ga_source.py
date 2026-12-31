"""Compare recorded build inputs with committed Git blobs, without checking out or running them."""
import argparse
import io
import json
import os
from pathlib import Path
import re
import subprocess

from delivery import encode, sha
from runtime_inventory import require

ROOT = Path(__file__).resolve().parents[1]
# Independent description of the files copied by rebuild.snapshot.
INPUT = re.compile(
    r"(?:[^/]*\.k|Makefile|(?:src/|tests/fixtures/)?k\.(?:kcl|lock)|src/.*\.k|"
    r"src/platform/optee/(?:Makefile|(?:runner/)?sub\.mk)|"
    r"scripts/(?:[^/]*\.k|toolchain\.sh|linux_clock\.(?:S|ld)|darwin_x64\.S|"
    r"(?:package|knixctl|rebuild|compiler_inventory)\.py)|docs/candidate\.md|"
    r"tests/abi/[^/]*\.k|tests/fixtures/(?:[^/]*\.(?:k|c|S|sh)|build\.py))")


def git_environment():
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1")
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
        env.pop(key, None)

    return env


def verify_fixes(repo, commit, fixes):
    """Check inclusion in committed history, without running candidate code."""
    require(re.fullmatch("[0-9a-f]{40}", commit), "expected full commit")
    env = git_environment()

    def git(*args):
        return subprocess.run(["git", "--no-replace-objects", *args], cwd=repo,
                              env=env, capture_output=True, timeout=60)

    # A review with no closed findings still has to identify a real candidate.
    candidate = git("cat-file", "-t", commit)
    require(candidate.returncode == 0 and candidate.stdout == b"commit\n",
            "review candidate absent from history")
    for fix in sorted(fixes):
        require(re.fullmatch("[0-9a-f]{40}", fix), "expected full fix commit")
        require(git("cat-file", "-t", fix).stdout == b"commit\n"
                and git("merge-base", "--is-ancestor", fix, commit).returncode == 0,
                "review fix absent from candidate history")


def committed(repo, commit):
    require(re.fullmatch("[0-9a-f]{40}", commit), "expected full commit")
    env = git_environment()

    def git(*args, data=b""):
        return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=repo,
                                       env=env, input=data, timeout=60)

    require(git("rev-parse", "HEAD").decode().strip() == commit, "different source revision")
    tree = git("rev-parse", commit + "^{tree}").decode().strip()
    blobs = {}
    for entry in git("ls-tree", "-r", "-z", "--full-tree", tree).split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        name = path.decode()
        if INPUT.fullmatch(name):
            mode, kind, oid = meta.split()
            require(kind == b"blob" and mode in (b"100644", b"100755"), "non-file input " + name)
            blobs[name] = oid
    require(blobs, "missing build sources")
    stream = io.BytesIO(git("cat-file", "--batch", data=b"".join(oid + b"\n" for oid in blobs.values())))
    files = {}
    for name, expected in blobs.items():
        oid, kind, size = stream.readline().split()
        require(oid == expected and kind == b"blob", "unexpected Git object")
        content = stream.read(int(size))
        require(len(content) == int(size) and stream.read(1) == b"\n", "truncated Git object")
        files[name] = sha(content)
    require(not stream.read(1), "extra Git objects")
    return tree, files


def verify(record, repo=ROOT):
    require(record["dirty"] is False, "expected clean build")
    tree, inputs = committed(repo, record["commit"])
    require(inputs.keys() == record["sources"].keys(), "different committed input set")
    for name, digest in inputs.items():
        require(record["sources"][name] == digest, "different committed input " + name)
    digest = sha(encode(inputs))
    require(digest == record["source_sha256"], "different source inventory digest")
    return dict(commit=record["commit"], tree=tree, files=len(inputs), source_sha256=digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rebuild", type=Path)
    parser.add_argument("--source", type=Path, default=ROOT)
    args = parser.parse_args()
    print(encode(verify(json.loads(args.rebuild.read_bytes()), args.source)).decode(), end="")
