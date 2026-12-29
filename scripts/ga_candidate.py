"""Build an unsigned Linux candidate from a separate checkout of an exact clean commit."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from delivery import encode, inspect_payload

ROOT = Path(__file__).resolve().parents[1]


def check_source(directory, commit):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=directory, text=True).strip()

    if git("rev-parse", "HEAD") != commit:
        raise ValueError("checkout differs from requested commit")
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("candidate needs a clean checkout")


def build(output, commit):
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    check_source(ROOT, commit)
    if platform.system() != "Linux" or os.getuid() == 0:
        raise ValueError("use an unprivileged native Linux builder")
    target = {"x86_64": "linux-x64", "aarch64": "linux-arm64"}[platform.machine()]
    env = dict(os.environ, KNIX_USE_PINNED_TOOLCHAIN="1", PYTHONDONTWRITEBYTECODE="1")
    for key in ("KNIX_K", "K", "KFLAGS", "CC", "CFLAGS", "LDFLAGS", "MAKEFLAGS", "MAKEFILES"):
        env.pop(key, None)
    env.setdefault("KNIX_TOOLCHAIN_CACHE", str(ROOT / ".cache"))
    env["KNIX_TOOLCHAIN_CACHE"] = str(Path(env["KNIX_TOOLCHAIN_CACHE"]).resolve())
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        tree = Path(tmp) / "source"

        def run(*cmd, **extra):
            subprocess.run(cmd, cwd=tree, env={**env, **extra}, check=True)

        subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", "--no-checkout", ROOT, tree],
                       env=env, check=True)
        run("git", "checkout", "--quiet", "--detach", commit)
        check_source(tree, commit)
        env["K"] = subprocess.check_output(["sh", "scripts/toolchain.sh"], cwd=tree, env=env, text=True).strip()
        run("make", "deps", "K=" + env["K"])
        run("make", "build", "K=" + env["K"])
        run(sys.executable, "tests/fixtures/build.py", "tests/fixtures/rc_sample.k",
            "build/example.elf", CC="musl-gcc")
        run(sys.executable, "scripts/package.py", "build", "--sample", "build/example.elf", "--target", target)
        packages = tree / "build/packages"
        archive, = packages.glob("*.zip")
        run(sys.executable, "tests/repackage.py", packages)
        report = packages / "rebuild.json"
        run(sys.executable, "scripts/rebuild.py", archive, report)
        binding, inventory = inspect_payload(archive.read_bytes(), report.read_bytes(), target, commit, False)
        (packages / "dependencies.json").write_bytes(encode(inventory))
        run(sys.executable, "tests/package_smoke.py", packages, commit)
        check_source(tree, commit)
        packages.rename(output)
    return binding


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    print(encode(build(args.output, args.commit)).decode(), end="")
