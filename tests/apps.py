"""Record only workloads that reached their final assertions."""
import json
import os
from pathlib import Path
import shutil
from contextlib import contextmanager

CASES = {
    "coreutils": "echo cat mkdir cp mv rm",
    "SQLite": "sqlite3",
    "Python": "runtime asyncio subprocess tty",
    "Shell": "pipeline tty",
    "Git": "fsck",
    "GCC": "link",
}


class Applications:
    def __init__(self, path, strict):
        self.path = path
        self.strict = strict
        self.results = {}
        self._write()

    def _write(self):
        self.path.write_text(json.dumps(self.results, indent=2) + "\n")

    def record(self, name, case, status, reason=""):
        if case not in CASES[name].split():
            raise ValueError((name, case))
        print(f"{status} {name}/{case} {reason}", flush=True)
        self.results.setdefault(name, {})[case] = dict(status=status, reason=reason)
        self._write()

    @contextmanager
    def case(self, name, case):
        try:
            yield
        except Exception as exc:
            self.record(name, case, "FAIL", repr(exc)[:1000])
            raise
        self.record(name, case, "PASS")

    def finish(self):
        missing = []
        for name, cases in CASES.items():
            for case in cases.split():
                if case not in self.results.get(name, {}):
                    tool = {"Shell": "sh", "Git": "git", "GCC": "gcc", "Python": "python3"}.get(name, case)
                    path = shutil.which(tool)
                    reason = f"{tool} unavailable" if not path else f"{path}: check /usr mounts, prerequisites and glibc loader"
                    self.record(name, case, "SKIP", reason)
                if self.results[name][case]["status"] != "PASS":
                    missing.append(f"{name}/{case}")
        if missing and self.strict:
            raise RuntimeError("Required applications incomplete: " + ", ".join(missing))


def start(build):
    if not __debug__:
        raise RuntimeError("Integration tests require assertions")
    return Applications(Path(build) / "applications.json", os.getenv("KNIX_STRICT_APPS") == "1")
