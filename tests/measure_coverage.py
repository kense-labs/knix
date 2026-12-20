#!/usr/bin/env python3
"""Measure Pure-K (.k) source-line E2E coverage for knix across platforms.

Supports:
  - macOS ARM64: Clang `-fprofile-instr-generate -fcoverage-mapping` (`llvm-cov export` + `#line` map)
  - Linux ARM64 / x86_64: GCC `--coverage` (`.gcov.json.gz` mapped via `#line`)
  - Multi-OS merge: `--merge-json cov-darwin.json cov-linux.json ...`
"""
from __future__ import annotations

import argparse
import collections
import gzip
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINE_RE = re.compile(r'^#line\s+(\d+)(?:\s+"([^"]+)")?')
TOP_K = {p.name for p in ROOT.glob("*.k")}


def norm_k_path(raw: str) -> str | None:
    raw = raw.replace("\\", "/")
    idx = raw.find("/knix/src/")
    if idx >= 0:
        return raw[idx + 6:]
    root_s = str(ROOT).replace("\\", "/") + "/"
    if raw.startswith(root_s):
        rel = raw[len(root_s):]
        if rel.startswith("src/") or rel in TOP_K:
            return rel
    if raw.startswith("src/") or raw in TOP_K:
        return raw
    base = Path(raw).name
    if base in TOP_K and ("/knix/" in raw or raw == base):
        return base
    return None


def parse_line_map(c_path: Path) -> dict[int, tuple[str, int]]:
    line_map: dict[int, tuple[str, int]] = {}
    cur_file: str | None = None
    cur_line = 0
    with open(c_path, "r", errors="replace") as f:
        for idx, line in enumerate(f, 1):
            m = LINE_RE.match(line)
            if m:
                cur_line = int(m.group(1))
                if m.group(2):
                    cur_file = norm_k_path(m.group(2))
            else:
                if cur_file:
                    line_map[idx] = (cur_file, cur_line)
                cur_line += 1
    return line_map


def fmt_ranges(nums: list[int]) -> str:
    if not nums:
        return ""
    nums = sorted(nums)
    out = []
    a = b = nums[0]
    for x in nums[1:]:
        if x <= b + 2:
            b = x
        else:
            out.append(f"{a}" if a == b else f"{a}-{b}")
            a = b = x
    out.append(f"{a}" if a == b else f"{a}-{b}")
    return ", ".join(out)


def collect_llvm_cov(cov_dir: Path, profdata: Path, objects: list[str]) -> dict[str, dict[int, int]]:
    maps: dict[str, dict[int, tuple[str, int]]] = {}
    for cfile in sorted(cov_dir.glob("*.c")):
        maps[cfile.name] = parse_line_map(cfile)
    llvm_cov = ["xcrun", "llvm-cov"] if sys.platform == "darwin" else ["llvm-cov"]
    objs = objects if objects else [str(cov_dir / "knix")]
    cmd = llvm_cov + ["export", "-skip-expansions", "-skip-functions", objs[0]]
    for obj in objs[1:]:
        cmd += ["-object", obj]
    cmd.append(f"-instr-profile={profdata}")
    raw = subprocess.check_output(cmd)
    data = json.loads(raw)

    k_lines: dict[str, dict[int, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for entry in data["data"]:
        for fobj in entry["files"]:
            raw_fname = fobj["filename"]
            fname = Path(raw_fname).name
            direct_kf = norm_k_path(raw_fname)
            if fname not in maps and not direct_kf:
                continue
            lmap = maps.get(fname)
            segs = fobj.get("segments", [])
            for i, s in enumerate(segs):
                line, _col, count, has_count = s[0], s[1], s[2], s[3]
                if not has_count:
                    continue
                next_line = segs[i + 1][0] if i + 1 < len(segs) else line
                end_line = max(line, next_line - 1) if next_line > line else line
                for cl in range(line, end_line + 1):
                    if direct_kf:
                        if cl not in k_lines[direct_kf] or count > k_lines[direct_kf][cl]:
                            k_lines[direct_kf][cl] = count
                    elif lmap and cl in lmap:
                        kf, kl = lmap[cl]
                        if kl not in k_lines[kf] or count > k_lines[kf][kl]:
                            k_lines[kf][kl] = count
    return k_lines


def collect_gcov_json(gcov_dir: Path) -> dict[str, dict[int, int]]:
    k_lines: dict[str, dict[int, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for jf in sorted(gcov_dir.glob("*.gcov.json.gz")):
        with gzip.open(jf, "rt", encoding="utf-8", errors="replace") as f:
            doc = json.load(f)
        for fobj in doc.get("files", []):
            kf = norm_k_path(fobj.get("file", ""))
            if not kf:
                continue
            for ln in fobj.get("lines", []):
                lno = int(ln["line_number"])
                cnt = int(ln["count"])
                if lno not in k_lines[kf] or cnt > k_lines[kf][lno]:
                    k_lines[kf][lno] = cnt
    return k_lines


def merge_json_reports(paths: list[str]) -> dict[str, dict[int, int]]:
    k_lines: dict[str, dict[int, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for p in paths:
        doc = json.loads(Path(p).read_text(encoding="utf-8"))
        for kf, info in doc.get("files", {}).items():
            for lno_s, cnt in info.get("lines", {}).items():
                lno = int(lno_s)
                if lno not in k_lines[kf] or cnt > k_lines[kf][lno]:
                    k_lines[kf][lno] = cnt
    return k_lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cov-dir", default=str(ROOT / "build/cov"))
    ap.add_argument("--profdata", default="")
    ap.add_argument("--objects", nargs="*", default=[])
    ap.add_argument("--gcov-dir", default="")
    ap.add_argument("--merge-json", nargs="*", default=[])
    ap.add_argument("--show-missed", action="store_true")
    ap.add_argument("--min-pct", type=float, default=0.0)
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    if args.merge_json:
        k_lines = merge_json_reports(args.merge_json)
    elif args.gcov_dir:
        k_lines = collect_gcov_json(Path(args.gcov_dir).resolve())
    else:
        cov_dir = Path(args.cov_dir).resolve()
        profdata = Path(args.profdata) if args.profdata else cov_dir / "merged.profdata"
        k_lines = collect_llvm_cov(cov_dir, profdata, args.objects)

    tot_hit = 0
    tot_all = 0
    report_files: dict[str, dict] = {}
    for kf in sorted(k_lines):
        ld = k_lines[kf]
        total = len(ld)
        hit = sum(1 for c in ld.values() if c > 0)
        missed = sorted(ln for ln, c in ld.items() if c == 0)
        pct = (100.0 * hit / total) if total else 100.0
        tot_hit += hit
        tot_all += total
        report_files[kf] = {
            "hit": hit,
            "total": total,
            "pct": round(pct, 2),
            "missed": missed,
            "lines": {str(ln): int(c) for ln, c in sorted(ld.items())},
        }
        line = f"{kf:46s} {hit:5d}/{total:5d} ({pct:6.2f}%)"
        if args.show_missed and missed:
            line += f"  missed: {fmt_ranges(missed)[:90]}"
        print(line)

    overall = (100.0 * tot_hit / tot_all) if tot_all else 0.0
    print("-" * 76)
    print(f"{'TOTAL':46s} {tot_hit:5d}/{tot_all:5d} ({overall:6.2f}%)")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {"hit": tot_hit, "total": tot_all, "pct": round(overall, 2), "files": report_files},
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )
    if args.min_pct > 0.0 and overall < args.min_pct:
        print(f"FAIL: coverage {overall:.2f}% < min_pct {args.min_pct:.2f}%", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
