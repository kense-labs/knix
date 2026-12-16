"""Exercise the Darwin host-program budget with real and sparse Linux ELFs."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
KNIX = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/"build/knix"
MIB = 1024*1024


def invoke(budget, *args, expected=0):
    env = os.environ.copy()
    env.pop("KNIX_PROGRAM_MIB", None)
    if budget is not None:
        env["KNIX_PROGRAM_MIB"] = str(budget)
    p = subprocess.run([KNIX,*args],env=env,capture_output=True,timeout=30)
    assert p.returncode == expected, (args,p.returncode,p.stderr[:300])
    return p


def compile_fixture(src,dest):
    subprocess.run(["zig","cc","-target","aarch64-linux-musl","-nostdlib","-static","-no-pie",
                    "-Wl,-e,_start",ROOT/"tests/fixtures"/src,"-o",dest],check=True,timeout=60)


def main():
    with tempfile.TemporaryDirectory() as directory:
        tmp=Path(directory)
        app=tmp/"data"
        compile_fixture("program_data_arm64.S",app)
        assert 64*MIB < app.stat().st_size < 96*MIB
        for invalid in ("0","63","513","96x","-1","9999999999999999999"):
            report=invoke(invalid,"inspect","--json",app,expected=2)
            assert json.loads(report.stdout)["error"]=="invalid_program_budget"
        report=json.loads(invoke(None,"inspect","--json",app).stdout)
        assert report["mapped_bytes"]>64*MIB
        invoke(None,"run","--mem-limit","16","--",app,expected=100)
        for budget in (64,65):
            report=invoke(budget,"inspect","--json",app,expected=2)
            assert json.loads(report.stdout)["error"]=="program_too_large"
            assert b"program_too_large" in invoke(budget,"run","--",app,expected=126).stderr
        report=json.loads(invoke(96,"inspect","--json",app).stdout)
        assert report["mapped_bytes"]>64*MIB
        invoke(96,"run","--mem-limit","16","--",app,expected=100)
        print("PASS program budget and 65 MiB loadable data independent of runtime arena")
        tiny=tmp/"hello"
        compile_fixture("hello_arm64.S",tiny)
        inp=tmp/"input"
        inp.write_bytes(b"abcdef")
        # An expanded host program budget must not change the --ro file grant.
        invoke(96,"run","--ro","/input",app,"--",tiny,"/input",expected=126)
        original=json.loads(invoke(None,"inspect","--json",tiny).stdout)
        with tiny.open("ab") as f:
            f.truncate(512*MIB)
        assert json.loads(invoke(512,"inspect","--json",tiny).stdout)==original
        assert invoke(512,"run","--ro","/input",inp,"--",tiny,"/input",expected=42).stdout==b"hello from knix on aarch64\n"
        with tiny.open("ab") as f:
            f.truncate(512*MIB+1)
        assert b"program_too_large" in invoke(512,"run","--",tiny,expected=126).stderr
        assert json.loads(invoke(None,"inspect","--json",tiny).stdout)==original
        assert invoke(None,"run","--ro","/input",inp,"--",tiny,"/input",expected=42).stdout==b"hello from knix on aarch64\n"
        print("PASS sparse file above 512 MiB by default and explicit budget rejection")


if __name__ == "__main__":
    main()
