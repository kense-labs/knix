"""Bounded guest sleep scheduling and deadline arithmetic."""
from pathlib import Path
import hashlib
import os
import re
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]


def require(condition,reason):
    if not condition:
        raise RuntimeError(reason)


def change(text,old,new):
    require(text.count(old)==1,old)
    return text.replace(old,new)


def model():
    jar=Path(os.environ["TLA2TOOLS_JAR"]).resolve()
    for size in (3,64):
        base=change((HERE/"DarwinSleep.tla").read_text(),"Limit == 3",f"Limit == {size}")
        for name,text,error in [
            ("base",base,None),
            ("early",change(base,"ELSE IF clock >= deadline","ELSE IF clock + 1 >= deadline"),"Invariant NoEarlyWake is violated."),
            ("sibling",change(base,"IF ~ran","IF ~ran /\\ clock > 0"),"Invariant SiblingProgress is violated."),
            ("stuck",change(base,"WF_vars(Step)","TRUE"),"Temporal property Resume was violated."),
        ]:
            with tempfile.TemporaryDirectory() as folder:
                path=Path(folder)
                (path/"DarwinSleep.tla").write_text(text)
                (path/"DarwinSleep.cfg").write_bytes((HERE/"DarwinSleep.cfg").read_bytes())
                cmd=["java","-cp",str(jar),"tlc2.TLC","-workers","1"]
                if error and name!="stuck":
                    cmd.append("-continue")
                r=subprocess.run(cmd+["DarwinSleep"],cwd=path,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=90)
                log=r.stdout
                seen=set(re.findall("^Error: (.*)$",log,re.M))
                totals=re.findall(r"^([\d,]+) states generated, ([\d,]+) distinct states found, 0 states left on queue\.$",log,re.M)
                require(len(totals)==1 and int(totals[0][1].replace(",",""))>0,log[-2000:])
                if error:
                    trace="The following behavior constitutes a counter-example:" if name=="stuck" else "The behavior up to this point is:"
                    require(seen=={error,trace} and r.returncode==(13 if name=="stuck" else 0) and "State 2:" in log,log[-2000:])
                else:
                    require(not seen and r.returncode==0 and "Finished checking temporal properties" in log and
                            "Model checking completed. No error has been found." in log,log[-2000:])
                print("TLC DarwinSleep",size,name,*totals[0],"0 states left on queue",error or "PASS")


def prove():
    sources={"src/application/darwin_run.k","src/application/darwin_threads.k","src/domain/execution/thread_group.k"}
    anchors=(HERE/"darwin_sleep.sha256").read_text().splitlines()
    require(len(anchors)==len(sources),"missing sleep anchor")
    for entry in anchors:
        digest,path=entry.split()
        sources.remove(path)
        require(hashlib.sha256((ROOT/path).read_bytes()).hexdigest()==digest,path)
    source=(ROOT/"src/application/darwin_threads.k").read_text()
    body=source.split("fn park_sleep(",1)[1].split("fn futex(",1)[0]
    limit=int(re.search(r"let limit: i64 = (\d+);",body)[1])
    scale=int(re.search(r"let seconds = min\(sec, limit / (\d+)\) \* \1;",body)[1])
    for expr in ("let origin = if absolute { 0 } else { now(false) };",
                 "let duration = if sec > limit / 1000000000 { limit } else { seconds + min(nsec, limit - seconds) };",
                 "c.sleep_realtime = absolute && realtime;",
                 "c.sleep_until = origin + min(duration, limit - origin);"):
        require(body.count(expr)==1,expr)
    base=f"""(set-logic QF_LIA)
(declare-const sec Int)
(declare-const ns Int)
(declare-const now Int)
(declare-const absolute Bool)
(define-fun cap () Int {limit})
(define-fun minimum ((a Int) (b Int)) Int (ite (< a b) a b))
(assert (and (<= 0 sec) (<= sec cap) (<= 0 ns) (< ns 1000000000) (<= 0 now) (<= now cap)))
(define-fun origin () Int (ite absolute 0 now))
(define-fun whole () Int (* (minimum sec {limit//scale}) {scale}))
(define-fun duration () Int (ite (> sec {limit//scale}) cap (+ whole (minimum ns (- cap whole)))))
(define-fun wake () Int (+ origin (minimum duration (- cap origin))))
(define-fun expected () Int (minimum 9223372036854775807 (+ (* sec 1000000000) ns (ite absolute 0 now))))
(assert (or (> whole cap) (> duration cap) (> wake cap) (distinct wake expected)))
(check-sat)
"""
    for name,text in [
        ("base",base),
        ("seconds",change(base,f"(> sec {limit//scale})","false")),
        ("origin",change(base,"(minimum duration (- cap origin))","duration")),
        ("absolute",change(base,"origin () Int (ite absolute 0 now)","origin () Int now")),
    ]:
        if name!="base":
            text+="(get-value (sec ns now absolute))\n"
        result=subprocess.run(["z3","-in"],input=text,capture_output=True,text=True,timeout=20,check=True)
        log=result.stdout.strip()
        require(not result.stderr and (log=="unsat" if name=="base" else
            re.fullmatch(r"sat\s+\(\(sec \d+\)\s+\(ns \d+\)\s+\(now \d+\)\s+\(absolute (?:true|false)\)\)",log)),log)
        print("Z3 DarwinSleep",name,log.replace("\n"," "))


if __name__=="__main__":
    prove()
    model()
