"""Reconstruct the fixture's Git objects independently of either controller."""
import hashlib
import json
from pathlib import Path
import unittest

DOCS = Path(__file__).resolve().parents[1] / "docs"
DATA = DOCS / "evidence/ga-dev"
CONFLICT = b"<<<<<<< HEAD\nmain\n=======\ntopic\n>>>>>>> topic\n"
IDENT = "Knix <test@example.invalid> 1700000000 +0000"


def oid(kind, data):
    return hashlib.sha1(f"{kind} {len(data)}\0".encode() + data).hexdigest()


def tree(price):
    return oid("tree", b"".join(b"100644 " + name + b"\0" + bytes.fromhex(oid("blob", content))
                                for name, content in [(b"price.txt", price), (b"stable.txt", b"retain\n")]))


def commit(message, *parents):
    price = (message + "\n").encode()
    body = f"tree {tree(price)}\n"
    body += "".join(f"parent {parent}\n" for parent in parents)
    return oid("commit", (body + f"author {IDENT}\ncommitter {IDENT}\n\n{message}\n").encode())


def stage(content, number=0, name="price.txt"):
    return f"100644 {oid('blob', content)} {number}\t{name}\n"


def expected(action, writer, reader, current):
    base = commit("base")
    main, topic = commit("main", base), commit("topic", base)
    merged = commit("resolved", main, topic)
    unmerged = "".join(stage(value, i) for i, value in enumerate([b"base\n", b"main\n", b"topic\n"], 1))
    history = {}
    for phase in ("create", "conflict", "recover", "reopen"):
        pending = phase == "conflict"
        after = phase in ("recover", "reopen")
        resolved = after and action == "resolve"
        controller = reader if after else writer
        price = CONFLICT if pending else b"resolved\n" if resolved else b"main\n"
        parents = f"{merged} {main} {topic}\n" if resolved else f"{main} {base}\n"
        index = (unmerged if pending else stage(price)) + stage(b"retain\n", name="stable.txt") + parents
        finish = parents + tree(price) + "\n"
        stdout = {
            "create": f"{main}\n{topic}\n",
            "conflict": ("Auto-merging price.txt\nCONFLICT (content): Merge conflict in price.txt\n"
                         "Automatic merge failed; fix conflicts and then commit the result.\n"),
            "recover": "UU price.txt\n" + unmerged + finish,
            "reopen": f"dangling tree {tree(CONFLICT)}\n" + finish,
        }[phase]
        history[phase] = dict(controller=controller, exclusive=controller == current,
                              exit=int(pending), stdout=stdout, merging=pending,
                              auto_merge=tree(CONFLICT) if pending else None,
                              head=merged if resolved else main,
                              index=hashlib.sha256(index.encode()).hexdigest(),
                              price=hashlib.sha256(price).hexdigest())
    return history


def audit(target, record):
    old = json.loads((DOCS / "rc-1bcf175.json").read_bytes())["targets"][target]["binaries"]["knix"]
    new = json.loads((DATA / "provenance/rebuild.json").read_bytes())["targets"][target]["matches"]["knix"]
    audit_pair(target, record, old, new)


def audit_pair(target, record, old, new):
    roles = dict(native=("native", "native"), guest=(new, new), upgrade=(old, new), rollback=(new, old))
    if old == new or set(record["results"]) != {"abort", "resolve"}:
        raise ValueError("invalid matrix")
    for action, cases in record["results"].items():
        if cases.keys() != roles.keys():
            raise ValueError("missing controller path")
        for case, pair in roles.items():
            wanted = expected(action, *pair, new)
            if json.dumps(cases[case], sort_keys=True) != json.dumps(wanted, sort_keys=True):
                raise ValueError((target, action, case))


class GitRecovery(unittest.TestCase):
    def test_archive(self):
        for target in ("linux-x64", "linux-arm64"):
            with self.subTest(target=target):
                audit(target, json.loads((DATA / "git" / (target + ".json")).read_bytes()))

    def test_changed_history(self):
        for phase, changes in (("create", dict(controller="native")), ("conflict", dict(exit=0)),
                               ("conflict", dict(auto_merge=None)), ("recover", dict(index="0"*64)),
                               ("recover", dict(exclusive=True)), ("reopen", dict(head="0"*40)),
                               ("reopen", dict(stdout=""))):
            record = json.loads((DATA / "git/linux-x64.json").read_bytes())
            record["results"]["resolve"]["rollback"][phase].update(changes)
            with self.subTest(phase=phase, changes=changes), self.assertRaises(ValueError):
                audit("linux-x64", record)


if __name__ == "__main__":
    unittest.main()
