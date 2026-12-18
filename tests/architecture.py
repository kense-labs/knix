"""Enforce the dependency direction of the Knix contexts."""

from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / "src"
IMPORT = re.compile(r"^\s*import\s+([\w.]+)", re.MULTILINE)
NATIVE = re.compile(r"^\s*(?:pure\s+)?extern\b", re.MULTILINE)
FORBIDDEN_UPSTREAM = re.compile(
    r"\b(?:brave|chromewebstore|kgpui|kos-desktop|wayland)\b", re.IGNORECASE
)
LAYERS = {
    "adapters": {"adapters", "application"},
    "application": {"application", "domain", "shim", "platform"},
    "domain": {"domain"},
    "platform": {"platform"},
    "shim": {"shim", "domain"},
}


def check():
    modules = sorted(SOURCE.rglob("*.k"))
    assert modules, "no modules were checked"
    for path in modules:
        relative = path.relative_to(SOURCE)
        if relative == Path("knix_core.k"):
            continue
        layer, context, *_ = relative.parts
        source = path.read_text()
        hit = FORBIDDEN_UPSTREAM.search(source)
        assert not hit, f"{path}: forbidden upper-layer reference {hit.group(0)!r}"
        allowed = LAYERS[layer]
        if layer == "domain":
            assert not NATIVE.search(source), f"{path}: native declaration in domain"
        for name in IMPORT.findall(source):
            if name in {"std", "os", "slice_pool"}:
                assert layer != "domain", f"{path}: domain imports {name}"
                continue
            if name == "kcli":
                assert layer == "adapters", f"{path}: non-adapter imports {name}"
                continue
            parts = name.split(".")
            assert parts[0] in allowed, f"{path}: forbidden import {name}"
            assert SOURCE.joinpath(*parts).with_suffix(".k").is_file(), (
                f"{path}: unknown module {name}"
            )
            if layer == "domain":
                assert ".".join(parts[:2]) == f"{layer}.{context}", (
                    f"{path}: domain context imports another context directly"
                )


if __name__ == "__main__":
    check()
    print("architecture contracts passed")
