# Knix

Knix is an independently implemented library OS written in K. It runs Linux
ELF programs on x86-64 and AArch64.

```sh
make check K="$(sh scripts/toolchain.sh)"
./build/knix inspect /path/to/program
./build/knix run -- /path/to/program
./build/knix run --ro /input /path/to/data -- /path/to/reader /input
```

Inspection runs on macOS and Linux. Verified guest execution runs on a
matching Linux host with 4 KiB pages and a sibling `knix-bootstrap` binary
from the build. Use a dedicated VM for guest validation. Both Linux profiles
cover a read-only virtual filesystem, static musl and explicit glibc
interpreter handoff, guest signals, and pthread synchronization. The Windows
x64 guest runner is available as a cross-built preview.

See the [domain model](docs/design.md) and
[compatibility and verification](docs/compatibility.md).
