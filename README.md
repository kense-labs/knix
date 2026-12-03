# Knix

Knix is an independently implemented library OS written in K. It runs Linux
ELF programs on x86-64 and AArch64.

```sh
make check K="$(sh scripts/toolchain.sh)"
./build/knix inspect /path/to/static-x86-64-program
./build/knix run -- ./build/fixtures/hello x
./build/knix run --ro /input ./build/fixtures/data -- ./build/fixtures/files /input
```

Inspection runs on macOS and Linux. Guest execution requires a matching Linux
host with 4 KiB pages and a sibling `knix-bootstrap` binary from the build. Use
a dedicated VM for guest validation. Both profiles cover a read-only virtual
filesystem, static musl and explicit glibc interpreter handoff. The x86-64
profile also covers guest signals and pthread synchronization.

See the [domain model](docs/design.md) and
[compatibility and verification](docs/compatibility.md).
