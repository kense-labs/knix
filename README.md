# Knix

Knix is an independently implemented library OS written in K. Its current
target is the Linux x86-64 ABI for ELF programs.

```sh
make check K="$(sh scripts/toolchain.sh)"
./build/knix inspect /path/to/static-x86-64-program
./build/knix run -- ./build/fixtures/hello x
./build/knix run --ro /input ./build/fixtures/data -- ./build/fixtures/files /input
```

Inspection runs on macOS and Linux. Guest execution requires Linux x86-64
and a sibling `knix-bootstrap` binary from the build. Use a dedicated VM
for guest validation. The current profile covers a read-only virtual
filesystem, static musl and explicit glibc interpreter handoff, guest signals,
and pthread synchronization.

See the [domain model](docs/design.md) and
[compatibility and verification](docs/compatibility.md).
