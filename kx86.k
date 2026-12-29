// Entrypoint: Pure-K `kx86` Linux x86_64 -> ARM64 Userspace ELF64 Translator.
// Runs both natively on Apple Silicon macOS AND as static Linux ARM64 `kx86-linux-arm64`
// registered via `binfmt_misc` inside Pure-K `kvmm --tso` MicroVMs (ZERO QEMU).

import std;
import os;
import knix_core.application.kx86_runner;

fn main() {
    let av = args();
    if av.len < 2 {
        write_stderr("Usage: kx86 <x86_64-linux-elf> [args...]\n");
        exit(2);
    }
    var guest_argv: const u8[:][>..] = [];
    for i in 1..av.len { guest_argv.push(av[i]); }
    var vm = knix_kx86::Kx86Vm {};
    var err: u8[>..] = [];
    if !knix_kx86::run_elf_file(av[1], guest_argv[..], false, vm, err) {
        write_stderr(str("kx86 error: ", err[..], "\n")[..]);
        exit(1);
    }
    if vm.exit_code != 0 { exit(vm.exit_code); }
}
