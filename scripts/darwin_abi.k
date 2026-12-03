import std;
import os;

fn emit(name: const u8[:], instructions: const u8[:]) {
    write_stdout(str(".p2align 4\n.globl _", name, "\n_", name, ":\n", instructions, "\n"));
}

fn main() {
    write_stdout(".text\n#if defined(__arm64__)\n");
    emit("knix_darwin_open", "b _open");
    emit("knix_darwin_fstat", "b _fstat");
    emit("knix_darwin_pread", "b _pread");
    emit("knix_darwin_errno", "str x30, [sp, #-16]!\nbl ___error\nldr w0, [x0]\nldr x30, [sp], #16\nret");
    write_stdout("#elif defined(__x86_64__)\n");
    // open is variadic and takes no vector arguments in this call.
    emit("knix_darwin_open", "xorl %eax, %eax\njmp _open");
    emit("knix_darwin_fstat", "jmp _fstat$INODE64");
    emit("knix_darwin_pread", "jmp _pread");
    emit("knix_darwin_errno", "subq $8, %rsp\ncallq ___error\nmovl (%rax), %eax\naddq $8, %rsp\nretq");
    write_stdout("#else\n#error Knix macOS inspection requires arm64 or x86-64\n#endif\n");
}
