import std;

let operations: u8[8] = [0x51, 0x58, 0x59, 0x5a, 0x5c, 0x5d, 0x5e, 0x5f];
let integer_operations: u8[3] = [0x2a, 0x2c, 0x2d];
let prefixes: u8[2] = [0xf2, 0xf3];

fn select(key: u64) {
    print(str("    cmpl $", key, ", %ecx\n    je .Lscalar", key));
}

fn opcode(prefix: u8, rex: u8, second: u8, modrm: u8) {
    if prefix != 0 { print(str("    .byte ", prefix)); }
    if rex != 0 { print(str("    .byte ", rex)); }
    print(str("    .byte 15, ", second, ", ", modrm));
}

fn main() {
    print(".text\n.globl knix_windows_sse_scalar\nknix_windows_sse_scalar:");
    print("    stmxcsr 20(%rdx)\n    ldmxcsr 16(%rdx)\n    movq (%rdx), %xmm0\n    movq 8(%rdx), %xmm1");
    for prefix in prefixes {
        let key = (prefix as u64) << 8;
        for operation in operations { select(key | operation); }
        for predicate in 8 { select(key | 0xc2 | ((predicate as u64) << 17)); }
        for operation in integer_operations { select(key | operation); select(0x10000 | key | operation); }
    }
    for prefix in [0, 0x66] {
        select(((prefix as u64) << 8) | 0x2e);
        select(((prefix as u64) << 8) | 0x2f);
    }
    print("    ldmxcsr 20(%rdx)\n    xorl %eax, %eax\n    retq");
    for prefix in prefixes {
        let key = (prefix as u64) << 8;
        for predicate in 8 {
            print(str(".Lscalar", key | 0xc2 | ((predicate as u64) << 17), ":"));
            opcode(prefix, 0, 0xc2, 0xc1);
            print(str("    .byte ", predicate, "\n    jmp .Lfloat_result"));
        }
        for operation in operations {
            print(str(".Lscalar", key | operation, ":"));
            opcode(prefix, 0, operation, 0xc1);
            print("    jmp .Lfloat_result");
        }
        for operation in integer_operations {
            for i in 2 {
                let wide = if i == 1 { 0x10000 as u64 } else { 0 };
                print(str(".Lscalar", wide | key | operation, ":"));
                if operation == 0x2a { print("    movq 8(%rdx), %rax"); }
                opcode(prefix, if i == 1 { 0x48 } else { 0 }, operation, if operation == 0x2a { 0xc0 } else { 0xc1 });
                print(if operation == 0x2a { "    jmp .Lfloat_result" } else { "    jmp .Lresult" });
            }
        }
    }
    for prefix in [0, 0x66] {
        for operation in [0x2e, 0x2f] {
            print(str(".Lscalar", ((prefix as u64) << 8) | (operation as u64), ":"));
            opcode(prefix as u8, 0, operation as u8, 0xc1);
            print("    lahf\n    movzbl %ah, %eax\n    jmp .Lresult");
        }
    }
    print(".Lfloat_result:\n    movq %xmm0, %rax\n.Lresult:\n    movq %rax, (%rdx)\n    stmxcsr 16(%rdx)\n    ldmxcsr 20(%rdx)\n    movl $1, %eax\n    retq");
}
