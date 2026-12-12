import os;

fn main() {
    write_stdout("""
        .text
        .globl _start
        .type _start, @function
        _start:
            movq (%rsp), %r12
            cmpq $2, %r12
            je .Lunaligned_cx16

            movabsq $0x100000000, %rcx
            leal -1(%ecx), %edx
            movl $0xffffffff, %eax
            cmpq %rax, %rdx
            jne .Lfail_lanes

            // Ubuntu tr uses packed integer operations on extended XMM registers.
            movdqa .Llanes(%rip), %xmm8
            paddd .Ldelta(%rip), %xmm8
            movdqa .Lsum(%rip), %xmm7
            pcmpeqw %xmm7, %xmm8
            pmovmskb %xmm8, %eax
            cmpl $65535, %eax
            jne .Lfail_lanes
            pxor %xmm8, %xmm8
            paddd %xmm7, %xmm8
            pcmpgtd %xmm7, %xmm8
            pcmpgtw %xmm8, %xmm7
            packuswb %xmm7, %xmm8
            pmovmskb %xmm8, %eax
            testl %eax, %eax
            jne .Lfail_lanes

            // 1. CPUID leaf 1 ECX feature bits: CMPXCHG16B(13), MOVBE(22), POPCNT(23).
            movl $1, %eax
            xorl %ecx, %ecx
            cpuid
            andl $0x00c02000, %ecx
            cmpl $0x00c02000, %ecx
            jne .Lfail_cpuid

            // 2. 1-operand memory mul / imul (8-bit and 64-bit + CF/OF checked before cmp).
            movl $200, %eax
            mulb .Lm_u8(%rip)
            jnc .Lfail_mul
            jno .Lfail_mul
            cmpw $600, %ax
            jne .Lfail_mul

            movl $0xfb, %eax
            imulb .Lm_s8(%rip)
            jc .Lfail_mul
            jo .Lfail_mul
            cmpw $0xffec, %ax
            jne .Lfail_mul

            movabsq $0xffffffffffffffff, %rax
            mulq .Lm_u64(%rip)
            jnc .Lfail_mul
            jno .Lfail_mul
            cmpq $1, %rax
            jne .Lfail_mul
            movabsq $0xfffffffffffffffe, %rcx
            cmpq %rcx, %rdx
            jne .Lfail_mul

            movabsq $0x8000000000000000, %rax
            imulq .Lm_neg1(%rip)
            jnc .Lfail_mul
            jno .Lfail_mul
            movabsq $0x8000000000000000, %rcx
            cmpq %rcx, %rax
            jne .Lfail_mul
            testq %rdx, %rdx
            jne .Lfail_mul

            movq $-3, %rax
            imulq .Lm_five(%rip)
            jc .Lfail_mul
            jo .Lfail_mul
            cmpq $-15, %rax
            jne .Lfail_mul
            cmpq $-1, %rdx
            jne .Lfail_mul

            // 3. BSWAP (32-bit and 64-bit).
            movl $0x12345678, %eax
            bswapl %eax
            cmpl $0x78563412, %eax
            jne .Lfail_bswap
            movabsq $0x0123456789abcdef, %rax
            bswapq %rax
            movabsq $0xefcdab8967452301, %rcx
            cmpq %rcx, %rax
            jne .Lfail_bswap

            // 4. POPCNT (64-bit reg, 64-bit mem zero->ZF=1, 32-bit mem, 16-bit mem; ZF checked before cmp).
            movabsq $0xf0f0f0f0f0f0f0f0, %rcx
            popcntq %rcx, %rax
            jz .Lfail_popcnt
            cmpq $32, %rax
            jne .Lfail_popcnt

            popcntq .Lm_zero(%rip), %rax
            jnz .Lfail_popcnt
            testq %rax, %rax
            jne .Lfail_popcnt

            popcntl .Lm_u32(%rip), %eax
            jz .Lfail_popcnt
            cmpq $3, %rax
            jne .Lfail_popcnt

            xorl %eax, %eax
            popcntw .Lm_u16(%rip), %ax
            jz .Lfail_popcnt
            cmpw $8, %ax
            jne .Lfail_popcnt

            // 5. LOCK CMPXCHG16B (mismatch updates RAX:RDX, match swaps memory).
            leaq .Lcx16_buf(%rip), %r8
            movabsq $0x1111222233334444, %rax
            movabsq $0x5555666677778888, %rdx
            movq %rax, 0(%r8)
            movq %rdx, 8(%r8)

            movq $1, %rax
            movq $2, %rdx
            movabsq $0xaaaabbbbccccdddd, %rbx
            movabsq $0x123456789abcdef0, %rcx
            lock cmpxchg16b 0(%r8)
            jz .Lfail_cx16
            movabsq $0x1111222233334444, %r9
            cmpq %r9, %rax
            jne .Lfail_cx16
            movabsq $0x5555666677778888, %r9
            cmpq %r9, %rdx
            jne .Lfail_cx16

            lock cmpxchg16b 0(%r8)
            jnz .Lfail_cx16
            cmpq %rbx, 0(%r8)
            jne .Lfail_cx16
            cmpq %rcx, 8(%r8)
            jne .Lfail_cx16

            // 6. MOVBE (load/store 64-bit, 32-bit, 16-bit).
            leaq .Lmovbe_buf(%rip), %r8
            movbeq .Lm_be64(%rip), %rax
            movabsq $0x0807060504030201, %rcx
            cmpq %rcx, %rax
            jne .Lfail_movbe
            movbeq %rax, 0(%r8)
            movq 0(%r8), %rdx
            cmpq .Lm_be64(%rip), %rdx
            jne .Lfail_movbe

            movl $0x11223344, %eax
            movbel %eax, 8(%r8)
            movl 8(%r8), %edx
            cmpl $0x44332211, %edx
            jne .Lfail_movbe
            movbel 8(%r8), %ecx
            cmpl $0x11223344, %ecx
            jne .Lfail_movbe

            movl $0x55aa, %eax
            movbew %ax, 12(%r8)
            movzwl 12(%r8), %edx
            cmpl $0xaa55, %edx
            jne .Lfail_movbe

            // 7. CRC32C of "123456789" == 0xe3069283 via 64+8 and 32+16+16+8.
            movl $0xffffffff, %eax
            crc32q .Lm_crc8(%rip), %rax
            crc32b .Lm_crc1(%rip), %eax
            notl %eax
            cmpl $0xe3069283, %eax
            jne .Lfail_crc32

            movl $0xffffffff, %eax
            crc32l .Lm_crc8(%rip), %eax
            crc32w .Lm_crc8+4(%rip), %eax
            crc32w .Lm_crc8+6(%rip), %eax
            movzbl .Lm_crc1(%rip), %ecx
            crc32b %cl, %eax
            notl %eax
            cmpl $0xe3069283, %eax
            jne .Lfail_crc32

            movl $42, %edi
            jmp .Lexit

        .Lunaligned_cx16:
            leaq .Lcx16_buf+8(%rip), %r8
            lock cmpxchg16b 0(%r8)
            movl $79, %edi
            jmp .Lexit

        .Lfail_lanes:
            movl $68, %edi
            jmp .Lexit
        .Lfail_cpuid:
            movl $61, %edi
            jmp .Lexit
        .Lfail_mul:
            movl $62, %edi
            jmp .Lexit
        .Lfail_bswap:
            movl $63, %edi
            jmp .Lexit
        .Lfail_popcnt:
            movl $64, %edi
            jmp .Lexit
        .Lfail_cx16:
            movl $65, %edi
            jmp .Lexit
        .Lfail_movbe:
            movl $66, %edi
            jmp .Lexit
        .Lfail_crc32:
            movl $67, %edi
        .Lexit:
            movl $60, %eax
            syscall
            ud2
        .size _start, .-_start

        .section .rodata
        .balign 8
        .balign 16
        .Llanes:  .long -1, 10, 0x7fffffff, 0
        .Ldelta:  .long 1, 2, 1, -1
        .Lsum:    .long 0, 12, 0x80000000, -1
        .Lm_u64:  .quad 0xffffffffffffffff
        .Lm_neg1: .quad -1
        .Lm_five: .quad 5
        .Lm_zero: .quad 0
        .Lm_be64: .quad 0x0102030405060708
        .Lm_crc8: .ascii "12345678"
        .Lm_crc1: .ascii "9"
        .Lm_u8:   .byte 3
        .Lm_s8:   .byte 4
        .balign 4
        .Lm_u32:  .long 0x80000005
        .Lm_u16:  .word 0x00ff

        .bss
        .balign 16
        .Lcx16_buf:
            .zero 32
        .Lmovbe_buf:
            .zero 32
        .section .note.GNU-stack,"",%progbits
        """);
}
