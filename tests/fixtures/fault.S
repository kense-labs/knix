.section .text
.global _start
_start:
#if defined(BREAKPOINT)
    int3
#elif defined(SINGLE_STEP)
    pushfq
    orq $0x100, (%rsp)
    popfq
    nop
#elif defined(DIVIDE_ZERO)
    xorl %ecx, %ecx
    xorl %edx, %edx
    movl $1, %eax
    divl %ecx
#elif defined(SIMD_INVALID)
    movl $0x1f00, -4(%rsp)
    ldmxcsr -4(%rsp)
    xorps %xmm0, %xmm0
    divss %xmm0, %xmm0
#endif
    ud2
.section .note.GNU-stack,"",@progbits
