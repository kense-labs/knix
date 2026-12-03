.section .text,"ax"
.global _start
_start:
#if defined(TEST_CPU_LOOP)
    b _start
#elif defined(TEST_SYSCALL_LOOP)
    mov x8, #172
    svc #0
    b _start
#elif defined(TEST_SHARED_READ)
    ldr x7, [x0]
#elif defined(TEST_UNMAPPED)
    mov x7, #0
    ldr x0, [x7]
#elif defined(TEST_CODE_WRITE)
    adr x7, _start
    str wzr, [x7]
#elif defined(TEST_STACK_EXEC)
    mov x7, sp
    movz w6, #0x03c0
    movk w6, #0xd65f, lsl #16 // RET
    str w6, [x7]
    blr x7
#else
    mov x7, sp
    tst x7, #15
    b.ne failed
    ldr x7, [sp]
    cmp x7, #1
    b.ne failed
    ldr x7, [sp, #8]
    ldr w6, [x7]
    movz w5, #0x6e6b
    movk w5, #0x7869, lsl #16 // knix
    cmp w6, w5
    b.ne failed
    ldrb w6, [x7, #4]
    cbnz w6, failed

    adrp x7, zeroed
    add x7, x7, :lo12:zeroed
    ldr x6, [x7]
    cbnz x6, failed
    mov x6, #42
    str x6, [x7]

    // The GlobalPlatform TA return call uses this same syscall number.
    mov x8, #0
    svc #0
    cmn x0, #38
    b.ne failed
    mov x1, #0x123
    mov x4, #0x456
    mov x8, #172
    svc #0
    cmp x0, #1
    b.ne failed
    cmp x1, #0x123
    b.ne failed
    cmp x4, #0x456
    b.ne failed
    cmp x8, #172
    b.ne failed
    mov x8, #178
    svc #0
    cmp x0, #1
    b.ne failed

    ldr x0, [x7]
    mov x8, #94
    svc #0
#endif
failed:
    mov x0, #99
    mov x8, #93
    svc #0
    brk #0

.section .bss,"aw",%nobits
.balign 8
zeroed:
    .skip 8

.section .note.GNU-stack,"",%progbits
