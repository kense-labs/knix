#if !FAULT && !LOOP && !NETWORK
.section .rodata
message:
    .ascii "hello from knix on aarch64\n"
.set message_size, . - message
#endif

.section .text
.global _start
_start:
#if FAULT
    udf #0
#elif LOOP
    b _start
#elif NETWORK
    mov x0, #2
    mov x1, #1
    mov x2, #0
    mov x8, #198
    svc #0
    cmn x0, #97
    b.eq network_denied
    cmp x0, #0
    b.lt network_error
    mov x8, #57
    svc #0
    b network_exit
network_denied:
    mov x0, #42
    b network_exit
network_error:
    mov x0, #99
network_exit:
    mov x8, #93
    svc #0
    udf #0
#else
    mov x9, sp
    tst x9, #15
    b.ne fail
    ldr x9, [sp]
    cmp x9, #2
    b.ne fail
    adr x9, buffer
    ldr x10, [x9]
    cbnz x10, fail

    mov x8, #172
    svc #0
    cmp x0, #0
    b.le fail

    mov x8, #10000
    svc #0
    cmn x0, #38
    b.ne fail

    mov x0, #-100
    ldr x1, [sp, #16]
    mov x2, #0
    mov x3, #0
    mov x8, #56
    svc #0
    cmn x0, #2
    b.eq inaccessible
    cmp x0, #0
    b.lt fail
    mov x19, x0

    adr x1, buffer
    mov x2, #6
    mov x8, #63
    svc #0
    cmp x0, #6
    b.ne fail
    adr x9, buffer
    ldrb w10, [x9]
    cmp w10, #'a'
    b.ne fail
    ldrb w10, [x9, #5]
    cmp w10, #'f'
    b.ne fail

    mov x0, x19
    mov x8, #57
    svc #0
    cbnz x0, fail

    mov x0, #1
    mov x1, #1
    mov x2, #1
    mov x8, #64
    svc #0
    cmn x0, #14
    b.ne fail

    mov x0, #1
    adr x1, message
    mov x20, #message_size
    mov x2, x20
    mov x8, #64
    svc #0
    cmp x0, x20
    b.ne fail
    mov x0, #42
    b exit
inaccessible:
    mov x0, #98
    b exit
fail:
    mov x0, #99
exit:
    mov x8, #93
    svc #0
    udf #0

.section .bss
.balign 8
buffer:
    .zero 8
#endif

.section .note.GNU-stack,"",@progbits
