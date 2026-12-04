.section .text.entry,"ax"
.global _start
_start:
    ldr w0, =0xbf00ff01
    smc #0
    ldr w8, =0x384fb3e0
    cmp w0, w8
    b.ne failed
    ldr w8, =0xe7f811e3
    cmp w1, w8
    b.ne failed
    ldr w8, =0xaf630002
    cmp w2, w8
    b.ne failed
    ldr w8, =0xa5d5c51b
    cmp w3, w8
    b.ne failed

    ldr w0, =0xbf00ff03
    smc #0
    cmp w0, #2
    b.ne failed
#if defined(KNIX_ADMISSION)
    adr x0, __probe_bss_start
    adr x2, __probe_bss_end
    sub x2, x2, x0
    mov w1, #0
    bl memset
    adr x9, __probe_stack
    mov sp, x9
    mov w0, #0
    mov x1, #0
    bl k_init
#if defined(KNIX_EXECUTION)
    mov w0, #1
#else
    mov w0, #0
#endif
    bl verify_admission
    cbnz w0, admission_failed
    adr x10, admission_passed_message
#else
    adr x10, passed_message
#endif
    b log
#if defined(KNIX_ADMISSION)
.global admission_failed
admission_failed:
    mov x9, #0x09000000
    adr x10, hex_digits
    ubfx w11, w0, #4, #4
    ldrb w11, [x10, w11, uxtw]
    str w11, [x9]
    and w11, w0, #15
    ldrb w11, [x10, w11, uxtw]
    str w11, [x9]
    adr x10, admission_failed_message
    b log
#endif
failed:
    adr x10, failed_message
log:
    mov x9, #0x09000000
next:
    ldrb w11, [x10], #1
    cbz w11, power_off
wait_uart:
    ldr w12, [x9, #0x18]
    tbnz w12, #5, wait_uart
    str w11, [x9]
    b next
power_off:
    ldr w0, =0x84000008
    smc #0
1:
    wfi
    b 1b
.ltorg
passed_message:
    .asciz "KNIX_OPTEE_ABI_PASS\n"
failed_message:
    .asciz "KNIX_OPTEE_ABI_FAIL\n"

#if defined(KNIX_ADMISSION)
admission_passed_message:
#if defined(KNIX_EXECUTION)
    .asciz "KNIX_OPTEE_EXECUTION_PASS\n"
#else
    .asciz "KNIX_OPTEE_ADMISSION_PASS\n"
#endif
admission_failed_message:
    .asciz "KNIX_OPTEE_ADMISSION_FAIL\n"
hex_digits:
    .ascii "0123456789abcdef"

.section .text
.balign 4
.global call_monitor
call_monitor:
    stp x19, x30, [sp, #-16]!
    mov x19, x3
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    smc #0
    stp x0, x1, [x19]
    stp x2, x3, [x19, #16]
    ldp x19, x30, [sp], #16
    ret

.section .rodata,"a"
.balign 8
.global fixture_start, fixture_end
fixture_start:
    .incbin KNIX_FIXTURE
fixture_end:
#if defined(KNIX_EXECUTION)
.balign 8
.global run_image_start, run_image_end, loop_image_start, loop_image_end
run_image_start:
    .incbin KNIX_RUN_IMAGE
run_image_end:
.balign 8
loop_image_start:
    .incbin KNIX_LOOP_IMAGE
loop_image_end:

.macro resource_image name, path
    .balign 8
    .global \name\()_start, \name\()_end
\name\()_start:
    .incbin "\path"
\name\()_end:
.endm

resource_image resource_io, KNIX_RESOURCE_IO
resource_image resource_denied, KNIX_RESOURCE_DENIED
resource_image resource_empty, KNIX_RESOURCE_EMPTY
resource_image resource_timeout, KNIX_RESOURCE_TIMEOUT
resource_image resource_fault, KNIX_RESOURCE_FAULT
#endif

#endif
