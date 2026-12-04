.section .text,"ax"
.global _start

.macro syscall number
    mov x8, #\number
    svc #0
.endm

.macro expect value
    .if \value < 0
        cmn x0, #-\value
    .else
        cmp x0, #\value
    .endif
    b.ne failed
.endm

.macro open_input flags=0
    mov x0, #-100
    adr x1, input_path
    mov x2, #\flags
    syscall 56
.endm

_start:
    adrp x19, buffer
    add x19, x19, :lo12:buffer

#if defined(TEST_RESOURCE_TIMEOUT) || defined(TEST_RESOURCE_FAULT)
    mov x0, #1
    adr x1, input_path
    mov x2, #1
    syscall 64
    expect 1
#if defined(TEST_RESOURCE_TIMEOUT)
1:  b 1b
#else
    mov x7, #0
    ldr x0, [x7]
    b failed
#endif
#elif defined(TEST_RESOURCE_DENIED)
    mov x0, #0
    mov x1, x19
    mov x2, #1
    syscall 63
    expect -9
    open_input
    expect -2
    mov x0, #1
    mov x1, x19
    mov x2, #1
    syscall 64
    expect -9
#elif defined(TEST_RESOURCE_EMPTY)
    mov x0, #0
    mov x1, x19
    mov x2, #1
    syscall 63
    expect 0
    open_input
    expect 2
    mov x0, #1
    mov x1, x19
    mov x2, #1
    syscall 64
    expect -27
#else
    // A copy that wraps the address space fails before touching the input cursor.
    mov x0, #0
    mov x1, #-2
    mov x2, #3
    syscall 63
    expect -14

    // A failed copy to an RX page neither changes it nor advances the input offset.
    mov x0, #0
    adr x1, _start
    mov x2, #1
    syscall 63
    expect -14
    mov x0, #0
    mov x1, x19
    mov x2, #2
    syscall 63
    expect 2
    ldrh w7, [x19]
    mov w6, #0x6261
    cmp w7, w6
    b.ne failed

    open_input 1
    expect -30
    mov x0, #-100
    adr x1, absent_path
    mov x2, #0
    syscall 56
    expect -2
    open_input
    expect 2
    mov x0, #2
    mov x1, x19
    syscall 80
    expect 0
    ldr x7, [x19, #48]
    cmp x7, #6
    b.ne failed

    mov x0, #2
    mov x1, x19
    mov x2, #2
    mov x3, #3
    syscall 67
    expect 2
    ldrh w7, [x19]
    mov w6, #0x6564
    cmp w7, w6
    b.ne failed
    mov x0, #2
    mov x1, x19
    mov x2, #2
    syscall 63
    expect 2
    ldrh w7, [x19]
    mov w6, #0x6261
    cmp w7, w6
    b.ne failed

    // The open file description survives closing its original descriptor.
    mov x0, #2
    syscall 23
    expect 3
    mov x0, #2
    syscall 57
    expect 0
    mov x0, #3
    mov x1, x19
    mov x2, #1
    syscall 63
    expect 1
    ldrb w7, [x19]
    cmp w7, #'c'
    b.ne failed
    mov x0, #3
    mov x1, #0
    mov x2, #0
    syscall 62
    expect 0
    mov x0, #3
    mov x1, x19
    mov x2, #8
    syscall 63
    expect 6
    mov x0, #3
    mov x1, x19
    mov x2, #1
    syscall 64
    expect -9

    // The same address check applies to writes, with no output committed.
    mov x0, #1
    mov x1, #-2
    mov x2, #3
    syscall 64
    expect -14
    mov x0, #1
    mov x1, #0
    mov x2, #1
    syscall 64
    expect -14
    mov x0, #1
    mov x1, x19
    mov x2, #6
    syscall 64
    expect 4
    mov x0, #1
    mov x1, x19
    mov x2, #1
    syscall 64
    expect -27
#endif

    mov x0, #42
    syscall 94
failed:
    mov x0, #99
    syscall 93
    brk #0

.section .rodata,"a"
input_path:
    .asciz "./input"
absent_path:
    .asciz "/absent"

.section .bss,"aw",%nobits
.balign 16
buffer:
    .skip 128

.section .note.GNU-stack,"",%progbits
