.section .rodata
first:
    .byte 47
    .space 68157440
last:
    .byte 53
.section .text
.global _start
_start:
    adrp x1, first
    ldrb w0, [x1, :lo12:first]
    adrp x2, last
    ldrb w3, [x2, :lo12:last]
    add w0, w0, w3
    mov x8, #93
    svc #0
