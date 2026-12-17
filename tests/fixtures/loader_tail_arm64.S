// Model ld-linux. The final text instructions share a 16 KiB page with
// read-only constants. Direct branches must reach the executable copy,
// while ADR and data loads must keep pointing into the original image.
.text
.global _start
_start:
    mov x0,#0
call:
    bl last
    cmp x0,#21
    b.ne fail
    bl forward
    cmp x0,#42
    b.ne fail
    adr x2,last
    cmp x2,x1
    b.ne fail
    adr x3,call
    ldr w4,[x3]
    lsr w5,w4,#26
    cmp w5,#0x25
    b.ne fail
    sbfiz x4,x4,#2,#26
    add x4,x3,x4
    cmp x4,x2
    b.eq unlinked
    adr x3,forward
    ldr w5,[x3]
    lsr w6,w5,#26
    cmp w6,#5
    b.ne fail
    sbfiz x5,x5,#2,#26
    add x5,x3,x5
    cmp x4,x5
    b.ne fail
    mov x0,#0
    b exit
unlinked:
    mov x0,#2
    b exit
fail:
    mov x0,#1
exit:
    mov x8,#93
    svc #0
forward:
    b last
.org 0x3c00
last:
    adr x1,last
    ldr w2,value
    add x0,x0,x2
    ret
.section .rodata
value:
    .word 21
