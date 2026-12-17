// This function is outside direct branch range of either helper bank.
// Check both branch outcomes and verify the emitted instruction at runtime.
.text
.global _start
_start:
 // The TLS cell must follow MSR and be restored across a syscall.
 mov x3,#123
 msr tpidr_el0,x3
read_tls:
 mrs x4,tpidr_el0
 cmp x4,x3
 b.ne fail
 adr x1,read_tls
 ldr w2,[x1]
 lsr w2,w2,#26
 cmp w2,#5
 b.ne fail
 mov x3,#456
 msr tpidr_el0,x3
 mov x8,#172
 svc #0
 mrs x5,tpidr_el0
 cmp x5,#456
 b.ne fail
 // No incoming calls to this block. Both the taken path and fallthrough
 // must preserve x18, the loop count and the condition flags.
 mov x0,#5
 mov x1,#0
again:
 mov x18,x0
 cmp x0,#1
test_bit:
 tbz x18,#0,skip
 add x1,x1,#1
skip:
 b.eq finished
 sub x0,x0,#1
 b again
finished:
 cmp x1,#3
 b.ne fail
 adr x1,test_bit
 ldr w3,[x1]
 lsr w3,w3,#26
 cmp w3,#5
 b.ne fail
 mov x0,#1
 bl popular
 cmp x0,#3
 b.ne fail
 mov x0,#0
 bl popular
 cmp x0,#4
 b.ne fail
 mov x0,#2
 bl popular
 cmp x0,#4
 b.ne fail
 adr x1,popular
 ldr w3,[x1],#4
 lsr w3,w3,#26
 cmp w3,#5
 b.ne fail
 adr x1,tests
 mov x2,#3
check:
 ldr w3,[x1],#4
 lsr w3,w3,#26
 cmp w3,#5
 b.ne fail
 subs x2,x2,#1
 b.ne check
 // Straight-line arithmetic with neither a loop nor incoming calls.
 mov x0,#0
 b unrolled
.balign 1024
unrolled:
 mov x18,#0
.rept 600
 add x18,x18,#1
.endr
 cmp x18,#600
 b.ne fail
 adr x1,unrolled
 ldr w3,[x1,#1200]
 lsr w3,w3,#26
 cmp w3,#5
 b.ne fail
 mov x0,#0
 b exit
fail:
 mov x0,#1
exit:
 mov x8,#93
 svc #0
.balign 1024
even:
 mov x0,#4
 ret
popular:
 adrp x18,popular
 nop
 add x18,x18,:lo12:popular
 adr x6,popular
 cmp x18,x6
 b.ne fail
tests:
 mov x18,x0
 cbz x18,zero
 cbnz x18,nonzero
 b fail
zero:
 tbz x18,#0,even
 b fail
nonzero:
 tbnz x18,#0,odd
 tbz x18,#0,even
 b fail
odd:
 mov x0,#3
 ret
// Populate this block with incoming branches from adjacent KiB buckets.
.rept 1030
 bl popular
.endr
.data
.quad 1
.bss
.space 16
