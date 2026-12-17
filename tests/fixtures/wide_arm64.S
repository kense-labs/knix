.text
.global _start
_start:
 // Frame-relative pair spills are valid even while SP is 8 mod 16.
 mov x29,sp
 mov x18,#73
 mov x19,#41
 sub sp,sp,#232
 stp x18,x19,[x29,#-160]
 mov x18,#0
 ldp x18,x19,[x29,#-160]
 mov sp,x29
 cmp x18,#73
 b.ne fail
 cmp x19,#41
 b.ne fail
 mov x29,sp
 // Synchronize direct TLS reads with the trapped writer across syscalls.
 mov x3,#123
 msr tpidr_el0,x3
 mrs x4,tpidr_el0
 cmp x4,x3
 b.ne fail
 mov x18,#23
 mov x8,#172
 svc #0
 cmp x18,#23
 b.ne fail
 mrs x4,tpidr_el0
 cmp x4,#123
 b.ne fail
 mov x9,#41
 mov x17,#50
 mov x18,#1
.rept 1800
 add x18,x18,#1
.endr
 cmp x18,#1801
 b.ne fail
 cmp x9,#41
 b.ne fail
 cmp x17,#50
 b.ne fail
 tbz x18,#0,fail
 tbnz x18,#0,ok
 b fail
ok:
 adr x18,ok
 adr x0,ok
 cmp x18,x0
 b.ne fail
 // A Chromium jump table computes its destination in Linux x18.
 mov x16,#12
 mov x17,#24
 mov x0,#1
 adr x18,fail_jump
 add x18,x18,x0,lsl #2
 cmp x0,#1
 br x18
fail_jump:
 b fail
jump_ok:
 b.ne fail
 cmp x16,#12
 b.ne fail
 cmp x17,#24
 b.ne fail
 adr x18,callee
 blr x18
return_site:
 cmp x0,#77
 b.ne fail
 b resume
callee:
 adr x18,return_site
 cmp x30,x18
 b.ne fail
 mov x0,#77
 ret x18
resume:
 // Carry chains must read and write the virtual register and preserve NZCV.
 mov x18,#-1
 cmp xzr,xzr
 adcs x18,x18,xzr
 b.cc fail
 b.ne fail
 adc x0,xzr,x18
 cmp x0,#1
 b.ne fail
 sbcs w18,w18,w0
 b.cs fail
 sbc w1,w18,wzr
 cmn w1,#2
 b.ne fail
 lsr x0,x18,#32
 cbnz x0,fail
 mov x15,#1
 rev x18,x15
 lsr x0,x18,#56
 cmp x0,#1
 b.ne fail
 rev x0,x18
 cmp x0,x15
 b.ne fail
 clz w18,w15
 cmp x18,#31
 b.ne fail
 rbit x18,x15
 clz x18,x18
 cbnz x18,fail
 // Fixed-point PCM conversion uses a scale field, not a GPR.
 fmov s3,#-0.5
 mov w18,#17
 fcvtzs w18,s3,#15
 mov w1,#-16384
 cmp w18,w1
 b.ne fail
 scvtf s18,w18,#15
 fcmp s18,s3
 b.ne fail
 fmov d18,#0.5
 fcvtzu x18,d18,#33
 lsr x1,x18,#32
 cmp x1,#1
 b.ne fail
 ucvtf d4,x18,#33
 fcmp d4,d18
 b.ne fail
 fmov d18,#1.0
 fmov x18,d18
 cbz x18,fail
 fmov d1,x18
 fcvtzs x18,d1
 cmp x18,#1
 b.ne fail
 dup v2.2d,x18
 mov x18,v2.d[1]
 cmp x18,#1
 b.ne fail
 sub sp,sp,#16
 mov x18,sp
 mov x1,#42
 stlr x1,[x18]
 ldarb w0,[x18]
 cmp w0,#42
 b.ne fail
 ld1 {v0.8b},[x18]
 umov w0,v0.b[0]
 cmp w0,#42
 b.ne fail
 add sp,sp,#16
 mov x18,#0
 cbz x18,good
fail:
 mov x0,#1
 b exit
good:
 mov x0,#0
exit:
 mov x8,#93
 svc #0
#ifndef SMALL_IMAGE
.bss
.skip 140000000
#endif
