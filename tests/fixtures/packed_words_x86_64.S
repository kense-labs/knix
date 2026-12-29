// Run this same static Linux ELF on native Linux and under Knix.
// Test both copied register instructions and memory operations.
.text
.globl _start
_start:
    mov $1, %edi
    call check_words
    mov $60, %eax
    syscall
    ud2
check_words:
    movdqa left(%rip), %xmm0
    mov $0x1357, %r10d
    pinsrw $1, %r10d, %xmm0
    pinsrw $255, value(%rip), %xmm0
    paddw right(%rip), %xmm0
    movdqa %xmm0, %xmm1
    pcmpeqw sums(%rip), %xmm1
    pmovmskb %xmm1, %eax
    cmp $65535, %eax
    jne done
    mov $2, %edi
    pmaxub lower(%rip), %xmm0
    pcmpeqd expected(%rip), %xmm0
    pmovmskb %xmm0, %eax
    cmp $0xf0ff, %eax
    jne done
    mov $3, %edi
    movapd doubles(%rip), %xmm0
    unpcklpd %xmm0, %xmm0
    addpd doubles(%rip), %xmm0
    pcmpeqd totals(%rip), %xmm0
    pmovmskb %xmm0, %eax
    cmp $65535, %eax
    jne done
    mov $4, %edi
    movapd totals(%rip), %xmm0
    cmpnlesd doubles(%rip), %xmm0
    pmovmskb %xmm0, %eax
    cmp $255, %eax
    jne done
    xor %edi, %edi
done:
    rep ret
.section .rodata
.balign 16
doubles:  .double 17.0,25.0
totals:   .double 34.0,42.0
left:     .short 65535,0,7,8,9,10,11,12
right:    .short 2,1,1,1,1,1,1,1
sums:     .short 1,0x1358,8,9,10,11,12,0xabce
lower:    .short 0xff80,0x2004,7,10,0,0,0,0
expected: .short 0xff80,0x2058,8,10,0,11,12,0xabce
value:    .short 0xabcd
