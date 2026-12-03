.section .multiboot,"a"
.balign 4
.long 0x1badb002, 0, -0x1badb002

.section .text
.code32
.global _start
_start:
    cli
    lgdt boot_gdtr
    lidt empty_idtr
    movl $0x620, %eax
    movl %eax, %cr4
    movl $0x1000000, %eax
    movl %eax, %cr3
    movl $0xc0000080, %ecx
    movl $0x901, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x80010033, %eax
    movl %eax, %cr0
    ljmp $0x08, $long_mode

.code64
long_mode:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x28, %ax
    ltr %ax
    lgdt final_gdtr(%rip)
    cmpq $0, 0x200020
    je idt_ready
    lidt capture_idtr(%rip)
idt_ready:

    movl $0xc0000081, %ecx
    xorl %eax, %eax
    movl $0x00100008, %edx
    wrmsr
    movl $0xc0000082, %ecx
    movq 0x200028, %rax
    testq %rax, %rax
    jnz have_lstar
    movabsq $0xffff800000000000, %rax
have_lstar:
    movq %rax, %rdx
    shrq $32, %rdx
    cmpq $0, 0x200010
    je set_lstar
    movl $syscall_update, %eax
    xorl %edx, %edx
set_lstar:
    wrmsr
    movl $0xc0000084, %ecx
    movl $0x47700, %eax
    xorl %edx, %edx
    wrmsr

    movl $0x102000, %esp
    movl $0x200000, %esi
    pushq $0x1b
    pushq 8(%rsi)
    pushq $2
    pushq $0x23
    pushq 0(%rsi)
    iretq

syscall_update:
    movq 0x200010, %r11
    testq %r11, %r11
    jz ordinary_syscall
    movq %r11, %rax
    movq 0x200018, %r11
    movq %r11, (%rax)
    movq $0, 0x200010
    movl $2, %r11d
    movabsq $0xffff800000000004, %rax
    jmp *%rax
ordinary_syscall:
    movabsq $0xffff800000000000, %r11
    jmp *%r11

.balign 8
empty_idtr:
    .word 0
    .long 0
boot_gdtr:
    .word 55
    .long boot_gdt
final_gdtr:
    .word 55
    .quad 0xffff800000001000
capture_idtr:
    .word 32 * 16 - 1
    .quad 0x202000

.section .fault,"ax"
.code64
fault_stubs:
    // Sixteen bytes per IDT gate target. Normalize hardware and no-error frames.
    .irp vector,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    .org (\vector * 16), 0xcc
    .if (\vector == 8) || (\vector >= 10 && \vector <= 14) || (\vector == 17) || (\vector == 21) || (\vector == 29) || (\vector == 30)
    pushq $1
    .else
    pushq $0
    pushq $0
    .endif
    pushq $\vector
    jmp fault_report
    .endr
    .org (32 * 16), 0xcc
fault_report:
    pushq %rax
    movq %cr2, %rax
    // The test transport stops here and reads the supervisor exception frame.
    ud2

.section .data
.balign 8
boot_gdt:
    .quad 0x0000000000000000
    .quad 0x00af9b000000ffff
    .quad 0x00cf93000000ffff
    .quad 0x00cff3000000ffff
    .quad 0x00affb000000ffff
    .quad 0x0000890020000067
    .quad 0x00000000ffff8000
