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

    movl $0xc0000081, %ecx
    xorl %eax, %eax
    movl $0x00100008, %edx
    wrmsr
    movl $0xc0000082, %ecx
    xorl %eax, %eax
    movl $0xffff8000, %edx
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
