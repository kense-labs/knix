ENTRY(_start)

SECTIONS {
    /* TF-A's QEMU BL33 load address. The probe holds pointers in read-only data. */
    . = 0x60000000;
    .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) *(.data*) }
    .bss (NOLOAD) : {
        __probe_bss_start = .;
        *(.bss*) *(COMMON)
        __probe_bss_end = .;
    }
    __probe_stack = ALIGN(16) + 0x10000;
    /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) }
}
