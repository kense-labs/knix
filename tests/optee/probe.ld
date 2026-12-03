ENTRY(_start)

SECTIONS {
    /* TF-A's QEMU BL33 load address. The probe holds pointers in read-only data. */
    . = 0x60000000;
    .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) }
    /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) }
}
