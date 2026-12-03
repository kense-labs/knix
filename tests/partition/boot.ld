ENTRY(_start)
SECTIONS {
    . = 0x100000;
    .text : { KEEP(*(.multiboot)) *(.text*) *(.rodata*) }
    .fault 0x100400 : { *(.fault) }
    . = 0x101000;
    .data : { *(.data*) *(.bss*) }
    /DISCARD/ : { *(.note*) *(.eh_frame*) }
}
