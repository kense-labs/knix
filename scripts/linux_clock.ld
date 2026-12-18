PHDRS {
    image PT_LOAD FILEHDR PHDRS FLAGS(5);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    . = SIZEOF_HEADERS;
    .hash : { *(.hash) } :image
    .dynsym : { *(.dynsym) } :image
    .dynstr : { *(.dynstr) } :image
    .gnu.version : { *(.gnu.version) } :image
    .gnu.version_d : { *(.gnu.version_d) } :image
    .dynamic : { *(.dynamic) } :image :dynamic
    .text : { *(.text) } :image
    /DISCARD/ : { *(.note*) *(.comment*) }
}
VERSION { LINUX_2.6 { global: __vdso_gettimeofday; __vdso_time; local: *; }; }
