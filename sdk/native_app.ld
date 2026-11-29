ENTRY(go1_main)
SECTIONS {
    . = 0;
    .image : {
        KEEP(*(.entry))
        *(.text*)
        *(.rodata*)
        *(.data*)
        . = ALIGN(8);  /* .bss may hold 8-byte aligned data and must follow directly */
    }
    .bss : { *(.bss*) *(COMMON) . = ALIGN(4); }
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes*) *(.comment*) *(.note*) }
}
