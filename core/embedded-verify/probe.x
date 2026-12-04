/* A minimal memory map for the size probe: 2 MiB of flash and 264 KiB of
   RAM, the Raspberry Pi Pico's (RP2040) sizes. It places the sections so the
   binary links and can be measured; real firmware uses its board's own
   linker script (cortex-m-rt, esp-hal and so on). */
MEMORY
{
  FLASH : ORIGIN = 0x10000000, LENGTH = 2048K
  RAM   : ORIGIN = 0x20000000, LENGTH = 264K
}

ENTRY(_start)

SECTIONS
{
  .text : { *(.text._start) *(.text .text.*) } > FLASH
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > FLASH
  .data : { *(.data .data.* .sdata .sdata.*) } > RAM AT > FLASH
  .bss (NOLOAD) : { *(.bss .bss.* .sbss .sbss.* COMMON) } > RAM
  /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .eh_frame) }
}
