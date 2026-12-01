/* The STM32H743ZI and the STM32H747XI's Cortex-M7 share this map: flash bank 1, the AXI SRAM, SRAM4 */
MEMORY
{
    FLASH  : ORIGIN = 0x08000000, LENGTH = 1024K
    RAM    : ORIGIN = 0x24000000, LENGTH = 512K
    RAM_D3 : ORIGIN = 0x38000000, LENGTH = 64K
}

SECTIONS
{
    .ram_d3 (NOLOAD) :
    {
        *(.ram_d3.shared_data)
        *(.ram_d3)
    } > RAM_D3
}
