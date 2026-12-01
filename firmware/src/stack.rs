//! The stack's use: cortex-m-rt paints it with `0xCCCC_CCCC` at reset (its `paint-stack` feature),
//! so the lowest word that no longer holds the paint marks the deepest the stack went.

const PAINT: u32 = 0xCCCC_CCCC;

unsafe extern "C" {
    static _stack_start: u32;
    static _stack_end: u32;
}

fn bounds() -> (usize, usize) {
    (
        &raw const _stack_end as usize,
        &raw const _stack_start as usize,
    )
}

/// The stack's bytes.
pub fn size() -> usize {
    let (end, start) = bounds();
    start - end
}

/// The most bytes of the stack used since reset.
pub fn used() -> usize {
    let (end, start) = bounds();
    let mut word = end;
    // SAFETY: the words between the stack's end and its start are RAM
    while word < start && unsafe { core::ptr::read_volatile(word as *const u32) } == PAINT {
        word += 4;
    }
    start - word
}
