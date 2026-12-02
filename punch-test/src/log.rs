//! `tracing` events (those of `ecsn` and of this firmware) printed through defmt, and kept as text
//! lines in a ring for the coordinator (`punchlog`): a board at a friend's has no debugger. Spans
//! are ignored.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::{self, Write};

use critical_section::Mutex;
use embassy_time::Instant;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// The most detailed level printed: `ECSN_LOG` at build time (`error`, `warn`, `info`, `debug`
/// or `trace`), `info` by default.
const MAX_LEVEL: Level = match option_env!("ECSN_LOG") {
    Some(level) => match level.as_bytes() {
        b"error" => Level::ERROR,
        b"warn" => Level::WARN,
        b"debug" => Level::DEBUG,
        b"trace" => Level::TRACE,
        _ => Level::INFO,
    },
    None => Level::INFO,
};

/// The bytes of lines kept for the coordinator: the oldest go first once full.
const RING_BYTES: usize = 8 * 1024;
/// The longest line kept, cut beyond.
const LINE_BYTES: usize = 400;

/// Lines not yet sent, each ending in `\n`, and how many were dropped to make room.
struct Ring {
    bytes: VecDeque<u8>,
    dropped: usize,
}

static RING: Mutex<RefCell<Ring>> = Mutex::new(RefCell::new(Ring {
    bytes: VecDeque::new(),
    dropped: 0,
}));

impl Ring {
    fn push(&mut self, line: &str) {
        let mut end = line.len().min(LINE_BYTES);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        let line = &line.as_bytes()[..end];
        while !self.bytes.is_empty() && self.bytes.len() + line.len() + 1 > RING_BYTES {
            while let Some(byte) = self.bytes.pop_front() {
                if byte == b'\n' {
                    break;
                }
            }
            self.dropped += 1;
        }
        self.bytes.extend(line);
        self.bytes.push_back(b'\n');
    }
}

struct Defmt;

impl Subscriber for Defmt {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= MAX_LEVEL
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut line = String::new();
        event.record(&mut Line(&mut line));
        let target = event.metadata().target();
        let level = *event.metadata().level();
        match level {
            Level::ERROR => defmt::error!("{=str}: {=str}", target, line),
            Level::WARN => defmt::warn!("{=str}: {=str}", target, line),
            Level::INFO => defmt::info!("{=str}: {=str}", target, line),
            Level::DEBUG => defmt::debug!("{=str}: {=str}", target, line),
            Level::TRACE => defmt::trace!("{=str}: {=str}", target, line),
        }
        let ms = Instant::now().as_millis();
        let mut text = String::new();
        let _ = write!(
            text,
            "{}.{:03} {level} {target}: {line}",
            ms / 1000,
            ms % 1000
        );
        // one line for the coordinator, as a panic's message is not
        let text = text.replace('\n', " ");
        critical_section::with(|cs| RING.borrow_ref_mut(cs).push(&text));
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// An event's message, then its other fields as `name=value`.
struct Line<'a>(&'a mut String);

impl Visit for Line<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        let _ = if field.name() == "message" {
            write!(self.0, "{value:?}")
        } else {
            write!(self.0, "{}={value:?}", field.name())
        };
    }
}

/// The ring, as the coordinator's source of lines.
pub struct Remote;

impl ecsn::punch_client::Logs for Remote {
    fn drain(&self, out: &mut Vec<u8>, max: usize) {
        critical_section::with(|cs| {
            let mut ring = RING.borrow_ref_mut(cs);
            if ring.dropped > 0 {
                let mut note = String::new();
                let _ = writeln!(note, "({} lines dropped)", ring.dropped);
                out.extend_from_slice(note.as_bytes());
                ring.dropped = 0;
            }
            while let Some(end) = ring.bytes.iter().position(|&byte| byte == b'\n') {
                if out.len() + end + 1 > max {
                    break;
                }
                out.extend(ring.bytes.drain(..=end));
            }
        });
    }
}

/// Sends `tracing` events to defmt and the ring. Needs the heap.
pub fn init() {
    let _ = tracing::dispatcher::set_global_default(tracing::Dispatch::new(Defmt));
}
