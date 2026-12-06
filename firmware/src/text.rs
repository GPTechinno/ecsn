//! BLIT's text system on the board: glyphs rendered at build time (see `build.rs`), DejaVu Sans
//! regular and bold and DejaVu Sans Mono at a few pixel sizes. A text takes the face of its
//! style nearest in size (`FontId(1)` the mono one, the bold from weight 600); it is laid out by
//! the glyphs' advances, without kerning, one line per `\n`, clipped (no wrapping or ellipsis),
//! and placed in its area as its alignment says. Characters outside the face's set show as `?`.
//!
//! A text's run is named by a hash of its text, faces and line height, so that the renderer,
//! comparing a frame with the one before, sees the same run for the same text. A run lives
//! through the frame after the one that last registered it.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use blit::{Fit, LogicalPoint, LogicalRect, LogicalSize, PhysicalPoint, Scratch, ScratchBuffer};
use blit_gui::text::{
    GlyphFormat, GlyphImage, GlyphKey, GlyphMetrics, HorizontalAlign, LineHeight, PositionedGlyph,
    Span, TextOptions, TextRequest, TextRun, TextStyle, TextSystem, VerticalAlign,
};

/// A face at one pixel size: its glyphs are `GLYPHS[glyphs]`, sorted by character.
pub struct Face {
    /// 0 regular, 1 bold, 2 mono.
    pub style: u8,
    pub size: u16,
    /// Above the baseline, pixels.
    pub ascent: f32,
    pub line_height: f32,
    pub glyphs: Range<usize>,
}

/// A glyph's metrics: its coverage is `COVERAGE[offset..]`, four bits a pixel (see
/// [`Glyph::coverage`]). Twelve bytes, for the 900-odd glyphs in flash.
pub struct Glyph {
    pub offset: u32,
    /// The pen's advance, in 64ths of a pixel.
    pub advance: u16,
    /// Its character, ASCII.
    pub ch: u8,
    /// The bitmap's top left from the pen on the baseline, pixels, `top` pointing down.
    pub left: i8,
    pub top: i8,
    pub width: u8,
    pub height: u8,
}

impl Glyph {
    /// The pen's advance, pixels.
    fn advance(&self) -> f32 {
        f32::from(self.advance) / 64.0
    }

    /// Its coverage, one byte a pixel: each 4-bit level times 17 (0 to 255).
    fn coverage(&self) -> Vec<u8> {
        let pixels = usize::from(self.width) * usize::from(self.height);
        let packed = &COVERAGE[self.offset as usize..][..pixels.div_ceil(2)];
        (0..pixels)
            .map(|i| (packed[i / 2] >> (i % 2 * 4) & 0x0f) * 17)
            .collect()
    }
}

include!(concat!(env!("OUT_DIR"), "/glyphs.rs"));
static COVERAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/coverage.bin"));

/// The font of the mono stack (`FontId(1)`); any other is the sans one.
const MONO: u16 = 1;

/// Glyphs drawn in place of characters a face lacks.
const MISSING: u32 = '?' as u32;

/// A registered text: the face of each of its spans, its line height and the ascent of its
/// largest face.
struct Run {
    id: u64,
    text: String,
    spans: Vec<(Range<usize>, usize)>,
    line_height: f32,
    ascent: f32,
}

/// A glyph laid out: its face, character, pen position on its baseline, span and line.
struct Laid {
    face: usize,
    ch: u32,
    x: f32,
    y: f32,
    span: u32,
    line: usize,
}

/// The board's text system: the runs of this frame and of the one before.
#[derive(Default)]
pub struct Engine {
    runs: Vec<Run>,
    previous: Vec<Run>,
}

impl Face {
    fn glyph(&self, ch: u32) -> Option<&'static Glyph> {
        let glyphs = &GLYPHS[self.glyphs.clone()];
        glyphs
            .binary_search_by_key(&ch, |g| u32::from(g.ch))
            .ok()
            .map(|i| &glyphs[i])
    }

    /// The glyph of `ch`, or of `?`, or none for a face without either.
    fn glyph_or_missing(&self, ch: u32) -> Option<&'static Glyph> {
        self.glyph(ch).or_else(|| self.glyph(MISSING))
    }
}

/// The face of `style` nearest `size`.
fn face(style: u8, size: f32) -> usize {
    let distance = |face: &Face| {
        let d = f32::from(face.size) - size;
        if d < 0.0 {
            -d
        } else {
            d
        }
    };
    let mut best = 0;
    for (i, face) in FACES.iter().enumerate() {
        if face.style == style
            && (FACES[best].style != style || distance(face) < distance(&FACES[best]))
        {
            best = i;
        }
    }
    best
}

/// The face of a font, weight and size.
fn face_of(font: u16, weight: u16, size: f32) -> usize {
    let style = if font == MONO {
        2
    } else if weight >= 600 {
        1
    } else {
        0
    };
    face(style, size)
}

/// `value` to the nearest integer, halves away from zero.
fn round(value: f32) -> i32 {
    let truncated = value as i32;
    let rest = value - truncated as f32;
    if rest >= 0.5 {
        truncated + 1
    } else if rest <= -0.5 {
        truncated - 1
    } else {
        truncated
    }
}

/// 64-bit FNV-1a.
struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

fn align_x(align: HorizontalAlign, width: f32, line: f32) -> f32 {
    match align {
        HorizontalAlign::Left => 0.0,
        HorizontalAlign::Center => (width - line) * 0.5,
        HorizontalAlign::Right => width - line,
    }
}

fn align_y(align: VerticalAlign, height: f32, content: f32) -> f32 {
    match align {
        VerticalAlign::Top => 0.0,
        VerticalAlign::Center => (height - content) * 0.5,
        VerticalAlign::Bottom => height - content,
    }
}

impl Run {
    /// Its glyphs and the width of each of its lines, up to `max_lines`.
    fn lay_out(&self, max_lines: Option<u16>) -> (Vec<Laid>, Vec<f32>) {
        let max_lines = max_lines.map_or(usize::MAX, usize::from).max(1);
        let mut glyphs = Vec::new();
        let mut widths = Vec::new();
        let mut x = 0.0f32;
        'text: for (span, (range, face)) in self.spans.iter().enumerate() {
            let face_data = &FACES[*face];
            for ch in self.text[range.clone()].chars() {
                if ch == '\n' {
                    widths.push(x);
                    x = 0.0;
                    if widths.len() >= max_lines {
                        break 'text;
                    }
                    continue;
                }
                let Some(glyph) = face_data.glyph_or_missing(ch as u32) else {
                    continue;
                };
                let line = widths.len();
                glyphs.push(Laid {
                    face: *face,
                    ch: u32::from(glyph.ch),
                    x,
                    y: line as f32 * self.line_height + self.ascent,
                    span: span as u32,
                    line,
                });
                x += glyph.advance();
            }
        }
        if widths.len() < max_lines {
            widths.push(x);
        }
        (glyphs, widths)
    }
}

impl Engine {
    fn run(&self, text: TextRun) -> Option<&Run> {
        self.runs
            .iter()
            .chain(&self.previous)
            .find(|run| run.id == text.0)
    }
}

impl TextSystem for Engine {
    fn rich_text(&mut self, text: &str, spans: &[Span<'_>], style: TextStyle) -> TextRun {
        if !(style.size.is_finite() && style.size > 0.0) {
            return TextRun::default();
        }
        // spans covering the text in order, or the style over all of it
        let valid = !spans.is_empty()
            && spans.iter().try_fold(0usize, |end, span| {
                (span.range.start == end
                    && span.range.end >= end
                    && text.is_char_boundary(span.range.end))
                .then_some(span.range.end)
            }) == Some(text.len());
        let faces: Vec<(Range<usize>, usize)> = if valid {
            spans
                .iter()
                .map(|span| {
                    let s = &span.style;
                    let face = face_of(
                        s.font.unwrap_or(style.font).0,
                        s.weight.unwrap_or(style.weight),
                        s.size.unwrap_or(style.size),
                    );
                    (span.range.clone(), face)
                })
                .collect()
        } else {
            vec![(
                0..text.len(),
                face_of(style.font.0, style.weight, style.size),
            )]
        };
        let (ascent, natural) = faces.iter().fold((0.0f32, 0.0f32), |(a, h), (_, f)| {
            (a.max(FACES[*f].ascent), h.max(FACES[*f].line_height))
        });
        let line_height = match style.line_height {
            LineHeight::Metrics(m) => natural * m,
            LineHeight::Absolute(px) => px,
        };
        let mut hash = Fnv::new();
        hash.write(text.as_bytes());
        for (range, face) in &faces {
            hash.write(&(range.start as u32).to_le_bytes());
            hash.write(&(range.end as u32).to_le_bytes());
            hash.write(&(*face as u32).to_le_bytes());
        }
        hash.write(&line_height.to_bits().to_le_bytes());
        // never 0, the run of no text
        let id = hash.0 | 1;
        if !self.runs.iter().any(|run| run.id == id) {
            match self.previous.iter().position(|run| run.id == id) {
                Some(i) => {
                    let run = self.previous.swap_remove(i);
                    self.runs.push(run);
                }
                None => self.runs.push(Run {
                    id,
                    text: String::from(text),
                    spans: faces,
                    line_height,
                    ascent,
                }),
            }
        }
        TextRun(id)
    }

    fn measure(
        &mut self,
        text: TextRun,
        _max_width: Option<f32>,
        options: TextOptions,
    ) -> Fit<LogicalSize> {
        let Some(run) = self.run(text) else {
            return Fit::exact(LogicalSize::default());
        };
        let (_, widths) = run.lay_out(options.max_lines);
        let width = widths.iter().fold(0.0f32, |w, &line| w.max(line));
        Fit::exact(LogicalSize::new(
            width,
            widths.len() as f32 * run.line_height,
        ))
    }

    fn offset_at_position(&mut self, _: LogicalRect, _: &TextRequest, _: LogicalPoint) -> usize {
        0
    }

    fn caret_rect(&mut self, area: LogicalRect, _: &TextRequest, _: usize, _: bool) -> LogicalRect {
        LogicalRect::new(area.x, area.y, 0.0, 0.0)
    }

    fn range_rects<'a>(
        &mut self,
        _: LogicalRect,
        _: &TextRequest,
        _: Range<usize>,
        scratch: &'a ScratchBuffer,
    ) -> Scratch<'a, LogicalRect> {
        scratch.alloc(0)
    }

    fn resolve<'a>(
        &mut self,
        area: LogicalRect,
        request: &TextRequest,
        scale: f32,
        scratch: &'a ScratchBuffer,
    ) -> Scratch<'a, PositionedGlyph> {
        let Some(run) = self.run(request.text) else {
            return scratch.alloc(0);
        };
        let options = request.options;
        let (glyphs, widths) = run.lay_out(options.max_lines);
        let height = widths.len() as f32 * run.line_height;
        let origin_y = area.y - request.offset.y
            + align_y(options.vertical_align, area.height.max(0.0), height);
        let mut positioned = scratch.alloc(glyphs.len());
        for glyph in &glyphs {
            let origin_x = area.x - request.offset.x
                + align_x(
                    options.horizontal_align,
                    area.width.max(0.0),
                    widths[glyph.line],
                );
            positioned.push(PositionedGlyph {
                key: GlyphKey {
                    font: glyph.face as u64,
                    size: u32::from(FACES[glyph.face].size),
                    glyph: glyph.ch,
                    phase: 0,
                },
                origin: PhysicalPoint::new(
                    round((origin_x + glyph.x) * scale),
                    round((origin_y + glyph.y) * scale),
                ),
                span: glyph.span,
            });
        }
        positioned
    }

    fn rasterize(&mut self, key: GlyphKey) -> GlyphImage {
        let Some(glyph) = FACES
            .get(key.font as usize)
            .and_then(|face| face.glyph(key.glyph))
        else {
            return GlyphImage::default();
        };
        GlyphImage {
            metrics: GlyphMetrics {
                width: u16::from(glyph.width),
                height: u16::from(glyph.height),
                left: i16::from(glyph.left),
                top: i16::from(glyph.top),
            },
            format: GlyphFormat::Alpha8,
            // unpacked once: the renderer keeps the images it rasterized
            pixels: Cow::Owned(glyph.coverage()),
        }
    }

    fn finish_frame(&mut self) {
        self.previous = core::mem::take(&mut self.runs);
    }
}
