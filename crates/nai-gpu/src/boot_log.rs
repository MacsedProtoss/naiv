//! Incremental VT/ANSI serial boot-log parser backed by Alacritty's `vte` state machine.
//!
//! Strips non-printable terminal control sequences (CSI cursor movement, OSC titles, `\r\r\n`
//! artifacts) while preserving SGR foreground colors & bold attributes and applying subtle
//! semantic coloring to plain macOS/Ambrosia/XNU/launchd lines.

use vte::{Params, Parser, Perform};

/// One styled UTF-8 text span ready to append to the native boot console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StyledChunk {
    pub text: String,
    /// `0x00RRGGBB` foreground color (0 = default console gray).
    pub color_rgb: u32,
    pub bold: bool,
}

const COLOR_DEFAULT: u32 = 0xC8CCD4;
const COLOR_LAUNCHD: u32 = 0x8E939E;
const COLOR_HIGHLIGHT: u32 = 0x7DD3FC;
const COLOR_KERNEL: u32 = 0xE5E7EB;
const COLOR_WARN: u32 = 0xFBBF24;
const COLOR_ERROR: u32 = 0xF87171;

/// Incremental serial-log parser that keeps full line fidelity across arbitrary byte chunks.
pub(crate) struct BootLogParser {
    parser: Parser,
    performer: LogPerformer,
}

impl BootLogParser {
    pub fn new() -> Self {
        Self {
            parser: Parser::new(),
            performer: LogPerformer::new(),
        }
    }

    /// Feed newly appended raw bytes from `serial.log` and return styled chunks to append.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<StyledChunk> {
        self.parser.advance(&mut self.performer, bytes);
        self.performer.take_chunks()
    }

    /// Current highest boot milestone observed so far.
    pub fn stage(&self) -> &'static str {
        self.performer.stage()
    }
}

struct LogPerformer {
    /// Active SGR foreground color override (`None` = apply per-line semantic tint).
    ansi_color: Option<u32>,
    ansi_bold: bool,
    /// Buffered spans belonging to the current incomplete line.
    line_spans: Vec<StyledChunk>,
    /// Plain text of the current incomplete line (used for stage + semantic coloring).
    line_plain: String,
    /// Whether the current line had any explicit ANSI color.
    line_has_ansi_color: bool,
    /// Completed styled chunks ready to flush to the UI.
    out: Vec<StyledChunk>,
    /// Highest boot milestone rank seen so far (monotonically increasing).
    stage_rank: u8,
}

impl LogPerformer {
    fn new() -> Self {
        Self {
            ansi_color: None,
            ansi_bold: false,
            line_spans: Vec::new(),
            line_plain: String::new(),
            line_has_ansi_color: false,
            out: Vec::new(),
            stage_rank: 0,
        }
    }

    fn stage(&self) -> &'static str {
        match self.stage_rank {
            4.. => "Starting macOS WindowServer…",
            3 => "Booting macOS…",
            2 => "Booting XNU kernel…",
            1 => "Booting firmware…",
            _ => "Starting macOS…",
        }
    }

    fn update_stage(&mut self, line: &str) {
        let lower = line.to_ascii_lowercase();
        let rank = if lower.contains("windowserver")
            || lower.contains("loginwindow")
            || lower.contains("nai-agent")
        {
            4
        } else if lower.contains("launchd")
            || lower.contains("bsd root")
            || lower.contains("rooting via")
            || lower.contains("apfs_vfsop_mount")
        {
            3
        } else if lower.contains("darwin kernel")
            || lower.contains("vm_page_bootstrap")
            || lower.contains("virtualmac")
            || lower.contains("xnu-")
        {
            2
        } else if lower.contains("ambrosia")
            || lower.contains("iboot")
            || lower.contains("kernelcache")
        {
            1
        } else {
            0
        };
        if rank > self.stage_rank {
            self.stage_rank = rank;
        }
    }

    fn push_char(&mut self, c: char) {
        self.line_plain.push(c);
        let color_rgb = self.ansi_color.unwrap_or(0);
        if self.ansi_color.is_some() {
            self.line_has_ansi_color = true;
        }
        let bold = self.ansi_bold;
        if let Some(last) = self.line_spans.last_mut() {
            if last.color_rgb == color_rgb && last.bold == bold {
                last.text.push(c);
                return;
            }
        }
        let mut text = String::with_capacity(64);
        text.push(c);
        self.line_spans.push(StyledChunk {
            text,
            color_rgb,
            bold,
        });
    }

    fn flush_line(&mut self) {
        if self.line_plain.is_empty() {
            self.line_spans.clear();
            self.line_has_ansi_color = false;
            return;
        }
        let plain = std::mem::take(&mut self.line_plain);
        self.update_stage(&plain);
        let has_ansi = self.line_has_ansi_color;
        self.line_has_ansi_color = false;

        if has_ansi {
            let mut spans = std::mem::take(&mut self.line_spans);
            if let Some(last) = spans.last_mut() {
                last.text.push('\n');
            }
            for span in spans {
                self.append_coalesced(StyledChunk {
                    text: span.text,
                    color_rgb: if span.color_rgb == 0 {
                        COLOR_DEFAULT
                    } else {
                        span.color_rgb
                    },
                    bold: span.bold,
                });
            }
        } else {
            self.line_spans.clear();
            let (color_rgb, bold) = classify_plain_line(&plain);
            let mut text = plain;
            text.push('\n');
            self.append_coalesced(StyledChunk {
                text,
                color_rgb,
                bold,
            });
        }
    }

    fn append_coalesced(&mut self, chunk: StyledChunk) {
        if let Some(last) = self.out.last_mut() {
            if last.color_rgb == chunk.color_rgb && last.bold == chunk.bold {
                last.text.push_str(&chunk.text);
                return;
            }
        }
        self.out.push(chunk);
    }

    fn take_chunks(&mut self) -> Vec<StyledChunk> {
        std::mem::take(&mut self.out)
    }

    fn apply_sgr(&mut self, params: &Params) {
        if params.is_empty() {
            self.ansi_color = None;
            self.ansi_bold = false;
            return;
        }
        let mut iter = params.iter();
        while let Some(sub) = iter.next() {
            let code = sub.first().copied().unwrap_or(0);
            match code {
                0 => {
                    self.ansi_color = None;
                    self.ansi_bold = false;
                }
                1 => self.ansi_bold = true,
                22 => self.ansi_bold = false,
                30..=37 => self.ansi_color = Some(ansi16_rgb(code - 30, false)),
                39 => self.ansi_color = None,
                90..=97 => self.ansi_color = Some(ansi16_rgb(code - 90, true)),
                38 => {
                    let mode = iter.next().and_then(|s| s.first().copied()).unwrap_or(0);
                    if mode == 2 {
                        let r = iter.next().and_then(|s| s.first().copied()).unwrap_or(0) as u32;
                        let g = iter.next().and_then(|s| s.first().copied()).unwrap_or(0) as u32;
                        let b = iter.next().and_then(|s| s.first().copied()).unwrap_or(0) as u32;
                        self.ansi_color = Some(((r & 0xff) << 16) | ((g & 0xff) << 8) | (b & 0xff));
                    } else if mode == 5 {
                        let idx = iter.next().and_then(|s| s.first().copied()).unwrap_or(7);
                        self.ansi_color = Some(ansi256_rgb(idx as u8));
                    }
                }
                _ => {}
            }
        }
    }
}

impl Perform for LogPerformer {
    fn print(&mut self, c: char) {
        self.push_char(c);
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            b'\n' => self.flush_line(),
            b'\t' => {
                for _ in 0..4 {
                    self.push_char(' ');
                }
            }
            // Ignore '\r' (macOS serial emits `\r\r\n` / `\r\n`) and other control bytes.
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &Params, _intermediates: &[u8], ignore: bool, action: char) {
        if !ignore && action == 'm' {
            self.apply_sgr(params);
        }
    }
}

fn classify_plain_line(line: &str) -> (u32, bool) {
    let lower = line.to_ascii_lowercase();
    if lower.contains("<error>")
        || lower.contains("panic(")
        || lower.contains("kernel panic")
        || lower.contains("fatal:")
    {
        (COLOR_ERROR, true)
    } else if line.starts_with("[naios]") || line.starts_with("ambrosia:") {
        (COLOR_HIGHLIGHT, false)
    } else if line.starts_with("Darwin Kernel") || line.starts_with("BSD root:") {
        (COLOR_KERNEL, true)
    } else if lower.contains("<warning>") {
        (COLOR_WARN, false)
    } else if line.starts_with("com.apple.xpc.launchd|") {
        (COLOR_LAUNCHD, false)
    } else {
        (COLOR_DEFAULT, false)
    }
}

fn ansi16_rgb(idx: u16, bright: bool) -> u32 {
    match (idx, bright) {
        (0, false) => 0x4B5563,
        (1, false) => 0xEF4444,
        (2, false) => 0x22C55E,
        (3, false) => 0xEAB308,
        (4, false) => 0x3B82F6,
        (5, false) => 0xA855F7,
        (6, false) => 0x06B6D4,
        (7, false) => 0xD1D5DB,
        (0, true) => 0x6B7280,
        (1, true) => 0xF87171,
        (2, true) => 0x4ADE80,
        (3, true) => 0xFACC15,
        (4, true) => 0x60A5FA,
        (5, true) => 0xC084FC,
        (6, true) => 0x22D3EE,
        _ => 0xF9FAFB,
    }
}

fn ansi256_rgb(idx: u8) -> u32 {
    if idx < 16 {
        return ansi16_rgb((idx % 8) as u16, idx >= 8);
    }
    if idx >= 232 {
        let v = (8 + (idx - 232) as u32 * 10).min(255);
        return (v << 16) | (v << 8) | v;
    }
    let n = idx - 16;
    let r = (n / 36) as u32;
    let g = ((n % 36) / 6) as u32;
    let b = (n % 6) as u32;
    let scale = |c: u32| if c == 0 { 0 } else { 55 + c * 40 };
    (scale(r) << 16) | (scale(g) << 8) | scale(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vte_parser_strips_cr_and_applies_semantic_colors_and_stages() {
        let mut p = BootLogParser::new();
        assert_eq!(p.stage(), "Starting macOS…");

        let c1 = p.feed(b"ambrosia: entering the kernel\r\r\nDarwin Kernel Version 25.5.0\r\n");
        assert_eq!(p.stage(), "Booting XNU kernel…");
        assert_eq!(c1.len(), 2);
        assert_eq!(c1[0].text, "ambrosia: entering the kernel\n");
        assert_eq!(c1[0].color_rgb, COLOR_HIGHLIGHT);
        assert_eq!(c1[1].text, "Darwin Kernel Version 25.5.0\n");
        assert_eq!(c1[1].color_rgb, COLOR_KERNEL);
        assert!(c1[1].bold);

        let c2 = p.feed(b"com.apple.xpc.launchd|... WindowServer[66] <Warning>: test\r\n");
        assert_eq!(p.stage(), "Starting macOS WindowServer…");
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].color_rgb, COLOR_WARN);
    }

    #[test]
    fn vte_parser_preserves_ansi_sgr_colors_and_strips_csi_osc_sequences() {
        let mut p = BootLogParser::new();
        let chunks = p.feed(b"\x1b]0;title\x07\x1b[2K\x1b[1;32m[  OK  ]\x1b[0m Started sshd\r\n");
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].text, "[  OK  ]");
        assert_eq!(chunks[0].color_rgb, ansi16_rgb(2, false));
        assert!(chunks[0].bold);
        assert_eq!(chunks[1].text, " Started sshd\n");
        assert_eq!(chunks[1].color_rgb, COLOR_DEFAULT);
        assert!(!chunks[1].bold);
    }

    #[test]
    fn vte_parser_handles_split_escape_sequences_across_chunks() {
        let mut p = BootLogParser::new();
        assert!(p.feed(b"\x1b[31").is_empty());
        let chunks = p.feed(b"merror line\x1b[0m\n");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].text, "error line\n");
        assert_eq!(chunks[0].color_rgb, ansi16_rgb(1, false));
    }
}
