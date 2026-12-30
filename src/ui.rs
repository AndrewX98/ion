use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

pub type Rgb = (u8, u8, u8);
pub const C_ACCENT: Rgb = (214, 137, 92);
pub const C_ACCENT2: Rgb = (190, 133, 140);
pub const C_OK: Rgb = (138, 170, 120);
pub const C_WARN: Rgb = (222, 170, 86);
pub const C_ERR: Rgb = (214, 100, 88);
pub const C_MUTED: Rgb = (156, 148, 136);
pub const C_TEXT: Rgb = (232, 226, 214);
pub const C_BORDER: Rgb = (94, 88, 78);

pub fn colors() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if matches!(std::env::var("TERM").as_deref(), Ok("dumb")) {
        return false;
    }
    io::stdout().is_terminal()
}

pub fn paint<S: AsRef<str>>(s: S, c: Rgb, bold: bool) -> String {
    if colors() {
        format!(
            "\x1b[{};38;2;{};{};{}m{}\x1b[0m",
            if bold { "1" } else { "0" },
            c.0,
            c.1,
            c.2,
            s.as_ref()
        )
    } else {
        s.as_ref().to_string()
    }
}

pub fn accent<S: AsRef<str>>(s: S) -> String {
    paint(s, C_ACCENT, false)
}
pub fn warn<S: AsRef<str>>(s: S) -> String {
    paint(s, C_WARN, true)
}
pub fn err<S: AsRef<str>>(s: S) -> String {
    paint(s, C_ERR, true)
}
pub fn muted<S: AsRef<str>>(s: S) -> String {
    paint(s, C_MUTED, false)
}
pub fn bold<S: AsRef<str>>(s: S) -> String {
    paint(s, C_TEXT, true)
}
pub fn border<S: AsRef<str>>(s: S) -> String {
    paint(s, C_BORDER, false)
}
pub fn tag<S: AsRef<str>>(s: S, c: Rgb) -> String {
    paint(format!("{:<6}", s.as_ref()), c, true)
}

fn ioctl_width() -> Option<usize> {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            if libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
                return Some(ws.ws_col as usize);
            }
        }
    }
    None
}

pub fn term_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|w| *w >= 40)
        .or_else(ioctl_width)
        .unwrap_or(100)
        .min(200)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Normal,
    Muted,
    Accent,
    Accent2,
    Success,
    Warn,
    Error,
}

fn tone_rgb(tone: Tone) -> Option<Rgb> {
    match tone {
        Tone::Normal => Some(C_TEXT),
        Tone::Muted => Some(C_MUTED),
        Tone::Accent => Some(C_ACCENT),
        Tone::Accent2 => Some(C_ACCENT2),
        Tone::Success => Some(C_OK),
        Tone::Warn => Some(C_WARN),
        Tone::Error => Some(C_ERR),
    }
}

#[derive(Clone, Debug)]
pub struct Cell {
    pub text: String,
    pub tone: Tone,
    pub bold: bool,
}

impl Cell {
    pub fn new<S: Into<String>>(s: S) -> Self {
        Cell {
            text: s.into(),
            tone: Tone::Normal,
            bold: false,
        }
    }
    pub fn tone(mut self, t: Tone) -> Self {
        self.tone = t;
        self
    }
    pub fn bold(mut self) -> Self {
        self.bold = true;
        self
    }
    pub fn muted(self) -> Self {
        self.tone(Tone::Muted)
    }
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

fn truncate(s: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if char_len(s) <= width {
        return s.to_string();
    }
    if width == 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(width - 1).collect();
    out.push('…');
    out
}

fn wrap_text(s: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![String::new()];
    }
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        let wlen = char_len(word);
        if cur.is_empty() {
            if wlen <= width {
                cur = word.to_string();
            } else {
                lines.push(truncate(word, width));
            }
        } else if char_len(&cur) + 1 + wlen <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(cur);
            cur = if wlen <= width {
                word.to_string()
            } else {
                truncate(word, width)
            };
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn render_cell(cell: &Cell, width: usize, right: bool) -> String {
    let text = truncate(&cell.text, width);
    let pad = width.saturating_sub(char_len(&text));
    let padded = if right {
        format!("{}{}", " ".repeat(pad), text)
    } else {
        format!("{}{}", text, " ".repeat(pad))
    };
    match tone_rgb(cell.tone) {
        Some(c) => paint(padded, c, cell.bold),
        None => padded,
    }
}

pub struct Table {
    headers: Vec<String>,
    right: Vec<bool>,
    max_widths: Vec<Option<usize>>,
    rows: Vec<Vec<Cell>>,
    wrap_last: bool,
}

impl Table {
    pub fn new(headers: &[&str]) -> Self {
        Table {
            headers: headers.iter().map(|s| s.to_string()).collect(),
            right: vec![false; headers.len()],
            max_widths: vec![None; headers.len()],
            rows: Vec::new(),
            wrap_last: false,
        }
    }

    pub fn right_col(mut self, idx: usize) -> Self {
        if idx < self.right.len() {
            self.right[idx] = true;
        }
        self
    }

    pub fn wrap_last(mut self, yes: bool) -> Self {
        self.wrap_last = yes;
        self
    }

    pub fn max_col(mut self, idx: usize, w: usize) -> Self {
        if idx < self.max_widths.len() {
            self.max_widths[idx] = Some(w);
        }
        self
    }

    pub fn push(&mut self, row: Vec<Cell>) {
        self.rows.push(row);
    }

    pub fn render(&self, indent: usize) -> String {
        let n = self.headers.len();
        if n == 0 {
            return String::new();
        }
        let mut widths: Vec<usize> = Vec::with_capacity(n);
        for (i, header) in self.headers.iter().enumerate() {
            let hw = char_len(header);
            let rw = self
                .rows
                .iter()
                .map(|r| r.get(i).map(|c| char_len(&c.text)).unwrap_or(0))
                .max()
                .unwrap_or(0);
            let mut w = hw.max(rw).max(1);
            if let Some(cap) = self.max_widths[i] {
                w = w.min(cap.max(hw.min(cap)));
            }
            widths.push(w);
        }
        let term = term_width();
        let max_inner = term.saturating_sub(indent + 2).max(40);
        let sep_total = 3 * n.saturating_sub(1);
        let max_sum = max_inner.saturating_sub(2 + sep_total);
        while widths.iter().sum::<usize>() > max_sum {
            let mut best: Option<(usize, usize)> = None;
            for (i, w) in widths.iter().enumerate() {
                let minw = if i == n - 1 { 8 } else { 4 };
                if *w > minw && best.map(|(_, bw)| *w > bw).unwrap_or(true) {
                    best = Some((i, *w));
                }
            }
            match best {
                Some((i, _)) => widths[i] -= 1,
                None => break,
            }
        }
        let inner = 2 + widths.iter().sum::<usize>() + sep_total;
        let pad = " ".repeat(indent);
        let mut out = String::new();
        let hline = "─".repeat(inner);
        out.push_str(&format!(
            "{}{}{}{}\n",
            pad,
            border("╭"),
            border(&hline),
            border("╮")
        ));
        // header
        let mut line = format!("{}{} ", pad, border("│"));
        for (i, header) in self.headers.iter().enumerate() {
            if i > 0 {
                line.push_str(&border(" │ "));
            }
            let cell = Cell::new(header.to_uppercase()).muted().bold();
            line.push_str(&render_cell(&cell, widths[i], false));
        }
        line.push(' ');
        line.push_str(&border("│"));
        out.push_str(&line);
        out.push('\n');
        out.push_str(&format!(
            "{}{}{}{}\n",
            pad,
            border("├"),
            border(&hline),
            border("┤")
        ));
        // rows
        for row in &self.rows {
            let last = row.get(n - 1).cloned().unwrap_or_else(|| Cell::new(""));
            let chunks: Vec<String> = if self.wrap_last && char_len(&last.text) > widths[n - 1] {
                wrap_text(&last.text, widths[n - 1])
            } else {
                vec![truncate(&last.text, widths[n - 1])]
            };
            for (ci, chunk) in chunks.iter().enumerate() {
                let mut line = format!("{}{} ", pad, border("│"));
                for (i, width) in widths.iter().enumerate() {
                    if i > 0 {
                        line.push_str(&border(" │ "));
                    }
                    let cell = if i == n - 1 {
                        Cell {
                            text: chunk.clone(),
                            tone: last.tone,
                            bold: last.bold,
                        }
                    } else if ci == 0 {
                        row.get(i).cloned().unwrap_or_else(|| Cell::new(""))
                    } else {
                        Cell::new("")
                    };
                    line.push_str(&render_cell(&cell, *width, self.right[i]));
                }
                line.push(' ');
                line.push_str(&border("│"));
                out.push_str(&line);
                out.push('\n');
            }
        }
        out.push_str(&format!(
            "{}{}{}{}",
            pad,
            border("╰"),
            border(&hline),
            border("╯")
        ));
        out
    }

    pub fn print(&self, indent: usize) {
        println!("{}", self.render(indent));
    }
}

/// Print a compact dashboard strip of metric cards.
pub fn cards(items: &[(&str, String, Tone)], indent: usize) {
    if items.is_empty() {
        return;
    }
    let widths: Vec<usize> = items
        .iter()
        .map(|(label, value, _)| char_len(label).max(char_len(value)))
        .collect();
    let limit = term_width().saturating_sub(indent).max(20);
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    let mut cur_w = 0usize;
    for (i, w) in widths.iter().enumerate() {
        let box_w = w + 4;
        let gap = if cur.is_empty() { 0 } else { 1 };
        if !cur.is_empty() && cur_w + gap + box_w > limit {
            groups.push(std::mem::take(&mut cur));
            cur_w = 0;
        }
        if !cur.is_empty() {
            cur_w += 1;
        }
        cur.push(i);
        cur_w += box_w;
    }
    if !cur.is_empty() {
        groups.push(cur);
    }
    let pad = " ".repeat(indent);
    for grp in groups {
        let mut top = String::new();
        let mut labels = String::new();
        let mut values = String::new();
        let mut bottom = String::new();
        for (k, &i) in grp.iter().enumerate() {
            let gap = if k == 0 { "" } else { " " };
            let (label, value, tone) = &items[i];
            let inner = widths[i] + 2;
            top.push_str(&format!(
                "{}{}{}{}",
                gap,
                border("╭"),
                border("─".repeat(inner)),
                border("╮")
            ));
            bottom.push_str(&format!(
                "{}{}{}{}",
                gap,
                border("╰"),
                border("─".repeat(inner)),
                border("╯")
            ));
            let lp = format!("{}{}", label, " ".repeat(widths[i] - char_len(label)));
            labels.push_str(&format!(
                "{}{} {} {}",
                gap,
                border("│"),
                muted(lp),
                border("│")
            ));
            let vp = format!("{}{}", value, " ".repeat(widths[i] - char_len(value)));
            let vc = tone_rgb(*tone).unwrap_or(C_TEXT);
            values.push_str(&format!(
                "{}{} {} {}",
                gap,
                border("│"),
                paint(vp, vc, true),
                border("│")
            ));
        }
        println!("{}{}", pad, top);
        println!("{}{}", pad, labels);
        println!("{}{}", pad, values);
        println!("{}{}", pad, bottom);
    }
}

pub fn progress_enabled(total: u64) -> bool {
    io::stderr().is_terminal() && total >= 256 * 1024
}

pub struct Progress {
    label: String,
    total: u64,
    pos: u64,
    enabled: bool,
    bytes: bool,
    drawn: bool,
    finished: bool,
    last: Instant,
    speed: f64,
    speed_pos: u64,
    speed_at: Instant,
}

impl Progress {
    pub fn new(label: &str, total: u64) -> Self {
        Self::with_mode(label, total, true)
    }

    /// Count-based progress bar (e.g. packages audited) rather than bytes.
    pub fn counts(label: &str, total: u64) -> Self {
        Self::with_mode(label, total, false)
    }

    fn with_mode(label: &str, total: u64, bytes: bool) -> Self {
        let enabled = if bytes {
            progress_enabled(total)
        } else {
            io::stderr().is_terminal() && total >= 2
        };
        Progress {
            label: label.to_string(),
            total,
            pos: 0,
            enabled,
            bytes,
            drawn: false,
            finished: false,
            last: Instant::now() - Duration::from_secs(1),
            speed: 0.0,
            speed_pos: 0,
            speed_at: Instant::now(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set(&mut self, pos: u64) {
        if !self.enabled {
            return;
        }
        let new_pos = if self.total > 0 {
            pos.min(self.total)
        } else {
            pos
        };
        let now = Instant::now();
        if new_pos > self.speed_pos {
            let dt = now.duration_since(self.speed_at).as_secs_f64();
            if dt >= 0.25 {
                let inst = (new_pos - self.speed_pos) as f64 / dt;
                self.speed = if self.speed <= 0.0 {
                    inst
                } else {
                    self.speed * 0.65 + inst * 0.35
                };
                self.speed_pos = new_pos;
                self.speed_at = now;
            }
        }
        self.pos = new_pos;
        if self.pos < self.total && self.last.elapsed() >= Duration::from_millis(35) {
            self.draw();
        }
    }

    pub fn finish(&mut self) {
        if !self.enabled || self.finished {
            return;
        }
        self.pos = self.total;
        self.draw();
        eprintln!();
        let _ = io::stderr().flush();
        self.finished = true;
    }

    pub fn clear(&mut self) {
        if self.enabled && self.drawn && !self.finished {
            eprint!("\r\x1b[2K");
            let _ = io::stderr().flush();
            self.drawn = false;
        }
    }

    fn draw(&mut self) {
        if !self.enabled {
            return;
        }
        self.last = Instant::now();
        self.drawn = true;
        let term = term_width();
        let label = truncate(&self.label, 24);
        let label = format!("{:<24}", label);
        // indent + label + gaps + brackets + pct + sizes + speed
        let fixed = 2 + 24 + 2 + 2 + 2 + 4 + 2 + 18 + 2 + 12;
        let bar_w = term.saturating_sub(fixed).clamp(12, 36);
        let ratio = if self.total > 0 {
            (self.pos as f64 / self.total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let exact = ratio * bar_w as f64;
        let full = exact.floor() as usize;
        let frac = exact - full as f64;
        let partial = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
        let mut bar = String::new();
        for i in 0..bar_w {
            if i < full {
                bar.push_str(&paint("█", C_ACCENT, false));
            } else if i == full && frac > 0.04 {
                let idx = ((frac * 8.0).floor() as usize).clamp(1, 7);
                bar.push_str(&paint(partial[idx], C_ACCENT, false));
            } else {
                bar.push_str(&paint("░", C_BORDER, false));
            }
        }
        let pct = format!("{:>3.0}%", ratio * 100.0);
        let sizes = if self.bytes {
            format!(
                "{} / {}",
                crate::pacman::describe_size(self.pos),
                crate::pacman::describe_size(self.total)
            )
        } else {
            format!("{} / {}", self.pos, self.total)
        };
        let sizes = format!("{sizes:<18}");
        let speed = if self.speed > 0.0 {
            if self.bytes {
                format!("{}/s", crate::pacman::describe_size(self.speed as u64))
            } else {
                format!("{:.1}/s", self.speed)
            }
        } else {
            String::new()
        };
        let speed = format!("{speed:>12}");
        let line = format!(
            "  {}  [{}]  {}  {}  {}",
            paint(&label, C_TEXT, true),
            bar,
            paint(&pct, C_ACCENT, true),
            paint(sizes, C_MUTED, false),
            paint(&speed, C_ACCENT2, false)
        );
        eprint!("\r\x1b[2K{}", line);
        let _ = io::stderr().flush();
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.enabled && !self.finished {
            self.clear();
        }
    }
}
