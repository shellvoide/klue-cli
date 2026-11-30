//! Printing. Results go to stdout; progress notes, warnings and errors go to
//! stderr. Colour only reaches terminals: anstream strips it for pipes and
//! files, and when NO_COLOR or `--no-color` is set.

use std::{
    borrow::Cow,
    fmt::Display,
    io::{self, IsTerminal, Write},
};

use anstream::{eprintln, println};
use anstyle::{AnsiColor, Style};

use crate::{
    error::{Error, exit},
    json,
};

pub const BOLD: Style = Style::new().bold();
pub const DIM: Style = Style::new().dimmed();
pub const RED: Style = AnsiColor::Red.on_default();
pub const GREEN: Style = AnsiColor::Green.on_default();
pub const YELLOW: Style = AnsiColor::Yellow.on_default();
pub const BLUE: Style = AnsiColor::Blue.on_default();
pub const MAGENTA: Style = AnsiColor::Magenta.on_default();
pub const CYAN: Style = AnsiColor::Cyan.on_default();

pub fn init(no_color: bool) {
    if no_color {
        anstream::ColorChoice::Never.write_global();
    }
}

/// `text` in `style`.
pub fn paint(style: Style, text: impl Display) -> String {
    format!("{style}{text}{style:#}")
}

/// The colour of a finding severity.
pub fn severity_style(severity: &str) -> Style {
    match severity {
        "critical" => MAGENTA.bold(),
        "high" => RED.bold(),
        "medium" => YELLOW,
        "low" => BLUE,
        _ => DIM,
    }
}

/// A finding severity, coloured, padded to `width` so severities line up.
pub fn severity(severity: &str, width: usize) -> String {
    paint(severity_style(severity), format!("{severity:<width$}"))
}

/// A scan or finding status, coloured.
pub fn status(status: &str) -> String {
    let style = match status {
        "completed" | "resolved" | "verified" => GREEN,
        "running" | "queued" | "in_progress" => CYAN,
        "failed" => RED,
        "open" | "confirmed" | "pending" => YELLOW,
        _ => DIM,
    };
    paint(style, status)
}

pub fn success(message: impl Display) {
    eprintln!("{} {message}", paint(GREEN, "✓"));
}

pub fn note(message: impl Display) {
    eprintln!("{message}");
}

pub fn warn(message: impl Display) {
    eprintln!("{} {message}", paint(YELLOW, "!"));
}

/// A response body as KLUE sent it (`--json`, `klue api`, file contents).
/// Pipes and files get it byte for byte; a terminal gets it without control
/// characters (`json::clean`).
pub fn raw(body: &str) {
    let mut stdout = io::stdout().lock();
    let body = if stdout.is_terminal() {
        json::clean(body)
    } else {
        Cow::Borrowed(body)
    };
    let mut write = || -> io::Result<()> {
        stdout.write_all(body.as_bytes())?;
        if !body.ends_with('\n') {
            stdout.write_all(b"\n")?;
        }
        stdout.flush()
    };
    // A reader that stops early (`| head`) is fine; anything else is not.
    if let Err(err) = write()
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!(
            "{} couldn't write the output: {err}",
            paint(RED.bold(), "error:")
        );
        std::process::exit(i32::from(exit::FAILURE));
    }
}

/// Print an error and what to do about it.
pub fn report(err: &Error) {
    let label = paint(RED.bold(), "error:");
    match err {
        Error::Exit(_) => {}
        Error::FailOn(message) => eprintln!("{} {message}", paint(RED.bold(), "✗")),
        Error::Api(api) => {
            let detail = match &api.reason {
                Some(reason) => format!("(HTTP {}, {reason})", api.status),
                None => format!("(HTTP {})", api.status),
            };
            eprintln!("{label} {} {}", api.message(), paint(DIM, detail));
            if let Some(hint) = api.hint() {
                eprintln!("{}", paint(DIM, hint));
            }
        }
        Error::Network { source, .. } => {
            eprintln!("{label} {err}");
            let mut cause: Option<&dyn std::error::Error> = Some(source);
            while let Some(current) = cause {
                eprintln!("  {}", paint(DIM, format!("caused by: {current}")));
                cause = current.source();
            }
        }
        other => eprintln!("{label} {other}"),
    }
}

/// Aligned `Label  value` lines; empty values are left out.
pub fn fields(rows: &[(&str, String)]) {
    let width = rows
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0);
    for (label, value) in rows {
        if !value.is_empty() {
            println!("{}  {value}", paint(DIM, format!("{label:<width$}")));
        }
    }
}

/// A plain table: dim headers, columns padded to their widest cell. Cells may
/// carry colour; widths are measured on the visible text.
pub struct Table {
    headers: Vec<&'static str>,
    rows: Vec<Vec<String>>,
}

impl Table {
    pub fn new(headers: &[&'static str]) -> Self {
        Table {
            headers: headers.to_vec(),
            rows: Vec::new(),
        }
    }

    pub fn row(&mut self, cells: Vec<String>) {
        self.rows.push(cells);
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn print(&self) {
        let columns = self.headers.len();
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.chars().count()).collect();
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate().take(columns) {
                widths[i] = widths[i].max(visible_width(cell));
            }
        }
        let header: Vec<String> = self.headers.iter().map(|h| h.to_string()).collect();
        println!("{}", paint(DIM, join_padded(&header, &widths)));
        for row in &self.rows {
            println!("{}", join_padded(row, &widths));
        }
    }
}

fn join_padded(cells: &[String], widths: &[usize]) -> String {
    let last = cells.len().min(widths.len()).saturating_sub(1);
    let mut line = String::new();
    for (i, cell) in cells.iter().enumerate().take(widths.len()) {
        line.push_str(cell);
        if i < last {
            let pad = widths[i].saturating_sub(visible_width(cell)) + 2;
            line.extend(std::iter::repeat_n(' ', pad));
        }
    }
    line
}

fn visible_width(text: &str) -> usize {
    anstream::adapter::strip_str(text)
        .to_string()
        .chars()
        .count()
}

/// At most `max` characters, ending in "…" when cut.
pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// "5m ago", "in 3d", "in 89d", or the date for anything more than a month ago.
pub fn relative(timestamp: &str) -> String {
    let Ok(then) = timestamp.parse::<jiff::Timestamp>() else {
        return timestamp.to_string();
    };
    let seconds = jiff::Timestamp::now().duration_since(then).as_secs();
    let (amount, future) = (seconds.unsigned_abs(), seconds < 0);
    let span = match amount {
        0..60 => {
            return if future {
                "in a moment".into()
            } else {
                "just now".into()
            };
        }
        60..3_600 => format!("{}m", amount / 60),
        3_600..86_400 => format!("{}h", amount / 3_600),
        86_400..2_592_000 => format!("{}d", amount / 86_400),
        // A key's expiry is usually months ahead: a count of days says more than a date.
        _ if future => format!("{}d", amount / 86_400),
        _ => return date(then),
    };
    if future {
        format!("in {span}")
    } else {
        format!("{span} ago")
    }
}

/// A timestamp in local time, such as "2026-10-22 16:40".
pub fn datetime(timestamp: &str) -> String {
    match timestamp.parse::<jiff::Timestamp>() {
        Ok(then) => then
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .strftime("%Y-%m-%d %H:%M")
            .to_string(),
        Err(_) => timestamp.to_string(),
    }
}

fn date(then: jiff::Timestamp) -> String {
    then.to_zoned_datetime(jiff::tz::TimeZone::system())
        .strftime("%Y-%m-%d")
        .to_string()
}
