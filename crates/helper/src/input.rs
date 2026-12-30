//! Turns every source the helper listens to into one queue.

use std::io::{self, BufRead, BufReader, Read};
use std::sync::mpsc::Sender;
use std::thread;

use culvert_core::profile::MAX_PROFILE_BYTES;
use signal_hook::iterator::Signals;

const MAX_LINE_BYTES: u64 = 8 * MAX_PROFILE_BYTES as u64;

#[derive(Debug)]
pub enum Input {
    App(String),
    AppClosed,
    Log(String),
    LogClosed,
    Management(String),
    ManagementClosed,
    Signal,
}

fn read_line(reader: &mut impl BufRead) -> Option<String> {
    let mut line = Vec::new();
    reader
        .take(MAX_LINE_BYTES)
        .read_until(b'\n', &mut line)
        .ok()?;
    let line = line.strip_suffix(b"\n")?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    Some(String::from_utf8_lossy(line).into_owned())
}

/// Sends every complete line to the queue, then `closed`. An endless line counts as closed.
pub fn forward_lines(
    source: impl Read + Send + 'static,
    queue: Sender<Input>,
    wrap: fn(String) -> Input,
    closed: Input,
) {
    thread::spawn(move || {
        let mut reader = BufReader::new(source);
        while let Some(line) = read_line(&mut reader) {
            if queue.send(wrap(line)).is_err() {
                return;
            }
        }
        let _ = queue.send(closed);
    });
}

pub fn forward_signals(signals: &[i32], queue: Sender<Input>) -> io::Result<()> {
    let mut signals = Signals::new(signals)?;
    thread::spawn(move || {
        for _ in signals.forever() {
            if queue.send(Input::Signal).is_err() {
                return;
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_lines_are_read() {
        let mut reader = io::Cursor::new(b"one\r\ntwo\nunfinished");
        assert_eq!(read_line(&mut reader).as_deref(), Some("one"));
        assert_eq!(read_line(&mut reader).as_deref(), Some("two"));
        assert_eq!(read_line(&mut reader), None);
    }
}
