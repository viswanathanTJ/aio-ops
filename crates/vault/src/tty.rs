//! Reading one secret line (a recovery kit) from the terminal with echo off.
//!
//! The line lives only in a [`Zeroizing`] buffer sized up front, so it is never
//! reallocated (a reallocation would leave an unzeroized copy behind). Reads go
//! straight to the file descriptor: `std::io::Stdin` keeps its own buffer,
//! which is never zeroized.
//!
//! While echo is off, `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` and `SIGTSTP`
//! are blocked and read through a `signalfd`. On one of them the terminal
//! settings and the signal mask are restored first, then the signal is raised
//! again, so Ctrl-C still ends the process but never leaves the terminal
//! silent.

use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{SigSet, Signal, raise};
use nix::sys::signalfd::SignalFd;
use nix::sys::termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr};
use zeroize::Zeroizing;

/// The longest line accepted, in bytes. A recovery kit is 67 characters.
pub const MAX_LINE: usize = 512;

/// Reading the line failed. Never carries any of the bytes read.
#[derive(Debug, thiserror::Error)]
pub enum TtyError {
    /// The line is longer than [`MAX_LINE`].
    #[error("the input is longer than {MAX_LINE} bytes")]
    TooLong,
    /// The line is not UTF-8.
    #[error("the input is not text")]
    NotText,
    /// Reading, or switching echo off or back on, failed.
    #[error("cannot read the input: {0}")]
    Io(std::io::ErrorKind),
    /// A signal arrived and could not be raised again after the terminal was
    /// restored.
    #[error("interrupted")]
    Interrupted,
}

impl From<Errno> for TtyError {
    fn from(e: Errno) -> Self {
        Self::Io(std::io::Error::from(e).kind())
    }
}

impl From<std::io::Error> for TtyError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}

/// Reads one line from standard input. On a terminal, `prompt` goes to
/// standard error and echo is off while the line is typed; from a pipe the
/// line is read as is. The trailing newline (and a `\r` before it) is dropped.
///
/// Call it while the process has a single thread (before any runtime starts,
/// as `aio-ops vault recover` does): the signal mask is per thread, so a
/// signal delivered to another thread would bypass the terminal restore.
///
/// # Errors
/// [`TtyError`]; a signal while reading ends the process after the terminal
/// is restored.
pub fn read_line_no_echo(prompt: &str) -> Result<Zeroizing<String>, TtyError> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        let mut err = std::io::stderr();
        let _ = write!(err, "{prompt}");
        let _ = err.flush();
        let line = read_tty_line(stdin.as_fd());
        let _ = writeln!(err);
        line
    } else {
        read_plain_line(stdin.as_fd())
    }
}

/// Reads a line from a non-terminal descriptor, unbuffered.
///
/// # Errors
/// [`TtyError`].
pub fn read_plain_line(fd: BorrowedFd<'_>) -> Result<Zeroizing<String>, TtyError> {
    let mut file = File::from(fd.try_clone_to_owned()?);
    let mut line = LineBuf::new();
    loop {
        if line.fill_from(&mut file)? {
            return line.finish();
        }
    }
}

/// Reads a line from the terminal `fd` with echo off; see the module docs.
///
/// # Errors
/// [`TtyError`].
pub fn read_tty_line(fd: BorrowedFd<'_>) -> Result<Zeroizing<String>, TtyError> {
    let mut mask = SigSet::empty();
    for s in [
        Signal::SIGINT,
        Signal::SIGTERM,
        Signal::SIGHUP,
        Signal::SIGQUIT,
        Signal::SIGTSTP,
    ] {
        mask.add(s);
    }
    let guard = EchoOff::new(fd, &mask)?;
    let sfd = SignalFd::new(&mask)?;
    let mut file = File::from(fd.try_clone_to_owned()?);
    let mut line = LineBuf::new();
    let caught = loop {
        let mut fds = [
            PollFd::new(fd, PollFlags::POLLIN),
            PollFd::new(sfd.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
        if fds[1].any().unwrap_or(false)
            && let Some(info) = sfd.read_signal()?
        {
            break i32::try_from(info.ssi_signo)
                .ok()
                .and_then(|n| Signal::try_from(n).ok());
        }
        if fds[0].any().unwrap_or(false) && line.fill_from(&mut file)? {
            drop(guard);
            return line.finish();
        }
    };
    // Terminal settings and signal mask back first, then let the signal act.
    drop(guard);
    drop(line);
    if let Some(sig) = caught {
        raise(sig)?;
    }
    Err(TtyError::Interrupted)
}

/// Echo off and the signals blocked until dropped.
struct EchoOff<'fd> {
    fd: BorrowedFd<'fd>,
    saved: Termios,
    old_mask: SigSet,
}

impl<'fd> EchoOff<'fd> {
    fn new(fd: BorrowedFd<'fd>, mask: &SigSet) -> Result<Self, TtyError> {
        let saved = tcgetattr(fd)?;
        let old_mask = SigSet::thread_get_mask()?;
        mask.thread_block()?;
        let guard = Self {
            fd,
            saved,
            old_mask,
        };
        let mut quiet = guard.saved.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        quiet.local_flags.insert(LocalFlags::ECHONL);
        tcsetattr(fd, SetArg::TCSANOW, &quiet)?;
        Ok(guard)
    }
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.fd, SetArg::TCSANOW, &self.saved);
        let _ = self.old_mask.thread_set_mask();
    }
}

/// A bounded line buffer that never reallocates.
struct LineBuf {
    buf: Zeroizing<Vec<u8>>,
}

impl LineBuf {
    fn new() -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(MAX_LINE + 1)),
        }
    }

    /// One `read` into the buffer. True when the line is complete (a newline
    /// or end of input).
    fn fill_from(&mut self, file: &mut File) -> Result<bool, TtyError> {
        let mut chunk = Zeroizing::new([0u8; 64]);
        let n = loop {
            match file.read(&mut chunk[..]) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        };
        if n == 0 {
            return Ok(true);
        }
        for &b in &chunk[..n] {
            if b == b'\n' {
                return Ok(true);
            }
            if self.buf.len() >= MAX_LINE {
                return Err(TtyError::TooLong);
            }
            self.buf.push(b);
        }
        Ok(false)
    }

    fn finish(mut self) -> Result<Zeroizing<String>, TtyError> {
        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }
        let bytes = std::mem::take(&mut *self.buf);
        String::from_utf8(bytes).map(Zeroizing::new).map_err(|e| {
            Zeroizing::new(e.into_bytes());
            TtyError::NotText
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::AsFd;

    use nix::pty::openpty;
    use nix::sys::termios::{LocalFlags, tcgetattr};

    use super::*;

    fn pipe_with(bytes: &[u8]) -> std::os::fd::OwnedFd {
        let (r, w) = nix::unistd::pipe().unwrap();
        let mut w = File::from(w);
        w.write_all(bytes).unwrap();
        drop(w);
        r
    }

    #[test]
    fn plain_line_drops_newline_and_cr() {
        let r = pipe_with(b"abcd-efgh\r\nrest");
        assert_eq!(read_plain_line(r.as_fd()).unwrap().as_str(), "abcd-efgh");
    }

    #[test]
    fn plain_line_without_newline_reads_to_end() {
        let r = pipe_with(b"abcd");
        assert_eq!(read_plain_line(r.as_fd()).unwrap().as_str(), "abcd");
    }

    #[test]
    fn plain_line_refuses_overlong_and_non_text() {
        let r = pipe_with(&vec![b'a'; MAX_LINE + 1]);
        assert!(matches!(read_plain_line(r.as_fd()), Err(TtyError::TooLong)));
        let r = pipe_with(&vec![b'a'; MAX_LINE]);
        assert_eq!(read_plain_line(r.as_fd()).unwrap().len(), MAX_LINE);
        let r = pipe_with(b"\xff\xfe\n");
        assert!(matches!(read_plain_line(r.as_fd()), Err(TtyError::NotText)));
    }

    #[test]
    fn tty_line_is_not_echoed_and_echo_comes_back() {
        let pty = openpty(None, None).unwrap();
        assert!(
            tcgetattr(pty.slave.as_fd())
                .unwrap()
                .local_flags
                .contains(LocalFlags::ECHO)
        );
        let typed = format!("kit-{}", std::process::id());
        let master_fd = pty.master.try_clone().unwrap();
        let input = format!("{typed}\n");
        let writer = std::thread::spawn(move || {
            // Wait until echo is off (master and slave share the settings),
            // then type the line.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while tcgetattr(master_fd.as_fd())
                .unwrap()
                .local_flags
                .contains(LocalFlags::ECHO)
            {
                assert!(std::time::Instant::now() < deadline, "echo never went off");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            File::from(master_fd).write_all(input.as_bytes()).unwrap();
        });
        let line = read_tty_line(pty.slave.as_fd()).unwrap();
        writer.join().unwrap();
        assert_eq!(line.as_str(), typed);
        assert!(
            tcgetattr(pty.slave.as_fd())
                .unwrap()
                .local_flags
                .contains(LocalFlags::ECHO),
            "echo restored"
        );
        // Whatever the terminal echoed back holds the newline only.
        let mut echoed = Vec::new();
        let mut reader = File::from(pty.master.try_clone().unwrap());
        loop {
            let mut fds = [PollFd::new(pty.master.as_fd(), PollFlags::POLLIN)];
            if poll(&mut fds, PollTimeout::from(100u8)).unwrap() == 0 {
                break;
            }
            let mut chunk = [0u8; 256];
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => echoed.extend_from_slice(&chunk[..n]),
            }
        }
        assert!(
            !String::from_utf8_lossy(&echoed).contains(&typed),
            "the line was echoed"
        );
    }
}
