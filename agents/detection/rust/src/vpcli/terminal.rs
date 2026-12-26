//! Linux terminal adapter. Keep signal handlers and termios changes out of the renderer.
use super::{view::App, Job, Update};
use anyhow::Result;
use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::Receiver,
};
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

struct Terminal(libc::termios);

impl Terminal {
    fn enter() -> io::Result<Self> {
        // SAFETY: stdin is a terminal. tcgetattr initializes the value on success.
        let guard = unsafe {
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
                if libc::signal(signal, stop as *const () as libc::sighandler_t) == libc::SIG_ERR {
                    return Err(io::Error::last_os_error());
                }
            }
            let mut attr = std::mem::zeroed();
            if libc::tcgetattr(0, &mut attr) != 0 {
                return Err(io::Error::last_os_error());
            }
            let original = Self(attr);
            attr.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
            attr.c_iflag &= !libc::IXON;
            attr.c_cc[libc::VMIN] = 1;
            attr.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(0, libc::TCSANOW, &attr) != 0 {
                return Err(io::Error::last_os_error());
            }
            original
        };
        io::stdout().write_all(b"\x1b[?1049h\x1b[?25l")?;
        Ok(guard)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // SAFETY: self.0 was read from this descriptor before entering the TUI.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
        let _ = io::stdout().write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
        let _ = io::stdout().flush();
    }
}

fn size() -> (usize, usize) {
    // SAFETY: ioctl writes a winsize to the provided buffer.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        libc::ioctl(1, libc::TIOCGWINSZ, &mut ws);
        (ws.ws_col as usize, ws.ws_row as usize)
    }
}

pub fn run(
    app: &mut App,
    requests: tokio::sync::mpsc::UnboundedSender<Job>,
    updates: Receiver<Update>,
) -> Result<()> {
    let _guard = Terminal::enter()?;
    let mut next = Instant::now();
    let mut busy = false;
    let mut requested = None;
    let mut last = (0, 0);
    let mut dirty = true;
    let mut input = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut escape = 0;
    while !STOP.load(Ordering::Relaxed) {
        if let Ok(result) = updates.try_recv() {
            if matches!(&result, Update::Page(_,generation,_) if *generation!=app.generation) {
                continue;
            }
            busy = false;
            next = Instant::now() + Duration::from_secs(2);
            if matches!(result, Update::Applied(_)) {
                next = Instant::now();
            }
            app.receive(result);
            dirty = true;
        }
        if app.pending.is_some()
            || requested != Some(app.generation)
            || (!busy && Instant::now() >= next)
        {
            requested = Some(app.generation);
            let job = app
                .pending
                .take()
                .unwrap_or(Job::Refresh(app.active, app.generation));
            requests.send(job)?;
            busy = true;
        }
        let dims = size();
        if dirty || dims != last {
            let mut out = io::stdout().lock();
            out.write_all(app.render(dims.0, dims.1).as_bytes())?;
            out.flush()?;
            dirty = false;
            last = dims;
        }
        // SAFETY: input is one valid pollfd and remains alive for the call.
        let count = unsafe { libc::poll(&mut input, 1, 100) };
        if count < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if count == 0 {
            if escape == 1 {
                app.key(27);
                dirty = true;
            }
            escape = 0;
            continue;
        }
        let mut buf = [0; 64];
        let n = io::stdin().read(&mut buf)?;
        if n == 0 {
            break;
        }
        for &byte in &buf[..n] {
            let key = match (escape, byte) {
                (_, 27) => {
                    escape = 1;
                    continue;
                }
                (1, b'[' | b'O') => {
                    escape = 2;
                    continue;
                }
                (2, b'A') => b'k',
                (2, b'B') => b'j',
                (2, b'C') => b'\t',
                (2, b'D') => b'h',
                _ => byte,
            };
            escape = 0;
            match key {
                b'q' | 3 | 4 => return Ok(()),
                b'r' => next = Instant::now(),
                _ => app.key(key),
            }
            dirty = true;
        }
    }
    Ok(())
}
