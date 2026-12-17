//! Logging that works both in the foreground (stderr) and as a daemon (syslog).
use std::sync::atomic::{AtomicBool, Ordering};

pub static DAEMON: AtomicBool = AtomicBool::new(false);

macro_rules! slog {
    ($($a:tt)*) => { $crate::logger::log(&format!($($a)*)) };
}

pub fn log(msg: &str) {
    if DAEMON.load(Ordering::Relaxed) {
        if let Ok(c) = std::ffi::CString::new(msg) {
            unsafe { libc::syslog(libc::LOG_WARNING, b"%s\0".as_ptr() as *const libc::c_char, c.as_ptr()) };
        }
    } else {
        eprintln!("{msg}");
    }
}

pub fn enter_daemon_mode() {
    DAEMON.store(true, Ordering::Relaxed);
    unsafe { libc::openlog(b"sfs\0".as_ptr() as *const libc::c_char, libc::LOG_PID, libc::LOG_DAEMON) };
}
