//! Control channel between `sfs <command>` and the daemon that serves a mounted volume.
//!
//! The daemon listens on a Unix socket (`/run/sfs/<uuid>.sock`, mode 0600, so only its owner/root can use it).
//! One request per connection, one text line: `scrub start`, `rebuild start DEV...`, `spare add DEV`, `fail 2`, `status`...
//! The reply starts with `OK` or `ERR <message>`, followed by free-form text.
use crate::engine::Core;
use crate::volume;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub fn dir() -> PathBuf {
    if let Ok(d) = std::env::var("SFS_RUNDIR") { return PathBuf::from(d); }
    let uid = unsafe { libc::getuid() };
    if uid == 0 { return PathBuf::from("/run/sfs"); }
    if let Ok(x) = std::env::var("XDG_RUNTIME_DIR") { return PathBuf::from(x).join("sfs"); }
    PathBuf::from(format!("/tmp/sfs-{uid}"))
}
pub fn path_for(uuid: &[u8; 16]) -> PathBuf { dir().join(format!("{}.sock", volume::uuid_str(uuid))) }

/// Start the control thread. Returns the socket path (to be removed at exit), or None if it could not be created.
pub fn serve(core: Arc<Mutex<Core>>, uuid: [u8; 16], mountpoint: String) -> Option<PathBuf> {
    let d = dir();
    if std::fs::create_dir_all(&d).is_err() { slog!("sfs: cannot create {}: control socket disabled", d.display()); return None; }
    // The fallback /tmp/sfs-UID is in a world-writable place: another user could have created it first and could then
    // replace the socket with one of their own. Use only a real directory owned by us.
    match std::fs::symlink_metadata(&d) {
        Ok(m) if m.is_dir() && std::os::unix::fs::MetadataExt::uid(&m) == unsafe { libc::getuid() } => {}
        _ => { slog!("sfs: {} is not a directory owned by this user: control socket disabled", d.display()); return None; }
    }
    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    let p = path_for(&uuid);
    let _ = std::fs::remove_file(&p); // a stale socket from a crashed daemon
    let l = match UnixListener::bind(&p) {
        Ok(l) => l,
        Err(e) => { slog!("sfs: cannot create control socket {}: {e}", p.display()); return None; }
    };
    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut line = String::new();
            let mut buf = [0u8; 1];
            while line.len() < 4096 { match s.read(&mut buf) { Ok(1) if buf[0] != b'\n' => line.push(buf[0] as char), _ => break } }
            let reply = match handle(&core, &mountpoint, line.trim()) { Ok(b) => format!("OK\n{b}"), Err(e) => format!("ERR {e}\n") };
            let _ = s.write_all(reply.as_bytes());
        }
    });
    Some(p)
}

fn handle(core: &Arc<Mutex<Core>>, mp: &str, line: &str) -> Result<String, String> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
    match w.as_slice() {
        ["ping"] => Ok(format!("mounted at {mp}\n")),
        ["status"] => {
            let mut s = c.dev.vol.status();
            s += &format!("mounted: {mp}{}\n", if c.readonly { " (read-only)" } else { "" });
            s += &format!("{}\n{}\n", c.scrub_report(), c.rebuild_report());
            if !c.spares.is_empty() { s += &format!("hot spares: {}\n", c.spares.join(" ")); }
            s += &crate::smart::report();
            Ok(s)
        }
        ["smart"] => Ok(crate::smart::report()),
        ["snapshot", "create", n] => { let k = c.snapshot_create(n.as_bytes()).map_err(crate::engine::errno_msg)?; Ok(format!("snapshot {n} created ({k} inodes)\n")) }
        ["snapshot", "delete", n] => { c.snapshot_delete(n.as_bytes()).map_err(crate::engine::errno_msg)?; Ok(format!("snapshot {n} deleted\n")) }
        ["snapshot", "list"] => Ok(c.snapshot_report().map_err(crate::engine::errno_msg)?),
        ["scrub", "start"] => { c.scrub_start()?; Ok("scrub started\n".into()) }
        ["scrub", "stop"] => Ok(if c.scrub_stop() { "stopping\n".into() } else { "no scrub is running\n".to_string() }),
        ["scrub", "state"] => {
            let st = if c.scrub_running() { "running" } else { match c.scrub_clean() { Some(true) => "clean", Some(false) => "errors", None => "none" } };
            Ok(format!("{st}\n{}\n", c.scrub_report()))
        }
        ["rebuild", "status"] => Ok(format!("{}\n", c.rebuild_report())),
        ["rebuild", "stop"] => { c.dev.vol.rb_abort("stopped by the administrator"); Ok("stopped (the member stays out of service)\n".into()) }
        ["rebuild", "start", rest @ ..] => {
            let mut msg = String::new();
            if rest.is_empty() {
                let m = c.rebuild_start(None, None)?;
                msg += &format!("member {m} is being resynchronised in place\n");
            } else {
                let m = c.rebuild_start(None, Some(rest[0]))?;
                msg += &format!("member {m} is being rebuilt onto {}\n", rest[0]);
                for extra in &rest[1..] { c.spare_add(extra); msg += &format!("{extra} queued: it replaces the next lost member when this rebuild finishes\n"); }
            }
            Ok(msg)
        }
        ["spare", "add", d] => { c.spare_add(d); Ok(format!("{d} is now a hot spare\n")) }
        ["spare", "remove", d] => if c.spare_remove(d) { Ok(format!("{d} removed\n")) } else { Err(format!("{d} is not a spare")) },
        ["spare", "list"] => Ok(if c.spares.is_empty() { "no hot spares\n".to_string() } else { format!("{}\n", c.spares.join("\n")) }),
        ["fail", m] => {
            let idx = match m.parse::<usize>() {
                Ok(i) => i,
                Err(_) => (0..c.dev.vol.n).find(|&i| c.dev.vol.paths[i] == *m).ok_or_else(|| format!("{m} is not a member of this volume"))?,
            };
            c.dev.vol.fail_member(idx).map_err(|e| e.to_string())?;
            Ok(format!("member {idx} is out of service{}\n", if c.spares.is_empty() { "" } else { "; a hot spare will take over" }))
        }
        _ => Err(format!("unknown request: {line}")),
    }
}

/// Ask the daemon that serves the volume made of `devs`. None: no daemon is running for it (not mounted).
pub fn request(devs: &[String], line: &str) -> Option<Result<String, String>> {
    let uuid = volume::uuid_of(devs)?;
    let mut s = UnixStream::connect(path_for(&uuid)).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).ok()?;
    s.write_all(format!("{line}\n").as_bytes()).ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    Some(match out.strip_prefix("OK\n") {
        Some(b) => Ok(b.to_string()),
        None => Err(out.strip_prefix("ERR ").unwrap_or(&out).trim_end().to_string()),
    })
}
