//! SFS (Samson File System): a journaled, checksummed, RAID-capable, encryptable filesystem (FUSE).
//!
//! One binary, several personalities (via symlinks, see install.sh):
//!   sfs mkfs / mkfs.sfs    format whole devices or image files (optionally RAID 0/1/5, encrypted)
//!   sfs mount / mount.sfs  mount a volume (`mount -t sfs` works through mount.sfs)
//!   sfs scrub / fsck.sfs   verify every checksum, heal from redundancy, rebuild bitmaps
//!   sfs status|rebuild|passwd

#[macro_use]
mod logger;
mod array;
mod crypt;
mod ctl;
mod refmap;
mod smart;
mod engine;
mod fuse_fs;
mod volume;

use crypt::KdfParams;
use engine::{MkfsOpts, OpenOpts};
use fuser::MountOption;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{self, BufRead, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use volume::Level;

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_: libc::c_int) { STOP.store(true, Ordering::SeqCst); }

static COMMIT_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(5);

fn die(msg: &str) -> ! { eprintln!("sfs: {msg}"); std::process::exit(1); }

/// Turn volume names (`tank`, `LABEL=tank`, `UUID=...`) into the member devices; paths pass through unchanged.
fn devs_of(args: &[String]) -> Vec<String> { volume::resolve(args).unwrap_or_else(|e| die(&e)) }

// ------------------------------------------------------------------ argument parsing
type Spec = (&'static str, &'static [&'static str], bool); // (name, aliases, takes_value)
#[derive(Default)]
struct Args { flags: HashSet<&'static str>, vals: HashMap<&'static str, Vec<String>>, pos: Vec<String> }
impl Args {
    fn flag(&self, n: &str) -> bool { self.flags.contains(n) }
    fn val(&self, n: &str) -> Option<&String> { self.vals.get(n).and_then(|v| v.last()) }
}
fn parse_args(rest: &[String], spec: &[Spec]) -> Args {
    let mut a = Args::default();
    let mut it = rest.iter().peekable();
    let mut only_pos = false;
    while let Some(arg) = it.next() {
        if only_pos || !arg.starts_with('-') || arg == "-" { a.pos.push(arg.clone()); continue; }
        if arg == "--" { only_pos = true; continue; }
        let (key, inline) = match arg.split_once('=') { Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())), _ => (arg.clone(), None) };
        let Some(&(name, _, takes)) = spec.iter().find(|s| s.1.contains(&key.as_str())) else { die(&format!("unknown option {arg} (try --help)")) };
        if takes {
            let v = inline.or_else(|| it.next().cloned()).unwrap_or_else(|| die(&format!("option {key} needs a value")));
            a.vals.entry(name).or_default().push(v);
        } else { a.flags.insert(name); }
    }
    a
}

fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'k' | 'K' => (&s[..s.len() - 1], 1u64 << 10), 'm' | 'M' => (&s[..s.len() - 1], 1 << 20),
        'g' | 'G' => (&s[..s.len() - 1], 1 << 30), 't' | 'T' => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    num.parse::<u64>().ok().and_then(|n| n.checked_mul(mult))
}

// ------------------------------------------------------------------ secrets
fn prompt_secret(msg: &str) -> io::Result<Vec<u8>> {
    match OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(mut tty) => {
            tty.write_all(msg.as_bytes())?;
            let fd = tty.as_raw_fd();
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            unsafe { libc::tcgetattr(fd, &mut t) };
            let old = t;
            t.c_lflag &= !libc::ECHO;
            unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &t) };
            let mut line = String::new();
            let r = io::BufReader::new(&tty).read_line(&mut line);
            unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &old) };
            let _ = tty.write_all(b"\n");
            r?;
            Ok(line.trim_end_matches(['\n', '\r']).as_bytes().to_vec())
        }
        Err(_) => { // no terminal: read a line from stdin
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line)?;
            Ok(line.trim_end_matches(['\n', '\r']).as_bytes().to_vec())
        }
    }
}

fn read_keyfile(p: &str) -> Vec<u8> {
    let mut v = vec![];
    std::fs::File::open(p).and_then(|mut f| f.read_to_end(&mut v)).unwrap_or_else(|e| die(&format!("cannot read key file {p}: {e}")));
    if v.is_empty() { die("key file is empty"); }
    if v.len() < 32 { eprintln!("sfs: warning: key file is only {} bytes; use e.g. `head -c 64 /dev/urandom > keyfile`", v.len()); }
    v
}

/// Obtain the secret from --keyfile, --passphrase-stdin, or an interactive prompt.
fn get_secret(a: &Args, keyname: &str, stdin_flag: &str, what: &str, confirm: bool) -> Vec<u8> {
    if let Some(p) = a.val(keyname) { return read_keyfile(p); }
    let s = if a.flag(stdin_flag) {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line).unwrap_or(0);
        line.trim_end_matches(['\n', '\r']).as_bytes().to_vec()
    } else {
        let s = prompt_secret(&format!("{what}: ")).unwrap_or_else(|e| die(&format!("cannot read passphrase: {e}")));
        if confirm {
            let s2 = prompt_secret("Verify passphrase: ").unwrap_or_else(|e| die(&format!("cannot read passphrase: {e}")));
            if s != s2 { die("passphrases do not match"); }
        }
        s
    };
    if s.is_empty() { die("empty passphrase"); }
    s
}

// ------------------------------------------------------------------ device safety checks
fn detect_signatures(path: &str) -> Vec<&'static str> {
    let mut v = vec![];
    let Ok(mut f) = std::fs::File::open(path) else { return v };
    let mut b = vec![0u8; 70 * 1024];
    let n = f.read(&mut b).unwrap_or(0);
    b.truncate(n);
    let at = |o: usize, s: &[u8]| b.len() >= o + s.len() && &b[o..o + s.len()] == s;
    if at(0, b"SFS_LBL1") { v.push("an existing SFS volume member"); }
    if at(512, b"EFI PART") { v.push("a GPT partition table"); }
    else if at(510, &[0x55, 0xAA]) { v.push("a DOS/MBR partition table or boot sector"); }
    if at(1080, &[0x53, 0xEF]) { v.push("an ext2/3/4 filesystem"); }
    if at(0, b"XFSB") { v.push("an XFS filesystem"); }
    if at(65600, b"_BHRfS_M") { v.push("a btrfs filesystem"); }
    if at(3, b"NTFS    ") { v.push("an NTFS filesystem"); }
    if at(0, b"LUKS\xba\xbe") { v.push("a LUKS encrypted volume"); }
    if at(4086, b"SWAPSPACE2") { v.push("a Linux swap area"); }
    if at(1024, &[0x10, 0x20, 0xF5, 0xF2]) { v.push("an F2FS filesystem"); }
    v
}

fn is_mounted(path: &str) -> bool {
    let canon = |p: &str| std::fs::canonicalize(p).map(|c| c.to_string_lossy().into_owned()).unwrap_or_else(|_| p.to_string());
    let target = canon(path);
    let Ok(m) = std::fs::read_to_string("/proc/self/mounts") else { return false };
    m.lines().any(|l| {
        let src = l.split_whitespace().next().unwrap_or("");
        src.split(',').any(|s| {
            let s = canon(s);
            s == target || (target.starts_with("/dev/") && s.starts_with(&target) && s[target.len()..].chars().all(|c| c.is_ascii_digit() || c == 'p'))
        })
    })
}

fn confirm_destroy(paths: &[String], force: bool, action: &str) {
    let mut risky = false;
    for p in paths {
        let Ok(md) = std::fs::metadata(p) else { continue };
        let blk = md.file_type().is_block_device();
        if blk && is_mounted(p) { die(&format!("{p} (or one of its partitions) is mounted; refusing to {action} it")); }
        let sigs = detect_signatures(p);
        if !sigs.is_empty() || blk {
            risky = true;
            eprintln!("sfs: {p}: {}", if sigs.is_empty() { "block device (whole drive will be used)".to_string() }
                      else { format!("contains {}", sigs.join(", ")) });
        }
    }
    if risky && !force {
        if unsafe { libc::isatty(0) == 1 && libc::isatty(2) == 1 } {
            eprint!("ALL DATA on the device(s) above will be DESTROYED. Type 'yes' to continue: ");
            let mut l = String::new();
            io::stdin().lock().read_line(&mut l).ok();
            if l.trim() != "yes" { die("aborted"); }
        } else { die("refusing to overwrite existing data non-interactively (use -f/--force)"); }
    }
}

// ------------------------------------------------------------------ commands
fn cmd_mkfs(rest: &[String]) {
    let spec: &[Spec] = &[
        ("force", &["-f", "--force"], false), ("size", &["-s", "--size"], true),
        ("raid", &["-r", "--raid"], true), ("group", &["-g", "--group-size"], true), ("nowib", &["--no-bitmap"], false), ("chunk", &["--chunk"], true),
        ("encrypt", &["-e", "--encrypt"], false), ("keyfile", &["--keyfile"], true),
        ("pstdin", &["--passphrase-stdin"], false), ("kdf_fast", &["--kdf-fast"], false), ("help", &["-h", "--help"], false),
        ("init_parity", &["--init-parity"], false), ("label", &["-L", "--label"], true), ("hash", &["-H", "--hash"], true), ("dup_label", &["--allow-duplicate-label"], false), ("discard", &["--discard"], false), ("nodiscard", &["--no-discard"], false), ("grow_limit", &["--grow-limit"], true),
    ];
    let a = parse_args(rest, spec);
    if a.flag("help") || a.pos.is_empty() { mkfs_usage(); }
    let mut paths = a.pos.clone();
    let mut size = a.val("size").map(|s| parse_size(s).unwrap_or_else(|| die("bad --size")));
    if size.is_none() && paths.len() == 2 && !std::path::Path::new(&paths[1]).exists() { // legacy: sfs mkfs image 256M
        if let Some(s) = parse_size(&paths[1]) { size = Some(s); paths.pop(); }
    }
    let (level, inner) = match a.val("raid") {
        Some(r) => volume::parse_raid(r).filter(|(l, _)| *l != Level::Single).unwrap_or_else(|| die("--raid must be 0, 1, 5 or 6, or a nested layout such as 10, 50, 60, 51, 61, 15, 16 (inner level first, then outer)")),
        None => (Level::Single, None),
    };
    let inner = inner.map(|il| {
        let gs: usize = match a.val("group") {
            Some(g) => g.parse().unwrap_or_else(|_| die("bad --group-size")),
            None => match il { Level::Raid1 => 2, Level::Raid5 => 3, _ => 4 }, // the smallest group of that kind
        };
        (il, gs)
    });
    if level == Level::Single && paths.len() > 1 { die("several devices given: choose a RAID level with --raid 0|1|5|6"); }
    if a.val("group").is_some() && inner.is_none() { die("--group-size only applies to nested layouts such as --raid 10 or --raid 50"); }
    match inner {
        None => if level != Level::Single && paths.len() < level.min_members() {
            die(&format!("{} needs at least {} devices", level.name(), level.min_members()));
        },
        Some((il, gs)) => {
            if gs < il.min_members() { die(&format!("{} groups need at least {} devices each", il.name(), il.min_members())); }
            if paths.len() % gs != 0 { die(&format!("{} devices cannot be split into groups of {gs}; give a multiple of {gs} devices or choose --group-size", paths.len())); }
            if paths.len() / gs < level.min_members() { die(&format!("{} over groups needs at least {} groups of {gs} devices ({} devices)", level.name(), level.min_members(), level.min_members() * gs)); }
        }
    }
    let chunk_kib: u64 = a.val("chunk").map(|c| c.parse().unwrap_or_else(|_| die("bad --chunk"))).unwrap_or(64);
    if chunk_kib < 4 || chunk_kib % 4 != 0 { die("--chunk must be a multiple of 4 (KiB)"); }
    let mut dedup = paths.clone(); dedup.sort(); dedup.dedup();
    if dedup.len() != paths.len() { die("the same device was listed twice"); }
    let label = a.val("label").cloned().unwrap_or_default();
    if !label.is_empty() {
        if !volume::valid_name(&label) { die("invalid --label: use 1-32 characters from A-Z a-z 0-9 . _ - (not starting with '-')"); }
        let mine: Vec<String> = paths.iter().filter_map(|p| std::fs::canonicalize(p).ok()).map(|p| p.to_string_lossy().into_owned()).collect();
        let clash: Vec<_> = volume::volumes(volume::scan()).into_iter()
            .filter(|(_, m)| m[0].label.name == label && !m.iter().all(|f| mine.contains(&f.path))).collect();
        if !clash.is_empty() && !a.flag("dup_label") {
            die(&format!("another SFS volume is already labelled '{label}' ({}); pick a different name (or pass --allow-duplicate-label; such a volume can then only be referred to by UUID=)", clash[0].1.iter().map(|f| f.path.as_str()).collect::<Vec<_>>().join(" ")));
        }
    }
    let hash = match a.val("hash") {
        None => engine::HashAlg::DEFAULT,
        Some(h) => engine::HashAlg::parse(h).unwrap_or_else(|| die("bad --hash: use blake3 (default), sha3-256 or sha256")),
    };
    confirm_destroy(&paths, a.flag("force"), "format");
    let want_enc = a.flag("encrypt") || a.val("keyfile").is_some() || a.flag("pstdin");
    let secret = if want_enc { Some(get_secret(&a, "keyfile", "pstdin", "Enter new passphrase", true)) } else { None };
    let kdf = if a.flag("kdf_fast") { KdfParams { mem_kib: 8 * 1024, time: 1, lanes: 1 } } else { KdfParams::default() };
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let discard = if a.flag("discard") { Some(true) } else if a.flag("nodiscard") { Some(false) } else { None };
    let o = MkfsOpts { paths, size, level, inner, chunk_kib, secret, kdf, uid, gid, init_parity: a.flag("init_parity"), discard, label, hash, wib: !a.flag("nowib"),
        grow_limit: a.val("grow_limit").map(|s| if s == "none" { 0 } else { parse_size(s).unwrap_or_else(|| die("bad --grow-limit (a size like 2T, or none)")) }) };
    if let Err(e) = engine::mkfs(&o) { die(&format!("mkfs failed: {e}")); }
}

fn mkfs_usage() -> ! {
    eprintln!("usage: mkfs.sfs [options] <device-or-image>...\n\
  -s, --size SIZE        create/resize image FILES to SIZE (e.g. 512M, 4G); block devices use their full size\n\
  -r, --raid LEVEL       combine the devices into one RAID volume: 0 stripe, 1 mirror, 5 single parity, 6 double parity;\n\
                         or nested: 10 (stripe of mirrors), 50, 60 (stripe of RAID 5/6 groups), 51, 61 (mirror of groups), 15, 16 ...\n\
                         (first digit = inner group level, second = outer level)\n\
  -g, --group-size N     devices per inner group of a nested layout (default: 2 for x1, 3 for x5, 4 for x6)\n\
      --chunk KiB        RAID 0/5 stripe unit (default 64)\n\
      --init-parity      RAID 5/6 on used disks: scan and fix all parity now (default: skip; see README)\n\
      --no-bitmap        RAID 5/6: no write-intent bitmap (the default keeps one: a crash then re-syncs only the stripes in flight;\n\
                         volumes with a bitmap cannot be opened by SFS releases before 0.8.0)\n\
      --grow-limit SIZE  largest size the filesystem can later be grown to (default 4x the initial size, at most 8 TiB; rounded up to\n                         whole bitmap blocks of 127 MiB). `none` keeps the layout of SFS 0.8 and older, which those releases can open\n\
      --discard          TRIM the whole device first (default for SSDs / block devices; --no-discard to skip)\n\
  -H, --hash ALG         checksum hash: blake3 (default, fastest), sha256, or sha3-256\n\
  -L, --label NAME       give the volume a name; every sfs command can then use NAME instead of the device list\n  -e, --encrypt          AES-256-XTS encrypt the filesystem (asks for a passphrase)\n\
      --keyfile FILE     encrypt using a key file instead of a passphrase\n\
      --passphrase-stdin read the passphrase from stdin (scripting)\n\
  -f, --force            do not ask before overwriting existing data\n\n\
examples:\n  mkfs.sfs -L tank -r 5 /dev/sd[bcd]       RAID 5 named tank (then: sfs mount tank /mnt)\n  mkfs.sfs /dev/sdb                      whole drive, single device\n  mkfs.sfs -r 1 /dev/sdb /dev/sdc         mirror\n  mkfs.sfs -r 5 -e /dev/sd[bcd]           RAID 5, encrypted");
    std::process::exit(2);
}

fn open_secret(a: &Args, devs: &[String]) -> Option<Vec<u8>> {
    let p = engine::probe(devs).unwrap_or_else(|e| die(&format!("cannot read volume: {e}")));
    if !p.encrypted { return None; }
    Some(get_secret(a, "keyfile", "pstdin", "Enter passphrase", false))
}

fn cmd_scrub(rest: &[String], fsck: bool) {
    let spec: &[Spec] = &[
        ("repair", &["--repair", "-a", "-p", "-y"], false), ("norepair", &["-n"], false), ("deep", &["--deep", "-f"], false),
        ("keyfile", &["--keyfile"], true), ("pstdin", &["--passphrase-stdin"], false), ("help", &["-h", "--help"], false),
        ("background", &["--background", "--bg"], false), ("status", &["--status"], false), ("stop", &["--stop"], false),
    ];
    let a = parse_args(rest, spec);
    if a.pos.is_empty() || a.flag("help") { eprintln!("usage: sfs scrub [--repair] [--deep] [--keyfile F | --passphrase-stdin] <device|name>...   (fsck.sfs: -a/-p/-y repair, -n read-only)\n       sfs scrub [--background | --status | --stop] <name>   ONLINE scrub of a mounted volume (verifies every checksum and heals from redundancy while the volume stays in use)"); std::process::exit(2); }
    let repair = a.flag("repair") && !a.flag("norepair");
    let d = devs_of(&a.pos);
    if !fsck { if let Some(r) = ctl::request(&d, "ping") { // the volume is mounted: scrub it online
        r.unwrap_or_else(|e| die(&e));
        if repair || a.flag("deep") { die("the volume is mounted: --repair and --deep (bitmap rebuild, structural checks) need it unmounted. An online scrub already verifies every checksum and heals bad blocks from redundancy"); }
        online_scrub(&d, &a);
        return;
    } }
    if a.flag("background") || a.flag("status") || a.flag("stop") { die("the volume is not mounted, so there is no online scrub to control (a plain `sfs scrub NAME` scrubs it offline)"); }
    let _ = fsck;
    let secret = open_secret(&a, &d);
    match engine::scrub(&d, secret, repair, a.flag("deep")) {
        Ok(true) => println!("scrub: filesystem is clean"),
        Ok(false) => { println!("scrub: PROBLEMS FOUND"); std::process::exit(if fsck { 4 } else { 1 }); }
        Err(e) => die(&format!("scrub failed: {e}")),
    }
}

fn online_scrub(d: &[String], a: &Args) {
    let ask = |q: &str| ctl::request(d, q).unwrap_or_else(|| die("the volume is no longer mounted")).unwrap_or_else(|e| die(&e));
    if a.flag("stop") { print!("{}", ask("scrub stop")); return; }
    if a.flag("status") { let r = ask("scrub state"); print!("{}", r.split_once('\n').map_or("", |x| x.1)); return; }
    if let Err(e) = ctl::request(d, "scrub start").unwrap_or_else(|| die("the volume is no longer mounted")) { die(&e); }
    println!("scrub: online scrub started{}", if a.flag("background") { " (running in the background; `sfs scrub --status NAME` shows progress)" } else { "" });
    if a.flag("background") { return; }
    let mut n = 0;
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let r = ask("scrub state");
        let (state, rest) = r.split_once('\n').unwrap_or((&r, ""));
        if state != "running" {
            print!("{rest}");
            if state == "clean" { println!("scrub: no problems found"); } else { println!("scrub: PROBLEMS FOUND"); std::process::exit(1); }
            return;
        }
        n += 1;
        if n % 4 == 0 { print!("{rest}"); }
    }
}

fn cmd_trim(rest: &[String]) {
    let spec: &[Spec] = &[("minlen", &["-m", "--minimum"], true), ("keyfile", &["--keyfile"], true), ("pstdin", &["--passphrase-stdin"], false), ("help", &["-h", "--help"], false)];
    let a = parse_args(rest, spec);
    if a.pos.is_empty() || a.flag("help") {
        eprintln!("usage: sfs trim [-m MINBYTES] [--keyfile F | --passphrase-stdin] <device>...\n  discards (TRIMs) all free space of an UNMOUNTED volume. For a mounted one use: fstrim -v <mountpoint>");
        std::process::exit(2);
    }
    let d = devs_of(&a.pos);
    for p in &d { if is_mounted(p) { die(&format!("{p} is mounted: trimming from the on-disk bitmap would be unsafe. Use `fstrim -v <mountpoint>` instead")); } }
    let secret = open_secret(&a, &d);
    let minlen = a.val("minlen").map(|m| parse_size(m).unwrap_or_else(|| die("bad -m"))).unwrap_or(0);
    match engine::trim_offline(&d, secret, minlen) {
        Ok(b) => println!("sfs: trimmed {} MiB of free space", b >> 20),
        Err(e) => die(&format!("trim failed: {e}")),
    }
}

fn cmd_list(_rest: &[String]) {
    let vols = volume::volumes(volume::scan());
    if vols.is_empty() { println!("no SFS volumes found (scanned /dev/*; run as root to see every device)"); return; }
    println!("{:<18} {:<36} {:<7} {:<8} devices", "LABEL", "UUID", "LEVEL", "MEMBERS");
    for (u, m) in vols {
        let l = &m[0].label;
        println!("{:<18} {:<36} {:<7} {:<8} {}", if l.name.is_empty() { "-" } else { &l.name }, volume::uuid_str(&u), l.kind(),
            format!("{}/{}", m.len(), l.n), m.iter().map(|f| f.path.as_str()).collect::<Vec<_>>().join(" "));
    }
}

fn cmd_label(rest: &[String]) {
    let spec: &[Spec] = &[("set", &["--set"], true), ("clear", &["--clear"], false), ("help", &["-h", "--help"], false)];
    let a = parse_args(rest, spec);
    if a.pos.is_empty() || a.flag("help") {
        eprintln!("usage: sfs label <device|name>...                 show the volume's name\n       sfs label --set NEWNAME <device|name>...    rename (volume must be unmounted)\n       sfs label --clear <device|name>...          remove the name");
        std::process::exit(2);
    }
    let d = devs_of(&a.pos);
    let newname = if a.flag("clear") { Some(String::new()) } else { a.val("set").cloned() };
    let Some(newname) = newname else {
        let v = volume::Volume::open(&d, true, true).unwrap_or_else(|e| die(&format!("{e}")));
        println!("{}", if v.label.name.is_empty() { "(none)" } else { &v.label.name });
        return;
    };
    if !newname.is_empty() && !volume::valid_name(&newname) { die("invalid name: use 1-32 characters from A-Z a-z 0-9 . _ - (not starting with '-')"); }
    for p in &d { if is_mounted(p) { die(&format!("{p} is mounted; unmount it before renaming")); } }
    let mut v = volume::Volume::open(&d, true, false).unwrap_or_else(|e| die(&format!("{e}")));
    if !newname.is_empty() {
        let mine = v.paths.clone();
        let clash = volume::volumes(volume::scan()).into_iter().any(|(u, m)| u != v.label.uuid && m[0].label.name == newname && !m.iter().all(|f| mine.contains(&f.path)));
        if clash { die(&format!("another SFS volume is already labelled '{newname}'")); }
    }
    if v.failed_count() > 0 { eprintln!("sfs: warning: {} member(s) are missing or stale and keep the old name until rebuilt", v.failed_count()); }
    v.set_name(&newname).unwrap_or_else(|e| die(&format!("cannot write labels: {e}")));
    println!("sfs: volume is now {}", if newname.is_empty() { "unnamed".to_string() } else { format!("named '{newname}'") });
}

fn cmd_status(rest: &[String]) {
    let a = parse_args(rest, &[]);
    if a.pos.is_empty() { eprintln!("usage: sfs status <device|name>..."); std::process::exit(2); }
    let d = devs_of(&a.pos);
    if let Some(Ok(s)) = ctl::request(&d, "status") { print!("{s}"); } // mounted: live state, scrub/rebuild progress, SMART
    let p = engine::probe(&d).unwrap_or_else(|e| die(&format!("{e}")));
    if ctl::request(&d, "ping").is_none() { print!("{}", p.status); }
    println!("encryption: {}", if p.encrypted { "AES-256-XTS" } else { "none" });
    println!("discard/TRIM: {}", if p.discard { "supported" } else { "not available (RAID 5, or a device without TRIM)" });
}

fn cmd_rebuild(rest: &[String]) {
    let a = parse_args(rest, &[("force", &["-f", "--force"], false), ("with", &["-w", "--with"], true), ("status", &["--status"], false), ("stop", &["--stop"], false)]);
    let withs: Vec<String> = a.vals.get("with").cloned().unwrap_or_default();
    // sfs rebuild NEWDEV NAME...  (one replacement)   |   sfs rebuild --with NEW1 --with NEW2 NAME...   |   sfs rebuild NAME  (resync in place)
    let (news, member_args): (Vec<String>, &[String]) = if !withs.is_empty() { (withs, &a.pos[..]) }
        else if a.pos.len() >= 2 { (vec![a.pos[0].clone()], &a.pos[1..]) } else { (vec![], &a.pos[..]) };
    if member_args.is_empty() {
        eprintln!("usage: sfs rebuild [-f] <replacement-device> <surviving-member|name>...      (a MOUNTED volume is rebuilt online: extra --with devices are queued; --status / --stop control it)\n       sfs rebuild [-f] --with NEW1 [--with NEW2 ...] <member|name>...   several replacements at once\n       sfs rebuild <member|name>...                                  resync out-of-date members of a dead RAID group in place\n  reconstructs failed/stale members (RAID 1, 5, 6 and nested volumes) onto the replacements");
        std::process::exit(2);
    }
    let (news, member_args) = {
        // `sfs rebuild A B C D` where A..D are all members of one mounted volume means "resync in place", not "rebuild onto A"
        let all = devs_of(&a.pos);
        let first_is_member = a.vals.get("with").is_none() && a.pos.len() >= 2 && volume::uuid_of(&a.pos[..1]).is_some()
            && volume::uuid_of(&a.pos[..1]) == volume::uuid_of(&a.pos[1..]) && ctl::request(&all, "ping").is_some();
        if first_is_member { (vec![], &a.pos[..]) } else { (news, member_args) }
    };
    let members = &devs_of(member_args);
    if ctl::request(members, "ping").is_some() { // mounted: rebuild online, the volume stays in use
        let ask = |q: &str| ctl::request(members, q).unwrap_or_else(|| die("the volume is no longer mounted")).unwrap_or_else(|e| die(&e));
        if a.flag("stop") { print!("{}", ask("rebuild stop")); return; }
        if a.flag("status") { print!("{}", ask("rebuild status")); return; }
        for new in &news {
            let sigs: Vec<_> = detect_signatures(new).into_iter().filter(|s| !s.contains("SFS")).collect();
            if is_mounted(new) { die(&format!("{new} is mounted")); }
            if !sigs.is_empty() && !a.flag("force") { die(&format!("{new} contains {}; use -f to overwrite it", sigs.join(", "))); }
        }
        print!("{}", ask(&format!("rebuild start {}", news.join(" "))));
        println!("the volume stays mounted and usable; follow progress with `sfs rebuild --status NAME` or `sfs status NAME`");
        return;
    }
    if a.flag("status") || a.flag("stop") { die("the volume is not mounted: there is no online rebuild to inspect"); }
    for new in &news {
        let sigs: Vec<_> = detect_signatures(new).into_iter().filter(|s| !s.contains("SFS")).collect();
        if is_mounted(new) { die(&format!("{new} is mounted")); }
        if !sigs.is_empty() && !a.flag("force") { die(&format!("{new} contains {}; use -f to overwrite it", sigs.join(", "))); }
    }
    match engine::rebuild(&news, members) { Ok(s) => print!("{s}"), Err(e) => die(&format!("rebuild failed: {e}")) }
}

fn online_only(devs: &[String], q: &str) -> String {
    match ctl::request(devs, q) {
        None => die("the volume is not mounted (this command talks to the running daemon)"),
        Some(Err(e)) => die(&e),
        Some(Ok(s)) => s,
    }
}

fn cmd_snapshot(rest: &[String]) {
    let a = parse_args(rest, &[("keyfile", &["--keyfile"], true), ("pstdin", &["--passphrase-stdin"], false)]);
    let usage = || -> ! { eprintln!("usage: sfs snapshot create <snapshot-name> <name|member>...   freeze the whole filesystem as /.snapshots/<snapshot-name> (read-only)\n       sfs snapshot delete <snapshot-name> <name|member>...\n       sfs snapshot list <name|member>...\n  works on a mounted volume (through the running daemon) and on an unmounted one. A snapshot shares the data blocks with the\n  live files (it costs one inode per file/directory plus index blocks); get a file back with `cp /mnt/.snapshots/NAME/path /mnt/path`."); std::process::exit(2) };
    let Some((action, args)) = a.pos.split_first() else { usage() };
    let (name, vols) = match action.as_str() {
        "create" | "delete" if args.len() >= 2 => (args[0].clone(), &args[1..]),
        "list" if !args.is_empty() => (String::new(), args),
        _ => usage(),
    };
    if name.contains(char::is_whitespace) || name.contains('/') { die("a snapshot name cannot contain spaces or '/'"); }
    let d = devs_of(vols);
    let line = if action == "list" { "snapshot list".to_string() } else { format!("snapshot {action} {name}") };
    match ctl::request(&d, &line) {
        Some(Ok(s)) => print!("{s}"),
        Some(Err(e)) => die(&e),
        None => {
            let secret = open_secret(&a, &d);
            print!("{}", engine::snapshot_offline(&d, secret, action, &name).unwrap_or_else(|e| die(&e)));
        }
    }
}

fn cmd_spare(rest: &[String]) {
    let a = parse_args(rest, &[("force", &["-f", "--force"], false)]);
    let usage = || -> ! { eprintln!("usage: sfs spare add [-f] <name|member>... <device>     register a hot spare for a MOUNTED volume (used automatically when a member fails)\n       sfs spare remove <name|member>... <device>\n       sfs spare list <name|member>...\n  (spares can also be given at mount time: -o spare=/dev/sdX, repeatable)"); std::process::exit(2) };
    let Some((action, args)) = a.pos.split_first() else { usage() };
    match action.as_str() {
        "add" | "remove" if args.len() >= 2 => {
            let (dev, vol) = args.split_last().unwrap();
            let d = devs_of(vol);
            if action == "add" {
                if is_mounted(dev) { die(&format!("{dev} is mounted")); }
                let sigs: Vec<_> = detect_signatures(dev).into_iter().filter(|s| !s.contains("SFS")).collect();
                if !sigs.is_empty() && !a.flag("force") { die(&format!("{dev} contains {}; use -f to allow SFS to overwrite it when it is needed", sigs.join(", "))); }
                let md = std::fs::metadata(dev).unwrap_or_else(|e| die(&format!("{dev}: {e}")));
                if !md.file_type().is_block_device() && !md.file_type().is_file() { die(&format!("{dev} is not a device or file")); }
            }
            print!("{}", online_only(&d, &format!("spare {action} {dev}")));
        }
        "list" if !args.is_empty() => print!("{}", online_only(&devs_of(args), "spare list")),
        _ => usage(),
    }
}

fn cmd_fail(rest: &[String]) {
    let a = parse_args(rest, &[]);
    if a.pos.len() < 2 { eprintln!("usage: sfs fail <name|member>... <member-number|member-device>\n  takes a healthy member of a MOUNTED redundant volume out of service (to replace it); a configured hot spare takes over,\n  otherwise run `sfs rebuild NAME --with NEWDEV`"); std::process::exit(2); }
    let (m, vol) = a.pos.split_last().unwrap();
    print!("{}", online_only(&devs_of(vol), &format!("fail {m}")));
}

fn cmd_smart(rest: &[String]) {
    let a = parse_args(rest, &[]);
    if a.pos.is_empty() { eprintln!("usage: sfs smart <name|member>...   SMART health of the member disks of a mounted volume (needs smartmontools)"); std::process::exit(2); }
    print!("{}", online_only(&devs_of(&a.pos), "smart"));
}

fn cmd_bitmap(rest: &[String]) {
    let a = parse_args(rest, &[]);
    let usage = || -> ! { eprintln!("usage: sfs bitmap <enable|disable|status> <name|device>...\n  the write-intent bitmap (RAID 5/6): after a crash only the stripes that were being written are re-synchronised.\n  enable/disable need the volume unmounted and cleanly closed; enabling makes the volume unreadable by SFS releases before 0.8.0"); std::process::exit(2) };
    let Some((action, vol)) = a.pos.split_first() else { usage() };
    if vol.is_empty() { usage(); }
    let d = devs_of(vol);
    for p in &d { if is_mounted(p) { die(&format!("{p} is mounted: unmount it first")); } }
    let mut v = volume::Volume::open(&d, false, action == "status").unwrap_or_else(|e| die(&format!("{e}")));
    match action.as_str() {
        "status" => println!("{}", match v.wib_info() { Some((n, t, g)) => format!("write-intent bitmap: on ({n} of {t} regions dirty, {} MiB each)", g * 4096 >> 20),
            None => if v.has_parity() { "write-intent bitmap: off".to_string() } else { "not applicable (no RAID 5/6 in this volume)".to_string() } }),
        "enable" | "disable" => {
            if v.dirty_at_open { die("the volume was not cleanly unmounted: mount and unmount it once so it is recovered first"); }
            v.wib_set(action == "enable").unwrap_or_else(|e| die(&format!("{e}")));
            println!("sfs: write-intent bitmap {}", if action == "enable" { "enabled" } else { "disabled" });
        }
        _ => usage(),
    }
}


fn cmd_grow(rest: &[String]) {
    let a = parse_args(rest, &[("keyfile", &["--keyfile"], true), ("pstdin", &["--passphrase-stdin"], false), ("help", &["-h", "--help"], false)]);
    if a.pos.is_empty() || a.flag("help") {
        eprintln!("usage: sfs grow [--keyfile F | --passphrase-stdin] <name|device>...\n  use the extra room of enlarged members: first replace each disk with a bigger one (sfs rebuild) or enlarge the devices,\n  then run this on the UNMOUNTED volume. No data is moved. (adding disks: sfs reshape)");
        std::process::exit(2);
    }
    let d = devs_of(&a.pos);
    for p in &d { if is_mounted(p) { die(&format!("{p} is mounted: unmount it first")); } }
    let secret = open_secret(&a, &d);
    grow_all(&d, secret);
}

/// Volume first (members larger -> more logical blocks), then the filesystem inside it.
fn grow_all(d: &[String], secret: Option<Vec<u8>>) {
    let mut v = volume::Volume::open(d, false, false).unwrap_or_else(|e| die(&format!("{e}")));
    match v.grow().unwrap_or_else(|e| die(&format!("{e}"))) {
        Some((o, n)) => println!("sfs: volume grown from {} MiB to {} MiB", o * 4096 >> 20, n * 4096 >> 20),
        None => println!("sfs: the members are not larger than the volume already uses"),
    }
    drop(v);
    match engine::grow_fs(d, secret) {
        Ok(Some((o, n, lim))) => println!("sfs: filesystem grown from {} MiB to {} MiB (it can grow to {} MiB without reformatting)", o * 4096 >> 20, n * 4096 >> 20, lim * 4096 >> 20),
        Ok(None) => println!("sfs: the filesystem already fills the volume"),
        Err(e) => die(&format!("growing the filesystem failed: {e}")),
    }
}

fn cmd_reshape(rest: &[String]) {
    let a = parse_args(rest, &[("with", &["-w", "--with"], true), ("force", &["-f", "--force"], false), ("resume", &["--resume"], false),
        ("grow", &["--grow"], false), ("keyfile", &["--keyfile"], true), ("pstdin", &["--passphrase-stdin"], false), ("help", &["-h", "--help"], false), ("status", &["--status"], false)]);
    let news: Vec<String> = a.vals.get("with").cloned().unwrap_or_default();
    if a.pos.is_empty() || a.flag("help") || (news.is_empty() && !a.flag("resume") && !a.flag("status")) {
        eprintln!("usage: sfs reshape [-f] [--grow] --with NEWDEV [--with NEWDEV2 ...] <name|member>...   add disks to a volume (UNMOUNTED):\n         RAID 1: copies the data onto the new disk, which becomes another mirror\n         RAID 0/5/6: re-stripes all data over the wider set (takes as long as reading and rewriting the whole volume;\n         a crash or power loss can be resumed with --resume; keep a backup anyway)\n       sfs reshape --resume <name|member>...   continue an interrupted reshape\n       sfs reshape --status <name|member>...   progress of an interrupted reshape\n  --grow  afterwards also grow the filesystem into the new space (otherwise run `sfs grow NAME`)");
        std::process::exit(2);
    }
    let d = devs_of(&a.pos);
    for p in &d { if is_mounted(p) { die(&format!("{p} is mounted: unmount it first")); } }
    let mut progress = |done: u64, total: u64| { eprint!("\rsfs: reshaping ... {}%   ", done * 100 / total.max(1)); };
    if a.flag("status") || a.flag("resume") {
        let mut v = volume::Volume::open_ex(&d, false, false, true).unwrap_or_else(|e| die(&format!("{e}")));
        let (done, total) = v.reshape_progress().unwrap_or((0, 1));
        if a.flag("status") { println!("reshape in progress: {done} of {total} rows ({}%) done; resume with `sfs reshape --resume`", done * 100 / total.max(1)); return; }
        println!("sfs: resuming the reshape at {}% ...", done * 100 / total.max(1));
        v.reshape_run(&mut progress).unwrap_or_else(|e| die(&format!("\nreshape failed: {e} (it can be resumed with --resume)")));
        eprintln!();
        println!("sfs: reshape complete: {} devices, {} MiB", v.n, v.logical * 4096 >> 20);
        drop(v);
    } else {
        for new in &news {
            let sigs: Vec<_> = detect_signatures(new).into_iter().filter(|s| !s.contains("SFS")).collect();
            if is_mounted(new) { die(&format!("{new} is mounted")); }
            if !sigs.is_empty() && !a.flag("force") { die(&format!("{new} contains {}; use -f to overwrite it", sigs.join(", "))); }
        }
        let mut v = volume::Volume::open(&d, false, false).unwrap_or_else(|e| die(&format!("{e}")));
        if v.level == volume::Level::Raid1 && !v.is_nested() {
            for new in &news { v.add_mirror(new).unwrap_or_else(|e| die(&format!("{e}"))); println!("sfs: {new} added as mirror {} (a scrub will verify it)", v.n - 1); }
            return;
        }
        let old_n = v.n;
        v.reshape_begin(&news).unwrap_or_else(|e| die(&format!("{e}")));
        println!("sfs: reshaping {} -> {} devices ...", old_n, v.n);
        v.reshape_run(&mut progress).unwrap_or_else(|e| die(&format!("\nreshape failed: {e} (it can be resumed with --resume)")));
        eprintln!();
        println!("sfs: reshape complete: {} devices, {} MiB usable", v.n, v.logical * 4096 >> 20);
        drop(v);
    }
    let mut all = d.clone();
    for n in &news { if !all.contains(n) { all.push(n.clone()); } }
    if a.flag("grow") { let secret = open_secret(&a, &all); grow_all(&all, secret); }
    else { println!("sfs: the new space is not used yet: run `sfs grow {}` (filesystem grows into it, online use is not needed)", a.pos.join(" ")); }
}

fn cmd_passwd(rest: &[String]) {
    let spec: &[Spec] = &[("keyfile", &["--keyfile"], true), ("newkeyfile", &["--new-keyfile"], true),
        ("pstdin", &["--passphrase-stdin"], false), ("kdf_fast", &["--kdf-fast"], false)];
    let a = parse_args(rest, spec);
    if a.pos.is_empty() { eprintln!("usage: sfs passwd [--keyfile OLD] [--new-keyfile NEW] [--passphrase-stdin] <device|name>...\n  (stdin mode reads the old then the new passphrase, one per line)"); std::process::exit(2); }
    let old = get_secret(&a, "keyfile", "pstdin", "Current passphrase", false);
    let new = get_secret(&a, "newkeyfile", "pstdin", "New passphrase", true);
    let kdf = if a.flag("kdf_fast") { KdfParams { mem_kib: 8 * 1024, time: 1, lanes: 1 } } else { KdfParams::default() };
    match engine::change_secret(&devs_of(&a.pos), &old, &new, kdf) { Ok(()) => println!("sfs: secret changed (data was not re-encrypted; only the wrapped master key was replaced)"), Err(e) => die(&format!("{e}")) }
}

fn cmd_mount(rest: &[String], helper: bool) {
    let spec: &[Spec] = &[
        ("opts", &["-o"], true), ("type", &["-t"], true), ("keyfile", &["--keyfile"], true),
        ("pstdin", &["--passphrase-stdin"], false), ("degraded", &["--degraded"], false),
        ("daemon", &["-d", "--daemon", "-b"], false), ("fg", &["--foreground"], false),
        ("noop", &["-n", "-v", "-s", "-w", "-f"], false), ("help", &["-h", "--help"], false),
        ("ro", &["--ro", "-r"], false),
    ];
    let mut a = parse_args(rest, spec);
    if a.pos.len() < 2 || a.flag("help") {
        eprintln!("usage: sfs mount [--keyfile F|--passphrase-stdin] [--degraded] [--ro] [-d] <device|name>... <mountpoint>\n       sfs mount tank /mnt   (by volume name; also LABEL=tank or UUID=...)\n       mount -t sfs <device> <mountpoint> -o keyfile=F,degraded,ro,dev,suid,rootfs,discard|nodiscard,device=/dev/sdc,...");
        std::process::exit(2);
    }
    let mut keyfile = a.val("keyfile").cloned();
    let mut degraded = a.flag("degraded");
    let mut allow_other = false;
    let (mut readonly, mut dev, mut suid) = (a.flag("ro"), false, false);
    let mut discard: Option<bool> = None;
    let mut rootfs = false;
    let mut extra = vec![];
    let mut spares: Vec<String> = vec![];
    let mut smart_secs: u64 = 600;
    for o in a.vals.get("opts").cloned().unwrap_or_default().iter().flat_map(|s| s.split(',')) {
        match o.split_once('=') {
            Some(("keyfile", v)) => keyfile = Some(v.to_string()),
            Some(("device", v)) => extra.push(v.to_string()),
            Some(("spare", v)) => spares.push(v.to_string()),
            Some(("smart", v)) => smart_secs = v.parse().unwrap_or_else(|_| die("smart=SECONDS needs a number")),
            None if o == "nosmart" => smart_secs = 0,
            None if o == "degraded" => degraded = true,
            None if o == "allow_other" => allow_other = true,
            None if o == "ro" => readonly = true,
            None if o == "dev" => dev = true,
            None if o == "suid" => suid = true,
            None if o == "rootfs" => rootfs = true,
            None if o == "discard" => discard = Some(true),
            None if o == "nodiscard" => discard = Some(false),
            _ => {}
        }
    }
    if rootfs {
        // This volume will be the system's root filesystem (see README, "Using SFS as the root filesystem"):
        // device nodes and setuid binaries must work, other users must see it, commits happen within a second, and the
        // daemon must survive the shutdown sequence: systemd leaves processes whose argv[0] starts with '@' alone.
        dev = true; suid = true; allow_other = true;
        COMMIT_SECS.store(1, std::sync::atomic::Ordering::Relaxed);
        let named_at = std::env::args().next().map(|s| s.starts_with('@')).unwrap_or(false);
        if !named_at {
            use std::os::unix::process::CommandExt;
            let mut argv: Vec<String> = vec!["mount".into()];
            if helper { argv.push("-d".into()); }
            argv.extend(rest.iter().cloned());
            let err = std::process::Command::new("/proc/self/exe").arg0("@sfs").args(&argv).exec();
            die(&format!("cannot re-execute as @sfs: {err}"));
        }
    }
    if let Some(k) = keyfile { a.vals.entry("keyfile").or_default().push(k); }
    let mp = a.pos.pop().unwrap();
    let mut devs = a.pos.clone();
    devs.extend(extra);
    let devs = devs_of(&devs);
    if !std::path::Path::new(&mp).is_dir() { die(&format!("mountpoint {mp} is not a directory")); }
    let secret = open_secret(&a, &devs);
    let core = engine::Core::open(&devs, &OpenOpts { lenient: false, secret, degraded, mount: true, heal: true, readonly, discard })
        .unwrap_or_else(|e| {
            let hint = if !readonly && e.raw_os_error() == Some(1)
                { " (the device looks write-protected: mount it with -o ro)" } else { "" };
            die(&format!("cannot open volume: {e}{hint}"))
        });
    spares.retain(|s| {
        let why = if !std::path::Path::new(s).exists() { Some("does not exist".to_string()) }
            else if is_mounted(s) { Some("is mounted".to_string()) }
            else if devs.contains(s) { Some("is already a member".to_string()) }
            else { let sg: Vec<_> = detect_signatures(s).into_iter().filter(|x| !x.contains("SFS")).collect();
                   if sg.is_empty() { None } else { Some(format!("contains {} (wipe it with `wipefs -a`, or register it with `sfs spare add -f`)", sg.join(", "))) } };
        if let Some(w) = &why { slog!("sfs: ignoring spare {s}: {w}"); }
        why.is_none()
    });
    let mut mopts = vec![];
    if readonly { mopts.push(MountOption::RO); }
    if dev { mopts.push(MountOption::Dev); }
    if suid { mopts.push(MountOption::Suid); }
    let daemon = helper || a.flag("daemon");
    // absolute paths, so that "is this device mounted?" checks (trim, grow, reshape, bitmap) recognise image files given relatively
    let fsname = devs.iter().map(|d| std::fs::canonicalize(d).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| d.clone()))
        .collect::<Vec<_>>().join(",");
    // the daemon chdir()s to / : a relative mount point must be made absolute first
    let mp = std::fs::canonicalize(&mp).map(|p| p.to_string_lossy().into_owned()).unwrap_or(mp);
    if daemon && !a.flag("fg") {
        match unsafe { libc::fork() } {
            -1 => die("fork failed"),
            0 => { // child: become the daemon
                unsafe { libc::setsid(); let _ = libc::chdir(b"/\0".as_ptr() as *const libc::c_char);
                    let n = libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_RDWR);
                    for fd in 0..3 { libc::dup2(n, fd); } }
                logger::enter_daemon_mode();
                run_fuse(core, &mp, &fsname, allow_other, &mopts, &spares, smart_secs);
            }
            pid => std::process::exit(wait_for_mount(&mp, pid)), // parent: report once mounted
        }
    }
    run_fuse(core, &mp, &fsname, allow_other, &mopts, &spares, smart_secs);
}

fn wait_for_mount(mp: &str, pid: i32) -> i32 {
    let target = std::fs::canonicalize(mp).map(|p| p.to_string_lossy().into_owned()).unwrap_or(mp.to_string());
    for _ in 0..200 {
        if let Ok(m) = std::fs::read_to_string("/proc/self/mountinfo") {
            if m.lines().any(|l| l.split_whitespace().nth(4) == Some(target.as_str())
                && l.split(" - ").nth(1).map_or(false, |t| t.starts_with("fuse"))) { return 0; }
        }
        let mut st = 0;
        if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid { eprintln!("sfs: mount failed (see syslog)"); return 1; }
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!("sfs: timed out waiting for the mount");
    1
}

fn run_fuse(mut core: engine::Core, mp: &str, fsname: &str, allow_other: bool, extra: &[MountOption], spares: &[String], smart_secs: u64) -> ! {
    for s in spares { core.spare_add(s); }
    let uuid = core.dev.vol.label.uuid;
    let core = Arc::new(Mutex::new(core));
    unsafe {
        let h = on_signal as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, h);
        libc::signal(libc::SIGTERM, h);
    }
    let bg = core.clone();
    std::thread::spawn(move || loop { // background committer: a crash loses at most ~5 s of un-fsynced writes
        std::thread::sleep(Duration::from_secs(1));
        let mut c = bg.lock().unwrap_or_else(|e| e.into_inner());
        if c.is_dirty() && c.since_commit() >= Duration::from_secs(COMMIT_SECS.load(std::sync::atomic::Ordering::Relaxed)) && c.commit().is_err() { slog!("sfs: background commit failed"); }
        c.discard_tick(); // TRIM freed space in the background
        c.wib_tick();
    });
    let wk = core.clone();
    // SFS_BG_SLEEP_MS slows the background work down (used by the test suite to catch a rebuild or scrub half way)
    let pace: u64 = std::env::var("SFS_BG_SLEEP_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(2);
    std::thread::spawn(move || loop { // online scrub, online rebuild, hot spares: small slices so the filesystem stays responsive
        let busy = wk.lock().unwrap_or_else(|e| e.into_inner()).bg_work();
        std::thread::sleep(Duration::from_millis(if busy { pace } else { 250 }));
    });
    let sock = ctl::serve(core.clone(), uuid, mp.to_string());
    if smart_secs > 0 {
        let sm = core.clone();
        std::thread::spawn(move || smart::run(move || sm.lock().unwrap_or_else(|e| e.into_inner()).dev.vol.paths.clone(), Duration::from_secs(smart_secs)));
    }
    let mp_owned = mp.to_string();
    std::thread::spawn(move || { // SIGINT/SIGTERM: unmount so mount2() returns and the clean shutdown runs
        while !STOP.load(Ordering::SeqCst) { std::thread::sleep(Duration::from_millis(200)); }
        for tool in ["fusermount3", "fusermount"] {
            if std::process::Command::new(tool).arg("-u").arg(&mp_owned).status().map(|s| s.success()).unwrap_or(false) { return; }
        }
        slog!("sfs: could not unmount {mp_owned} (busy?); retry `fusermount3 -u {mp_owned}`");
    });
    let mut opts = vec![MountOption::FSName(fsname.into()), MountOption::Subtype("sfs".into()),
                        MountOption::DefaultPermissions, MountOption::NoAtime];
    if allow_other { opts.push(MountOption::AllowOther); }
    opts.extend_from_slice(extra);
    slog!("sfs: mounted {fsname} at {mp}");
    let r = fuser::mount2(fuse_fs::Fs { core }, mp, &opts);
    if let Some(s) = &sock { let _ = std::fs::remove_file(s); }
    if let Err(e) = r { slog!("sfs: mount failed: {e}"); std::process::exit(1); }
    std::process::exit(0);
}

fn main() {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL); } // die quietly when piped into `head`/`grep -q`
    let args: Vec<String> = std::env::args().collect();
    let prog = std::path::Path::new(&args[0]).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    match prog.as_str() {
        "mkfs.sfs" => return cmd_mkfs(&args[1..]),
        "mount.sfs" => return cmd_mount(&args[1..], true),
        "fsck.sfs" => return cmd_scrub(&args[1..], true),
        _ => {}
    }
    match args.get(1).map(|s| s.as_str()) {
        Some("mkfs") => cmd_mkfs(&args[2..]),
        Some("mount") => cmd_mount(&args[2..], false),
        Some("scrub") | Some("fsck") => cmd_scrub(&args[2..], false),
        Some("status") | Some("raid-status") => cmd_status(&args[2..]),
        Some("trim") => cmd_trim(&args[2..]),
        Some("label") => cmd_label(&args[2..]),
        Some("list") | Some("ls") => cmd_list(&args[2..]),
        Some("rebuild") => cmd_rebuild(&args[2..]),
        Some("spare") => cmd_spare(&args[2..]),
        Some("bitmap") => cmd_bitmap(&args[2..]),
        Some("fail") => cmd_fail(&args[2..]),
        Some("smart") => cmd_smart(&args[2..]),
        Some("grow") => cmd_grow(&args[2..]),
        Some("snapshot") | Some("snap") => cmd_snapshot(&args[2..]),
        Some("reshape") | Some("add") => cmd_reshape(&args[2..]),
        Some("passwd") => cmd_passwd(&args[2..]),
        _ => {
            eprintln!("SFS (Samson File System)\nusage: sfs <command> ...\n  mkfs     format devices/images (RAID 0/1/5, AES-256 encryption)   [also: mkfs.sfs]\n  mount    mount a volume                                           [also: mount -t sfs]\n  scrub    verify/repair                                            [also: fsck.sfs]\n  list     show every SFS volume on this machine (names, members)\n  label    show or change a volume's name\n  status   show RAID/encryption/TRIM state   (everywhere you give devices you can give the volume NAME)\n  trim     TRIM the free space of an unmounted volume                [mounted: fstrim]\n  rebuild  replace a failed RAID member (online when the volume is mounted)\n  spare    hot spares for a mounted volume (add/remove/list)\n  fail     take a member of a mounted volume out of service\n  smart    SMART health of a mounted volume's disks\n  snapshot create/delete/list read-only snapshots of the whole filesystem\n  grow     use the room of enlarged members (unmounted)\n  reshape  add disks to a volume (RAID 1 mirror, or RAID 0/5/6 wider)\n  passwd   change the encryption passphrase / key file");
            std::process::exit(2);
        }
    }
}
