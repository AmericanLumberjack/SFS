//! FUSE front-end: translates kernel requests into engine calls.

use crate::engine::{Core, Inode, T_BLK, T_CHR, T_DIR, T_FIFO, T_LNK, T_SOCK};
use fuser::{FileAttr, FileType, Filesystem, KernelConfig, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
            ReplyEntry, ReplyIoctl, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TTL: Duration = Duration::from_secs(1);

pub struct Fs { pub core: Arc<Mutex<Core>> }

impl Fs {
    fn c(&self) -> MutexGuard<'_, Core> { self.core.lock().unwrap_or_else(|e| e.into_inner()) }
}

// capability bits from the FUSE protocol (fuse_kernel.h)
const FUSE_DONT_MASK: u32 = 1 << 6;   // we apply the umask ourselves (needed for default-ACL inheritance)
const FUSE_POSIX_ACL: u32 = 1 << 20;  // kernel enforces POSIX ACLs stored in system.posix_acl_* xattrs

fn ftype(k: u8) -> FileType {
    match k {
        T_DIR => FileType::Directory, T_LNK => FileType::Symlink, T_FIFO => FileType::NamedPipe,
        T_CHR => FileType::CharDevice, T_BLK => FileType::BlockDevice, T_SOCK => FileType::Socket,
        _ => FileType::RegularFile,
    }
}

fn attr(ino: u64, i: &Inode) -> FileAttr {
    let t = |n: u64| UNIX_EPOCH + Duration::from_nanos(n);
    FileAttr {
        ino, size: i.size, blocks: i.blocks * 8, atime: t(i.atime), mtime: t(i.mtime), ctime: t(i.ctime),
        crtime: t(if i.crtime != 0 { i.crtime } else { i.ctime }), kind: ftype(crate::engine::kind_of(i.mode)),
        perm: (i.mode & 0o7777) as u16, nlink: i.nlink, uid: i.uid, gid: i.gid, rdev: i.rdev, blksize: 4096, flags: 0,
    }
}

fn nanos(t: TimeOrNow) -> u64 {
    let st = match t { TimeOrNow::SpecificTime(s) => s, TimeOrNow::Now => SystemTime::now() };
    st.duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

impl Filesystem for Fs {
    fn lookup(&mut self, _r: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        match self.c().lookup(parent, name.as_bytes()) {
            Ok((ino, i)) => reply.entry(&TTL, &attr(ino, &i), 0),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&mut self, _r: &Request<'_>, ino: u64, reply: ReplyAttr) {
        match self.c().inode(ino) { Ok(i) => reply.attr(&TTL, &attr(ino, &i)), Err(e) => reply.error(e) }
    }

    fn setattr(&mut self, _r: &Request<'_>, ino: u64, mode: Option<u32>, uid: Option<u32>, gid: Option<u32>,
               size: Option<u64>, atime: Option<TimeOrNow>, mtime: Option<TimeOrNow>, _ctime: Option<SystemTime>,
               _fh: Option<u64>, _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>,
               _bkuptime: Option<SystemTime>, _flags: Option<u32>, reply: ReplyAttr) {
        let mut c = self.c();
        let r = c.setattr(ino, mode, uid, gid, size, atime.map(nanos), mtime.map(nanos));
        c.tick();
        match r { Ok(i) => reply.attr(&TTL, &attr(ino, &i)), Err(e) => reply.error(e) }
    }

    fn mkdir(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, umask: u32, reply: ReplyEntry) {
        let mut c = self.c();
        let r = c.mknode(parent, name.as_bytes(), 0o040000 | (mode & 0o7777), req.uid(), req.gid(), None, 0, umask);
        c.tick();
        match r { Ok((ino, i)) => reply.entry(&TTL, &attr(ino, &i), 0), Err(e) => reply.error(e) }
    }

    fn create(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, umask: u32, _flags: i32, reply: ReplyCreate) {
        let mut c = self.c();
        let r = c.mknode(parent, name.as_bytes(), 0o100000 | (mode & 0o7777), req.uid(), req.gid(), None, 0, umask);
        if let Ok((ino, _)) = &r { c.opened(*ino); }
        c.tick();
        match r { Ok((ino, i)) => reply.created(&TTL, &attr(ino, &i), 0, 0, 0), Err(e) => reply.error(e) }
    }

    fn init(&mut self, _r: &Request<'_>, cfg: &mut KernelConfig) -> Result<(), libc::c_int> {
        for cap in [FUSE_POSIX_ACL, FUSE_DONT_MASK] {
            if cfg.add_capabilities(cap).is_err() { slog!("sfs: kernel lacks FUSE capability {cap:#x}; ACL/umask handling may be limited"); }
        }
        Ok(())
    }

    fn mknod(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, umask: u32, rdev: u32, reply: ReplyEntry) {
        let t = mode & 0o170000;
        let t = if t == 0 { 0o100000 } else { t };
        if ![0o100000u32, 0o010000, 0o020000, 0o060000, 0o140000].contains(&t) { return reply.error(libc::EINVAL); }
        let mut c = self.c();
        let r = c.mknode(parent, name.as_bytes(), t | (mode & 0o7777), req.uid(), req.gid(), None, rdev, umask);
        c.tick();
        match r { Ok((ino, i)) => reply.entry(&TTL, &attr(ino, &i), 0), Err(e) => reply.error(e) }
    }

    fn getxattr(&mut self, _r: &Request<'_>, ino: u64, name: &OsStr, size: u32, reply: ReplyXattr) {
        match self.c().getxattr(ino, name.as_bytes()) {
            Ok(v) => if size == 0 { reply.size(v.len() as u32) } else if v.len() > size as usize { reply.error(libc::ERANGE) } else { reply.data(&v) },
            Err(e) => reply.error(e),
        }
    }
    fn setxattr(&mut self, _r: &Request<'_>, ino: u64, name: &OsStr, value: &[u8], flags: i32, _pos: u32, reply: ReplyEmpty) {
        let mut c = self.c();
        let r = c.setxattr(ino, name.as_bytes(), value, flags);
        c.tick();
        match r { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }
    fn listxattr(&mut self, _r: &Request<'_>, ino: u64, size: u32, reply: ReplyXattr) {
        match self.c().listxattr(ino) {
            Ok(v) => if size == 0 { reply.size(v.len() as u32) } else if v.len() > size as usize { reply.error(libc::ERANGE) } else { reply.data(&v) },
            Err(e) => reply.error(e),
        }
    }
    fn removexattr(&mut self, _r: &Request<'_>, ino: u64, name: &OsStr, reply: ReplyEmpty) {
        let mut c = self.c();
        let r = c.removexattr(ino, name.as_bytes());
        c.tick();
        match r { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }

    fn copy_file_range(&mut self, _r: &Request<'_>, ino_in: u64, _fh_in: u64, off_in: i64, ino_out: u64, _fh_out: u64,
                       off_out: i64, len: u64, _flags: u32, reply: ReplyWrite) {
        if off_in < 0 || off_out < 0 { return reply.error(libc::EINVAL); }
        let mut c = self.c();
        let r = c.copy_range(ino_in, off_in as u64, ino_out, off_out as u64, len.min(0x7fff_f000));
        c.tick();
        match r { Ok(n) => reply.written(n as u32), Err(e) => reply.error(e) }
    }

    /// `fstrim /mountpoint` (FITRIM). Runs in a helper thread in slices, so the filesystem stays responsive
    /// while a large free area is discarded; the ioctl is answered when the trim is complete.
    fn ioctl(&mut self, req: &Request<'_>, _ino: u64, _fh: u64, _flags: u32, cmd: u32, in_data: &[u8], _out: u32, reply: ReplyIoctl) {
        const FITRIM: u32 = 0xC018_5879; // _IOWR('X', 121, struct fstrim_range { u64 start, len, minlen })
        if cmd != FITRIM { return reply.error(libc::ENOTTY); }
        if req.uid() != 0 { return reply.error(libc::EPERM); } // the kernel checks CAP_SYS_ADMIN for real filesystems
        if in_data.len() < 24 { return reply.error(libc::EINVAL); }
        let rd = |o: usize| u64::from_le_bytes(in_data[o..o + 8].try_into().unwrap());
        let (start, len, minlen) = (rd(0), rd(8), rd(16));
        let (data_start, total) = {
            let c = self.c();
            if !c.discard_possible() { return reply.error(libc::EOPNOTSUPP); }
            (c.data_start(), c.total_blocks())
        };
        let first = start.div_ceil(4096).max(data_start);
        let last = match start.checked_add(len) { Some(e) => (e / 4096).min(total - 1), None => total - 1 };
        let minblk = minlen.div_ceil(4096);
        let core = self.core.clone();
        std::thread::spawn(move || {
            let (mut cursor, mut blocks) = (first, 0u64);
            while cursor < last {
                { // one slice (<= 256 MiB) per lock hold
                    let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
                    blocks += c.trim_chunk(&mut cursor, last, minblk, 1 << 16);
                }
                std::thread::sleep(Duration::from_millis(1)); // let queued filesystem requests in between slices
            }
            let still_ok = core.lock().unwrap_or_else(|e| e.into_inner()).discard_possible();
            if blocks == 0 && !still_ok { return reply.error(libc::EOPNOTSUPP); }
            let mut out = Vec::with_capacity(24);
            for v in [start, blocks * 4096, minlen] { out.extend_from_slice(&v.to_le_bytes()); }
            reply.ioctl(0, &out);
        });
    }

    fn symlink(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, target: &Path, reply: ReplyEntry) {
        let mut c = self.c();
        let r = c.mknode(parent, name.as_bytes(), 0o120777, req.uid(), req.gid(), Some(target.as_os_str().as_bytes()), 0, 0);
        c.tick();
        match r { Ok((ino, i)) => reply.entry(&TTL, &attr(ino, &i), 0), Err(e) => reply.error(e) }
    }

    fn readlink(&mut self, _r: &Request<'_>, ino: u64, reply: ReplyData) {
        match self.c().readlink(ino) { Ok(t) => reply.data(&t), Err(e) => reply.error(e) }
    }

    fn link(&mut self, _r: &Request<'_>, ino: u64, np: u64, nname: &OsStr, reply: ReplyEntry) {
        let mut c = self.c();
        let r = c.link(ino, np, nname.as_bytes());
        c.tick();
        match r { Ok(i) => reply.entry(&TTL, &attr(ino, &i), 0), Err(e) => reply.error(e) }
    }

    fn unlink(&mut self, _r: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let mut c = self.c();
        let r = c.unlink(parent, name.as_bytes());
        c.tick();
        match r { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }

    fn rmdir(&mut self, _r: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let mut c = self.c();
        let r = c.rmdir(parent, name.as_bytes());
        c.tick();
        match r { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }

    fn rename(&mut self, _r: &Request<'_>, p: u64, name: &OsStr, np: u64, nname: &OsStr, flags: u32, reply: ReplyEmpty) {
        let mut c = self.c();
        let r = match flags {
            0 => c.rename(p, name.as_bytes(), np, nname.as_bytes(), false),
            1 => c.rename(p, name.as_bytes(), np, nname.as_bytes(), true),   // RENAME_NOREPLACE
            2 => c.exchange(p, name.as_bytes(), np, nname.as_bytes()),       // RENAME_EXCHANGE
            _ => Err(libc::EINVAL),                                          // RENAME_WHITEOUT etc.
        };
        c.tick();
        match r { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }

    fn open(&mut self, _r: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        let mut c = self.c();
        match c.inode(ino) { Ok(_) => { c.opened(ino); reply.opened(0, 0) } Err(e) => reply.error(e) }
    }

    fn release(&mut self, _r: &Request<'_>, ino: u64, _fh: u64, _fl: i32, _lo: Option<u64>, _flush: bool, reply: ReplyEmpty) {
        let mut c = self.c();
        c.released(ino);
        c.tick();
        reply.ok();
    }

    fn read(&mut self, _r: &Request<'_>, ino: u64, _fh: u64, off: i64, size: u32, _fl: i32, _lo: Option<u64>, reply: ReplyData) {
        match self.c().read(ino, off.max(0) as u64, size as usize) { Ok(d) => reply.data(&d), Err(e) => reply.error(e) }
    }

    fn write(&mut self, _r: &Request<'_>, ino: u64, _fh: u64, off: i64, data: &[u8], _wf: u32, _fl: i32, _lo: Option<u64>, reply: ReplyWrite) {
        let mut c = self.c();
        let r = c.write(ino, off.max(0) as u64, data, true, false);
        c.tick();
        match r { Ok(n) => reply.written(n as u32), Err(e) => reply.error(e) }
    }

    fn fsync(&mut self, _r: &Request<'_>, _ino: u64, _fh: u64, _ds: bool, reply: ReplyEmpty) {
        match self.c().commit() { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }
    fn fsyncdir(&mut self, _r: &Request<'_>, _ino: u64, _fh: u64, _ds: bool, reply: ReplyEmpty) {
        match self.c().commit() { Ok(()) => reply.ok(), Err(e) => reply.error(e) }
    }

    fn readdir(&mut self, _r: &Request<'_>, ino: u64, _fh: u64, offset: i64, mut reply: ReplyDirectory) {
        match self.c().readdir(ino) {
            Ok(list) => {
                for (k, (i, kind, name)) in list.into_iter().enumerate().skip(offset as usize) {
                    if reply.add(i, (k + 1) as i64, ftype(kind), OsStr::from_bytes(&name)) { break; }
                }
                reply.ok();
            }
            Err(e) => reply.error(e),
        }
    }

    fn statfs(&mut self, _r: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let s = self.c().statfs();
        reply.statfs(s.blocks, s.free, s.avail, s.files, s.ffree, 4096, 255, 4096);
    }

    fn destroy(&mut self) {
        if self.c().shutdown().is_err() { eprintln!("sfs: final commit failed"); }
    }
}
