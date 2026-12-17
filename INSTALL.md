# Installing SFS (Samson File System) — Ubuntu/Debian and Fedora

SFS is a single Rust program that runs in user space through FUSE. There is no kernel module and no `libfuse`
development package to install. You need three things: **Rust ≥ 1.75**, **the FUSE 3 userland (`fusermount3`)**
and **a kernel with FUSE (≥ 5.4)**. Everything below is done as a normal user except where `sudo` is shown.

> **What was tested.** All steps for **Ubuntu 24.04 (x86-64, kernel 6.18)** were executed from a clean extraction of
> the tarball, and the full test suite (403 checks) passes there. **Fedora** and **ARM** were *not* run — the Fedora
> steps use standard Fedora package names, and the ARM section is based on a review of the code. Run
> `sudo ./run_all_tests.sh` on your own machine as the acceptance test; it exercises every feature.

> **Upgrading from 0.4.x:** drop-in, no reformat. Existing (SHA3-256) volumes open unchanged; only *new* volumes default to BLAKE3
> (`mkfs.sfs --hash sha3-256` keeps the old choice). A BLAKE3 volume cannot be opened by 0.4.x.

> **Upgrading from 0.3.x: read this first.** 0.4.0 changes the on-disk format (SHA3-256 checksums, bigger inodes and
> pointers). It cannot open volumes made by 0.3.x, and it says so. To move: keep the old `sfs` binary (rename it
> `sfs-old`), mount the old volume with it, copy the data to somewhere else (`rsync -aHAX`), unmount, then create the new
> volume with 0.4.0 (`mkfs.sfs -L name ...`) and copy the data back. Installing 0.4.0 over a running 0.3.x mount is safe
> (the old process keeps its binary), but unmount before you try to use the new one on that volume.

## 0. Get the files

You need this directory (it is also supplied as `sfs-1.0.1.tar.gz`):

```
sfs/
  Cargo.toml  Cargo.lock           build definition (the lock file pins dependency versions: keep it)
  src/main.rs engine.rs volume.rs crypt.rs fuse_fs.rs logger.rs
  install.sh                        installs sfs + mkfs.sfs / mount.sfs / fsck.sfs
  check_prereqs.sh                  tells you what is missing on this machine
  run_all_tests.sh                  runs all test suites
  test.sh crash_test.sh raid_test.sh raid5_init_test.sh crypt_test.sh cli_test.sh posix_test.sh bigfile_test.sh scale_test.sh discard_test.sh enospc_test.sh
  README.md  INSTALL.md
```
```bash
tar xzf sfs-1.0.1.tar.gz && cd sfs
./check_prereqs.sh        # tells you exactly which packages are missing (Ubuntu/Debian, Fedora/RHEL, Arch hints)
```

## 1a. Ubuntu / Debian (22.04, 24.04, Debian 12, Raspberry Pi OS, …)

```bash
sudo apt update
sudo apt install -y build-essential fuse3 curl           # compiler/linker, fusermount3, curl for rustup
```
**Rust.** Ubuntu 24.04's own packages work (`sudo apt install -y rustc cargo` gives 1.75, which is enough — this is what
was tested). On anything older, or if `./check_prereqs.sh` says Rust is too old, use rustup instead:
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
```
**Build and install**
```bash
cargo build --release --locked        # ~30 s; produces target/release/sfs
sudo ./install.sh                     # -> /usr/local/sbin/{sfs,mkfs.sfs,mount.sfs,fsck.sfs}  (+ /sbin/mount.sfs for mount -t sfs)
```
(`--locked` makes cargo use the pinned versions in `Cargo.lock`. This matters on Ubuntu 24.04: its Rust 1.75 cannot
build the newest releases of one transitive dependency, and the lock file already pins a compatible one.)

**Optional: the test tools**
```bash
sudo apt install -y acl attr util-linux python3 e2fsprogs xxd procps
sudo ./run_all_tests.sh quick         # ~3 min;  sudo ./run_all_tests.sh   runs everything (~10-15 min)
```

## 1b. Fedora (40, 41, 42, …; also RHEL/Rocky/Alma with EPEL's rust, or rustup)

```bash
sudo dnf install -y gcc rust cargo fuse3 curl
```
Fedora's `rust` package is recent, so rustup is normally unnecessary (if `./check_prereqs.sh` complains, use the rustup
commands from the Ubuntu section). Then:
```bash
cargo build --release --locked
sudo ./install.sh
```
**Optional: the test tools**
```bash
sudo dnf install -y acl attr util-linux python3 e2fsprogs vim-common procps-ng    # vim-common provides xxd
sudo ./run_all_tests.sh quick
```
**Fedora specifics**
* **SELinux** (enforcing by default): nothing special is needed for root mounting a device or an image you own. The
  daemon runs unconfined from `/usr/local/sbin`. If something is blocked, `sudo ausearch -m avc -ts recent` shows the
  denial; do not disable SELinux, add a targeted policy instead.
* **Several users on one mount** needs `-o allow_other`; for non-root mounters, add `user_allow_other` to `/etc/fuse.conf`.
* **Atomic desktops (Silverblue/Kinoite/CoreOS):** `/sbin` is read-only, so `install.sh` cannot add `/sbin/mount.sfs`; use
  `sfs mount …` instead of `mount -t sfs …`.

## 2. Check that it works (both distros)

```bash
sfs                                   # prints the command list
truncate -s 1G /tmp/test.img          # or let mkfs create it:  mkfs.sfs -s 1G /tmp/test.img
mkfs.sfs -s 1G /tmp/test.img
sudo mkdir -p /mnt/sfs
sudo sfs mount -d /tmp/test.img /mnt/sfs      # -d = run in the background
echo hello | sudo tee /mnt/sfs/hello.txt
df -h /mnt/sfs
sudo umount /mnt/sfs                  # (or: sudo fusermount3 -u /mnt/sfs)
sudo sfs scrub /tmp/test.img          # "scrub: filesystem is clean"
```
As a normal user you can mount an image you own without sudo (`sfs mount -d ~/test.img ~/mnt`); block devices,
`mount -t sfs`, loop devices and the test suite need root.

## 3. Everyday use

| Goal | Command |
|---|---|
| Format a whole drive (asks before destroying anything) | `sudo mkfs.sfs /dev/sdX` |
| Mirror / RAID 5 / stripe | `sudo mkfs.sfs -r 1 /dev/sdb /dev/sdc` · `-r 5 /dev/sd[bcd]` · `-r 0 …` |
| RAID 5 on used disks | instant by default (no parity scan); `--init-parity` forces the full scan (see README) |
| Encrypted (AES-256-XTS) | `sudo mkfs.sfs -e /dev/sdX` (asks for a passphrase) or `--keyfile /root/sfs.key` |
| Mount | `sudo mount -t sfs /dev/sdX /mnt` or `sudo sfs mount /dev/sdX /mnt` |
| Mount RAID (list every member) | `sudo sfs mount /dev/sdb /dev/sdc /dev/sdd /mnt` |
| Read-only / multi-user / device nodes | `-o ro` · `-o allow_other` · `-o dev` |
| Check / repair | `sudo sfs scrub /dev/sdX` · `--deep` · `--repair` (also `fsck.sfs`) |
| RAID health / replace a failed member | `sfs status /dev/sdb /dev/sdc` · `sudo sfs rebuild /dev/sdnew /dev/sdb /dev/sdc` |
| Change passphrase / key file | `sudo sfs passwd /dev/sdX` |

Create a key file with `head -c 64 /dev/urandom > /root/sfs.key; chmod 600 /root/sfs.key` (back it up: without it an
encrypted volume is unrecoverable).

**Mount at boot (`/etc/fstab`)** — `mount.sfs` starts the daemon in the background, so a normal fstab line works. Use a
key file (a boot cannot ask for a passphrase) and list RAID members with `device=`:
```
/dev/sdb  /data  sfs  defaults,nofail,keyfile=/root/sfs.key,device=/dev/sdc  0 0
```
(Manual `mount -t sfs` was tested; boot-time mounting through systemd was not. Mount by `/dev/disk/by-id/…` paths if
device names can change between boots.) Always `umount` before powering off: an unclean shutdown is safe (journal replay)
but RAID 5 then re-synchronises parity at the next mount.

## 4. Uninstall
```bash
sudo rm -f /usr/local/sbin/{sfs,mkfs.sfs,mount.sfs,fsck.sfs} /sbin/mount.sfs
```

## 5. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `fusermount3: fuse device not found` / `/dev/fuse` missing | `sudo modprobe fuse` (and `echo fuse | sudo tee /etc/modules-load.d/fuse.conf`). Custom kernels need `CONFIG_FUSE_FS`. |
| `Transport endpoint is not connected` | the daemon died or was killed: `sudo fusermount3 -uz /mnt/sfs`, then mount again (the journal recovers the volume). |
| `mount: unknown filesystem type 'sfs'` | `/sbin/mount.sfs` is missing: re-run `sudo ./install.sh`, or use `sfs mount`. |
| other users get "Permission denied" | add `-o allow_other` (non-root mounters also need `user_allow_other` in `/etc/fuse.conf`). |
| device nodes created but "Permission denied" when opened | mount with `-o dev` (FUSE mounts are `nodev` by default). |
| `refusing to overwrite existing data non-interactively` | mkfs found a filesystem/partition table on the target; check the device, then add `-f`. |
| `volume is DEGRADED … mount with --degraded` | a RAID member is missing; `sfs status …`, then `--degraded` or `sfs rebuild`. |
| `wrong passphrase or key file` | self-explanatory; the key is never stored in plain text. |
| `cannot open volume … write-protected` | read-only device: mount with `-o ro`. |
| build fails on Ubuntu with "feature `edition2024` is required" | you ran `cargo build` without `--locked`, or deleted `Cargo.lock`; restore it and use `--locked`. |

## 6. ARM (aarch64, 32-bit ARM) — is there anything that prevents it?

**Nothing in the code or the dependencies is specific to x86, so there is no known blocker. It has not been run on ARM
here** (this environment is x86-64 only), so treat the points below as a code review plus the acceptance test to run.

* **No architecture-specific code.** No inline assembly, no `std::arch`, no `cfg(target_arch)`, no unsafe memory casts.
* **On-disk format is endian-independent.** Every integer is written explicitly little-endian and read with
  `from_le_bytes` (no struct dumps), so an image made on x86-64 mounts on ARM and vice versa — you can verify this
  yourself: `mkfs.sfs -s 256M x.img`, populate it on one machine, copy it to the other, `sfs scrub x.img`.
* **C types.** `char` is *signed* on x86 and *unsigned* on ARM; the only C-string calls (`syslog`, `open`, `chdir`) cast
  through `libc::c_char`, which is correct on both. Terminal/syscall structures come from the `libc` crate per-architecture.
* **Page size.** Some aarch64 kernels use 16 K or 64 K pages (RHEL/Rocky aarch64, Asahi). SFS uses a fixed 4 KiB block and
  ordinary `pread`/`pwrite`, with no `mmap` or `O_DIRECT`, so it does not depend on the page size.
* **Crypto speed.** The `aes` crate always has a portable software implementation, so encryption is correct everywhere.
  With a recent Rust it uses the ARMv8 Crypto Extensions where the CPU has them (all modern Cortex-A55+/Apple/Graviton
  parts); on a CPU without them, or with an old toolchain, expect AES-XTS to be several times slower. If throughput on an
  encrypted volume looks low on ARM, build with a current Rust from rustup.
* **Checksum speed.** New volumes use BLAKE3 (SIMD, several GB/s per core on x86-64 and ARM NEON) and hash on all cores. SHA3-256
  (`mkfs.sfs --hash sha3-256`) is software Keccak, roughly 300 MB/s per core, and slower still on ARM cores without the SHA3
  extension; SHA-256 uses the CPU's SHA instructions where present.
* **32-bit ARM (armv7).** Should work, but sizes are held in `usize`: the in-RAM allocation bitmaps must fit in the 4 GiB
  address space, which limits volumes to the tens of TiB (you will not hit this on typical Pi-class hardware).
* **Kernel.** Needs FUSE: stock Raspberry Pi OS, Ubuntu/Fedora/Debian arm64 and most distro kernels already have it. On a
  custom or vendor kernel check `CONFIG_FUSE_FS` (`zcat /proc/config.gz | grep FUSE_FS`, or `modprobe fuse`).
* **Cross-compiling instead of building on the device:** `rustup target add aarch64-unknown-linux-gnu`, install
  `gcc-aarch64-linux-gnu`, set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc`, then
  `cargo build --release --locked --target aarch64-unknown-linux-gnu`. Building natively on the ARM machine is simpler.
* **Acceptance test on the ARM machine:** `sudo ./run_all_tests.sh` — all suites are architecture-neutral (they use
  portable syscalls through glibc), so a full pass is a real confirmation.
