# SFS — the Samson File System

# AI Disclaimer
99% of this project has been written by Claude

# SFS

A journaled, checksummed, copy-on-write-data filesystem in Rust with built-in
**RAID 0 / 1 / 5** and **AES-256 encryption**. It runs in user space through FUSE, so it
works on any Linux kernel with FUSE (virtually all) — no kernel module, no `libfuse-dev`.
Backing store: image files or raw block devices (whole drives).

**Full install steps for Ubuntu/Debian and Fedora (and ARM notes): see [INSTALL.md](INSTALL.md).** In short:
```bash
./check_prereqs.sh                             # what's missing on this machine
cargo build --release --locked && sudo ./install.sh   # installs sfs, mkfs.sfs, mount.sfs, fsck.sfs
```

## Quick start

```bash
mkfs.sfs /dev/sdb                          # format the ENTIRE drive (asks before destroying data)
mount -t sfs /dev/sdb /mnt                 # or: sfs mount /dev/sdb /mnt
umount /mnt

mkfs.sfs -r 1 /dev/sdb /dev/sdc            # RAID 1 mirror
mkfs.sfs -r 5 /dev/sd[bcd]                 # RAID 5
mkfs.sfs -r 0 --chunk 128 /dev/sdb /dev/sdc   # RAID 0, 128 KiB stripe unit
mkfs.sfs -e /dev/sdb                       # AES-256 encrypted (prompts for a passphrase)
mkfs.sfs -r 5 -e --keyfile /root/key /dev/sd[bcd]   # RAID 5 + encryption, key file

sfs mount /dev/sdb /dev/sdc /dev/sdd /mnt  # RAID: list every member (any order), then the mountpoint
sfs mount -o ro /dev/sdb /mnt              # read-only: never writes to the device (works on write-protected media)
sfs mount -o allow_other,dev /dev/sdb /mnt # let other users in (needed for per-user ACL enforcement); honour device nodes
mount -t sfs /dev/sdb /mnt -o device=/dev/sdc,device=/dev/sdd,keyfile=/root/key   # same, via mount(8)/fstab
sfs status /dev/sdb /dev/sdc               # members, health, generation, clean/unclean, encryption
sfs scrub [--repair|--deep] /dev/sdb ...   # verify every checksum; heal from redundancy; fsck.sfs works too
sfs rebuild /dev/sde /dev/sdb /dev/sdc     # replace a failed member of RAID 1/5 with /dev/sde
sfs passwd /dev/sdb                        # change passphrase/key file (no re-encryption needed)
sfs list                                   # all volumes on this machine; use a volume's NAME anywhere a device list is accepted
fstrim -v /mnt                             # TRIM free space on a mounted volume (root; SSD / thin-provisioned / sparse image)
sfs trim /dev/sdb                          # the same for an UNmounted volume
sfs mount -o nodiscard /dev/sdb /mnt       # turn the automatic background discard off (it is on for SSDs by default)
```
Image files work everywhere a device does: `mkfs.sfs -s 512M disk.img`.
`mkfs.sfs` options: `-r 0|1|5`, `--chunk KiB`, `-e/--encrypt`, `--keyfile F`, `--passphrase-stdin`,
`-s SIZE` (image files), `-L NAME` (volume name), `-f` (skip the confirmation), `--discard` / `--no-discard` (see TRIM below).

### Whole-drive formatting and safety
`mkfs.sfs /dev/sdX` uses the whole device (no partition table needed), zeroes the first and last
MiB to remove stale signatures, and initialises everything on top. Before touching anything it:
refuses if the device or any of its partitions is mounted (even with `-f`); detects existing
partition tables / ext4 / XFS / btrfs / NTFS / LUKS / swap / F2FS / SFS and requires you to type
`yes` (or pass `-f`; non-interactive use without `-f` refuses); rejects duplicated devices,
too few members for the level, and devices under 16 MiB.

## TRIM / discard (SSDs, NVMe, thin provisioning, sparse images)
SFS tells the device which blocks are free, so SSDs keep their write performance and wear levelling, and thin-provisioned
or sparse storage hands the space back.

* **`mkfs`** discards the whole device first (like `mkfs.ext4`); skip it with `--no-discard`.
* **While mounted**, blocks freed by deleting, truncating or overwriting are discarded in the background a couple of
  seconds *after* the transaction that freed them is on disk. It is on by default for block devices that report TRIM
  support, off for image files (turn on with `-o discard`), and always off with `-o nodiscard`.
* **`fstrim /mnt`** works as on any filesystem (root only). `sfs trim DEV...` does the same for an unmounted volume.
* **Safety.** A block is discarded only if it is free in the committed state *and* still free in the live bitmap at the
  moment of discarding; blocks shared by reflinks are never discarded while any file references them. The discard
  stress test (random create/clone/delete under `kill -9`) verifies that live files stay byte-exact.
* **RAID.** RAID 0 and 1 are discarded member by member. **RAID 5 never discards** (the same choice as Linux md): a
  discarded data block would change what parity covers. `sfs status` shows whether discard is active.
* Encrypted volumes: discard still reaches the device, so *which blocks are free* is visible there, the same trade-off
  as dm-crypt with `discard`.
* For heavy `fsync` workloads on SSDs, leaving 10-20 % of the drive unpartitioned (over-provisioning) helps more than
  anything the filesystem can do.

## POSIX features
* **Special files** — `mknod`/`mkfifo`: FIFOs, UNIX sockets, character and block device nodes (device numbers
  preserved). Like any FUSE mount they are `nodev` unless you mount with `-o dev` (and `-o suid` for setuid).
* **Extended attributes** — `user.*`, `trusted.*`, `security.*`, `system.*`; values ≤ 64 KiB, ≤ 256 KiB per file;
  `XATTR_CREATE`/`XATTR_REPLACE` semantics. They are stored as hidden inodes, so they are checksummed,
  healed from RAID, encrypted and scrubbed like file data.
* **POSIX ACLs** — access and default ACLs via `setfacl`/`getfacl`, enforced by the kernel (mount with `-o allow_other`
  if other users should be checked). SFS keeps mode bits and ACL mask consistent, inherits default ACLs on
  create/mkdir/mknod (ignoring the umask exactly when POSIX says to), validates ACLs, and collapses ACLs that
  are equivalent to plain mode bits.
* **`renameat2`** — `RENAME_EXCHANGE` (atomic swap of files and/or directories, including across parents, with `..`
  and link counts fixed up and cycle checks) and `RENAME_NOREPLACE`.
* **Reflinks** — `copy_file_range()` (and therefore plain `cp`, `cp --reflink=auto`) shares whole blocks between
  files copy-on-write: a 20 MiB copy costs ~20 blocks of metadata. A persistent, journaled refcount table keeps
  shared blocks alive until the last reference goes; `scrub` verifies it against the block tree. Unaligned
  head/tail bytes are copied normally.
* **Read-only mounts** — `-o ro` opens the devices read-only. If a crashed volume has a committed transaction in its
  journal, it is replayed *in memory* so the mounted view is consistent without writing a byte.

## Large files
Files can reach **≈ 4.1 PiB** (9 direct + 6 levels of indirect blocks, 102 pointers per block; sparse files only cost what they store).
Freeing a huge file is done in **bounded, individually consistent transactions** (at most ~16 GiB of blocks or 400
bitmap blocks each, highest blocks first), so a multi-TiB delete or truncate never overflows the journal and a
crash mid-way leaves a valid, shorter file (or a shrinking orphan that `scrub --repair` reclaims). While this runs
the filesystem is busy (the daemon is single-threaded); deleting 16 TiB takes on the order of a thousand commits.
Practical ceilings are now elsewhere: the block/inode bitmaps are held in RAM (~36 MiB per TiB of volume, so
16 TiB needs ~600 MiB) and are read in full at mount.

## Scrub and mkfs at scale
* **Scrub memory is one bit per block** (~32 MiB/TiB, on top of the bitmaps) plus a small table for blocks shared by
  reflinks. A 15 TiB volume scrubs in ~1 s using ~570 MiB (an earlier design needed 1 GiB of RAM per TiB and aborted).
* **Default scrub is bitmap-guided**: it reads only inode-table blocks that contain an inode the inode bitmap marks
  in use, and compares bitmaps 64 blocks at a time. **`--deep`** reads every inode-table block and additionally finds
  valid inodes the bitmap wrongly shows as free. `--repair` (which rebuilds the bitmaps from the scan) and any
  damaged bitmap block always imply `--deep`, because a partial scan must never be the basis for a rebuild.
* **mkfs does not zero the inode table.** Formatting a used drive no longer writes ~16 GiB per TiB of zeros.
  This is safe because inode checksums are seeded with a random per-filesystem id (in the superblock): leftover bytes
  — even perfectly valid inodes of a previous SFS on the same disk — can never validate, and slots the inode bitmap
  marks free are never read. Images from earlier builds (seed 0, zeroed table) work unchanged.
* RAID 1 scrub compares mirrors only where content matters (referenced blocks, bitmaps, superblocks); unreferenced
  space and the uninitialised inode-table/journal leftovers legitimately differ on formerly used disks.



## Creating a RAID 5 array quickly
`mkfs.sfs -r 5 …` on drives that already hold data (or any garbage) **returns immediately** — it does not read the whole
array to make the parity consistent, as `mdadm` does. That is safe here because SFS recomputes a stripe position's parity
from the data actually on the disks on every write (it only relies on old parity while running degraded, and then only
for positions that were written before), and every read is checksum-verified. A position nobody has written holds
nothing to protect, and `scrub` judges parity only at positions that hold referenced blocks.

* `--init-parity` forces the classic full scan (reads every disk, rewrites inconsistent parity). Use it if you want latent
  bad sectors in unused space to surface at creation time rather than on first use.
* The same scan runs after an unclean shutdown on a volume without a write-intent bitmap (it closes the RAID 5 write hole); with a
  bitmap (the default since 0.8.0) only the marked regions are scanned. The full scan is the only slow RAID 5 operation left:
  it works in ~2 MiB batches and, when the members are real block devices, reads all of them in parallel.
* Not affected: RAID 0/1 creation never needed a scan (mirrors are compared only where content matters).

## Architecture (bottom to top)
```
 FUSE  →  engine (inodes, dirs, journal, Merkle checksum tree, COW allocator)
       →  encryption (AES-256-XTS, per block)                       [optional]
       →  volume (single | RAID0 | RAID1 | RAID5, member labels)    [self-healing hooks]
       →  files / block devices
```

**Integrity (ZFS-style).** Every block pointer is `(address, 256-bit cryptographic hash of the block it points to)` (BLAKE3 by default; SHA3-256 or SHA-256 selectable at mkfs);
inode → indirect → data form a Merkle tree, so a block is verified against its *parent*
(catches bit rot, lost and misdirected writes). Bad reads return `EIO`, never wrong data.
**Copy-on-write data** means a crash cannot tear a block.

**Journaling (XFS-style).** Metadata (inode table, bitmaps, indirect blocks) changes only through a
write-ahead log with checksummed commit records: `journal → fsync → checkpoint → fsync`. Data is
written and fsynced first (ordered mode). Torn / incomplete transactions are discarded, complete
ones replayed on mount.

**RAID is checksum-aware, so it self-heals.** When a block fails its checksum, SFS tries the other
mirror copies (RAID 1) or reconstructs from parity (RAID 5), verifies the result against the same
checksum, and **rewrites the bad copy** — silent corruption is corrected, not just detected.
RAID 5 is left-symmetric with distributed parity; full-stripe writes need no reads. Members carry
labels (UUID, level, index, geometry, generation, dirty flag) so devices can be listed in any order;
a member that missed writes (lower generation) is recognised as **stale** and never trusted.
Degraded operation (`--degraded`) works with one RAID 5 member or all-but-one RAID 1 members missing;
`sfs rebuild` reconstructs a replacement. After an unclean shutdown, RAID 5 parity is re-synchronised
automatically at the next mount.

**Encryption.** A random 512-bit master key encrypts every block (AES-256-XTS, tweak = block number),
including file names, directories, metadata and the journal. The master key is stored wrapped
(AES-256-GCM) under a key derived from your passphrase or key file with **Argon2id**; a wrong secret fails
the GCM tag. `sfs passwd` re-wraps only the key. The layout is length-preserving, so encrypted and plain
volumes have identical geometry. Encryption sits above RAID, so parity/mirrors work on ciphertext.

## Tests — 979 checks, all passing
| script | checks | covers |
|---|---|---|
| `test.sh` | 29 | POSIX behaviour, sparse files, persistence, bit-flip detection, label/superblock backup, bitmap repair |
| `crash_test.sh` | 20 | aborts at exact points inside a commit + random `kill -9` stress (files, renames, exchanges, reflink clones, xattrs, special files) |
| `raid_test.sh` | 42 | self-heal on RAID 1/5, degraded mode, stale-member detection, rebuild onto blank devices, losing each RAID 5 member in turn, parity resync after crash, RAID 0, encrypted RAID |
| `crypt_test.sh` | 24 | no plaintext/filenames in the image, wrong key/passphrase, key files, `passwd`, tamper detection, crash recovery while encrypted |
| `posix_test.sh` | 76 | special files, xattrs (limits, flags, persistence, bit-rot), ACL enforcement against another uid, default-ACL inheritance, `RENAME_EXCHANGE`, reflink sharing/COW/refcounts/heal-through-RAID, read-only mounts incl. crashed journal on a write-protected loop device, everything together on encrypted RAID 5 |
| `bigfile_test.sh` | 60 | sparse files up to the ~4 PiB limit (marks at 100 GiB … the last block), `EFBIG` boundary, truncate/delete in bounded chunks, rename-over-huge-file, 12 rounds of `kill -9` landing at random points in a chunked delete/truncate |
| `scale_test.sh` | 20 | mkfs leaves a used disk's inode table untouched, re-formatting a used SFS does not resurrect old inodes, default vs `--deep` scrub (forged valid-but-unmarked inode), RAID 1 healing with stale neighbours, previous-release images, scrub of a 12 TiB volume (seconds, <0.5 GiB) |
| `raid5_init_test.sh` | 21 | creating RAID 5 on used disks without a parity scan: degraded writes into never-written stripes, rebuilds, losing every member in turn, `kill -9` + resync, all compared byte-for-byte against a reference copy |
| `discard_test.sh` | 38 | mkfs discard, automatic background discard, `-o nodiscard`, `fstrim`, offline `sfs trim`, reflink-shared blocks never trimmed, image-file opt-in, RAID 1, RAID 5 never discards, encrypted volumes, and a safety churn test (25 files must stay byte-exact through 6 rounds of random create/clone/delete, half with `kill -9`) |
| `enospc_test.sh` | 4 | a 24 MiB volume driven to 100 % full by create/clone/overwrite/delete must scrub clean; files unlinked while open are reclaimed at unmount |
| `rootfs_test.sh` | 5 | the `rootfs` option, relative mount points |
| `hash_test.sh` | 32 | each hash algorithm (default, blake3, sha3-256, sha256): large and unaligned writes through the parallel paths, scrub, bit-flip detection; label versions; healing 40 damaged blocks from a mirror during a parallel read |
| `label_test.sh` | 35 (+1 with `OLD_SFS=`) | names on a RAID 5 / RAID 1 / encrypted volume: list/status/scrub/trim/mount/rebuild by `NAME`, `LABEL=`, `UUID=`, rename/clear, duplicate and ambiguous names, degraded arrays found by name, labels and superblock verified against Python's `hashlib.sha3_256`, bit-flip detection, 3 PiB file through 6 indirect levels, old-format volumes refused |
| `raid6_test.sh` | 39 | RAID 6: creation rules, every single and every double member loss, three losses refused, writes while two members are down then rebuild of both, silent data bit-rot (also with a member missing), stale P / Q detection and repair, `kill -9` resync |
| `nested_test.sh` | 61 | RAID 10 / 50 / 60 / 51 / 15 (and 61 / 16 creation): argument rules, status and `list` output, label version 4, every loss pattern each layout must survive and must refuse, degraded writes, rebuild of single disks and of whole dead groups, bit-rot healing, crash resync |
| `online_test.sh` | 87 | online scrub (repair, under write load, no redundancy, encrypted, 8 GiB sparse file), `sfs fail`, online rebuild while writing on RAID 1/5/6/10/15, refusals, hot spares (mount-time, runtime, consumed in order, foreign data never overwritten), `kill -9` in the middle of a rebuild, in-place resync of a stale member, SMART with a fake `smartctl` (OK / warning / failing / recovery / `nosmart`) |
| `wib_test.sh` | 29 | write-intent bitmap: creation/format rules, marks visible and cleared, enable/disable/upgrade, deliberately torn parity in an in-flight vs a quiet region (RAID 5, 6, and the no-bitmap fallback), `kill -9` under load on RAID 5/6/50/15/51, degraded + crash |
| `grow_test.sh` | 258 | grow onto larger members (single, RAID 1/5/6/10/0, encrypted, old layout, growth limit), RAID 1 add-mirror, reshape RAID 5 (4->5, 3->5), 6 and 0, 15 injected crashes (before/after the backup, torn row, after write, after label) and 5 random `kill -9`, then degraded reads of old and new data with each of two members missing |
| `snap_test.sh` | 65 | snapshots: contents frozen under every kind of live change, hard links/symlinks/fifos/xattrs/ACLs/sparse 5 GiB file, 17 kinds of write refused, space accounting (cost, held, returned), several snapshots + offline create/delete/list, open file blocks delete, encrypted RAID 5 degraded, running out of inodes, `kill -9` during create and delete of a 14 000-file snapshot |
| `regress_test.sh` | 26 | 0.6.1 + 1.0.1 fixes: crash during a 500 MiB reflinked / plain `copy_file_range` and during a 400 MiB snapshot, one writer per volume (second mount, `fsck.sfs`, offline snapshot behind an unreachable daemon, mkfs refused; status and ro mounts allowed), `df` reserve, rotted inode-table copy on a mirror, RAID 6 heal via Q repairs P, snapshot of 9000 directories, RENAME_EXCHANGE into a snapshot, renaming `/.snapshots` |
| `cli_test.sh` | 36 | `mkfs.sfs`/`mount.sfs`/`fsck.sfs`, signature safety, **real block devices (loop)**: whole-drive format of a used ext4 disk, RAID 5 on garbage-filled devices, `mount -t sfs` |

Indicative throughput (sandbox, 200 MiB sequential write with fsync, AES-NI CPU, page-cache-warm
reads): single 520 MB/s · RAID 1 350 · RAID 5 440 · single+AES 440 · RAID 5+AES 390. Treat as relative, not absolute.

## Volume names (labels)
Give any volume a name when you create it, then use the name instead of listing devices, in every command:
```bash
mkfs.sfs -L tank -r 5 /dev/sd[bcd]        # RAID 5 called "tank"
sfs list                                   # every SFS volume the machine can see: name, UUID, level, members found/expected
sfs status tank        sfs scrub tank      sfs trim tank       sfs passwd tank
sfs mount tank /mnt                        # members are found automatically, in any order
sfs rebuild /dev/sde tank                  # new device first, then the volume
sfs label tank                             # show the name;   sfs label --set vault tank  /  --clear tank   (unmounted)
mount -t sfs LABEL=tank /mnt               # also what /etc/fstab uses:  LABEL=tank  /data  sfs  noauto,keyfile=/root/key  0 0
sfs status UUID=03e3cad2                   # by UUID (any unique prefix)
```
* Names are 1-32 characters from `A-Z a-z 0-9 . _ -`, stored in the label of **every** member (so a degraded array is still
  found by name, and a replacement member created by `rebuild` carries the name).
* The name is looked up by reading the label of every block device (`/dev/*`, so run as root). `LABEL=name` and
  `UUID=...` always mean a volume; a bare word means a volume only if no file or device of that name exists.
* Two volumes with the same name are refused by `mkfs` (override with `--allow-duplicate-label`); if it happens anyway, the
  name is reported as ambiguous and the UUIDs to choose between are listed.
* Image files are not scanned (they are not block devices); pass their path as before. `SFS_SCAN_EXTRA=/a.img:/b.img`
  adds files to the scan.

## Choosing the checksum hash

```
mkfs.sfs -L tank /dev/sdb                  # BLAKE3 (default)
mkfs.sfs -L tank --hash sha256 /dev/sdb    # SHA-256 (hardware-accelerated on CPUs with SHA extensions)
mkfs.sfs -L tank -H sha3-256 /dev/sdb      # SHA3-256, as in 0.4.x
sfs status tank                            # shows "checksum: blake3"
```

All three give 256-bit digests, so the on-disk layout is identical; the choice is made once at mkfs time and stored in the
member labels (labels themselves are always SHA3-256 so they can be read before the algorithm is known). All three are
cryptographic hashes with 128-bit collision resistance, which is far more than bit-rot detection needs. BLAKE3 is several
times faster than SHA3-256 in software. SHA3-256 is the most conservative design (largest security margin), at a speed cost.

Volumes made by 0.4.x (SHA3-256) open unchanged. A BLAKE3/SHA-256 volume cannot be opened by 0.4.x: it reports
"not an SFS volume member" rather than misreading it.

**Parallel hashing.** Writes of 8+ blocks hash their blocks on all cores; reads of 8+ blocks verify them in parallel (a block
that fails is retried through the redundancy path as before); scrub verifies data blocks in batches. Use
`RAYON_NUM_THREADS=n` in the environment of the mount to limit the threads. Measured on a 2-core test box, 200 MiB
sequential (loop-backed image file), MB/s:

| hash | write | read | scrub |
|---|---|---|---|
| SHA3-256, 1 thread | 173 | 193 | 196 |
| SHA3-256, 2 threads | 299 | 361 | 550 |
| SHA-256, 2 threads | 331 | 527 | 1154 |
| BLAKE3, 1 thread | 336 | 498 | 971 |
| BLAKE3, 2 threads (default) | 419 | 657 | 1778 |

## Using SFS as the root filesystem (0.4.1, experimental)

See `ROOT_ON_SFS.md` (Ubuntu) and `LFS_ON_SFS.md` (Linux From Scratch, with `root-on-sfs/lfs-mkinitramfs.sh`).

See **ROOT_ON_SFS.md** for a step-by-step Ubuntu install with `/` on SFS. New mount option `-o rootfs` (implies
`dev,suid,allow_other`, 1 s commits, daemon renamed `@sfs` so systemd keeps it alive at shutdown). The `root-on-sfs/`
directory has the initramfs hook and `boot=sfs` script, a GRUB config generator and a kernel hook. Verified by booting
a debootstrap'd Ubuntu 24.04 from an SFS image in QEMU; GRUB/UEFI on real hardware is untested.

## RAID 6 and nested arrays (0.6.0)

**RAID 6** (`-r 6`, at least 4 members) keeps two parity units per stripe (P = XOR, Q = Reed-Solomon over GF(2^8),
polynomial 0x11d) and survives the loss of **any two** members. With three members gone the volume refuses to
mount. Capacity is (n-2) members. Silent corruption is repaired the same way as RAID 5, but with two
parities SFS can also rebuild a block that is damaged while a member is missing.

**Nested arrays** combine two levels. The code is two digits, **inner level first, then outer**:

| code | layout | needs | survives |
|---|---|---|---|
| `10` | stripe of mirrors | groups of 2 (`-g 2`, default) | one disk per mirror pair |
| `50` | stripe of RAID 5 groups | `-g` = 3+ | one disk per group |
| `60` | stripe of RAID 6 groups | `-g` = 4+ | two disks per group |
| `51` / `61` | mirror of RAID 5 / 6 groups | 2 groups | a whole group, plus the other group's own tolerance |
| `15` / `16` | RAID 5 / 6 over mirrored pairs | 3 (4) or more pairs | an entire pair (RAID 5), two pairs (RAID 6), plus one disk of each surviving pair |

```
sfs mkfs -r 10 -L fast   /dev/sd{b,c,d,e}            # two mirrored pairs, striped
sfs mkfs -r 50 -g 3 -L big /dev/sd{b,c,d,e,f,g}      # two RAID 5 groups of 3, striped
sfs mkfs -r 60 -g 4 -L safe /dev/sd{b..i}            # two RAID 6 groups of 4, striped
```

The device count must be a multiple of the group size. Members are assigned to groups in the order given, so list
them with the disks of one group together (put each group on its own controller or enclosure where you can).
`sfs status NAME` prints the layout and which members belong to which group.

**Rebuild.** `sfs rebuild NAME --with NEW1 --with NEW2 ...` assigns replacement devices to the failed
members in index order (the old `sfs rebuild NEWDEV NAME` form still works). A single failed disk is rebuilt
from its own group. If a group lost more than it tolerates (for example both disks of a RAID 1 pair inside a
RAID 15), the group is marked DEAD, its surviving disks become stale, and the *outer* level carries on;
rebuilding then needs a replacement for each hard-lost member, and the whole group is regenerated from the
others. Stale-but-present disks are resynchronised in place with `sfs rebuild NAME`.

Limits: inner RAID 0 is not supported (it would add risk without redundancy); parity layouts never use
discard; a RAID 6 small write reads the other data units (reconstruct-write, no stripe cache); older builds
refuse RAID 6 and nested volumes (label versions 4 and level code 4) rather than misreading them.

## Write-intent bitmap (0.8.0)

RAID 5/6 volumes (flat or nested) keep a **write-intent bitmap**: before SFS writes into a region of the volume it
records that region in the labels of every member (durably); after a commit has made the writes durable the mark is
dropped again (regions that stay busy keep their mark, so a hot region is not re-marked over and over). After an
unclean shutdown only the marked regions are parity-resynchronised, so recovery takes seconds instead of reading the whole array.
There are 24,576 regions (1 MiB each on a small volume, ~435 MiB each on 10 TiB).

* New RAID 5/6 volumes get one by default; `mkfs --no-bitmap` leaves it out. `sfs bitmap enable|disable|status NAME` changes it on
  an unmounted, cleanly closed volume (this is how a volume made by 0.7.x is upgraded). `sfs status` shows how many regions are dirty.
* **Compatibility:** a volume with a bitmap has label version 5, which SFS releases before 0.8.0 refuse to open (they would not know
  to resync it). Volumes without one are unchanged. `sfs bitmap disable` takes a volume back.
* Mounted degraded after a crash, there is still nothing to compare parity against (as before); checksums catch bad reads.
* Cost: a region's first write after it was clean costs one extra label write + flush on each member. In the (tiny) benchmark in
  `wib_test.sh` random writes were within noise of a volume without a bitmap; big arrays with scattered writes will pay more.
* Tested by tearing parity on purpose: a stripe in a region that was in flight at the crash is repaired by recovery, a stripe in
  a long-quiet region is not scanned (proving recovery is region-limited), RAID 5, 6, 50, 15 and 51 survive `kill -9` under load.

## Online scrub, hot spares, SMART (0.7.0)

A mounted volume's daemon now listens on a control socket (`/run/sfs/<uuid>.sock`, mode 0600, so root or the mounting
user), and the commands below use it automatically when the volume is mounted. Unmounted volumes behave exactly as before.

**Online scrub.** `sfs scrub NAME` on a mounted volume verifies every checksum reachable from the committed tree while the
volume stays in use (a few milliseconds of work at a time; writes keep flowing). Bad blocks are recovered from redundancy and
rewritten; without redundancy they are counted and reported (exit status 1). `--background` returns at once, `--status` shows
progress or the last result, `--stop` cancels. It does **not** do the structural checks (bitmap rebuild, orphan release, mirror/
parity comparison of unused space): `--repair` and `--deep` still need the volume unmounted. Items that change while the scan
reaches them are skipped and counted ("busy item(s) skipped"); scrub again to cover them.

**Failing and replacing members while mounted.**
```
sfs fail tank 2                         # take member 2 out of service (refused if the volume could not carry on)
sfs rebuild tank --with /dev/sdx        # rebuild it onto a new device, online
sfs rebuild --status tank               # progress; --stop gives up (the member stays out)
sfs rebuild tank                        # no device: resynchronise a stale member (still present) in place
```
The rebuild runs in the background while the volume is read and written. The member rejoins only when all of it is
reconstructed, and writes that touch its stripes during the rebuild make those stripes be redone, so nothing is lost
(tested with a writer running throughout, on RAID 1, 5, 6, 10 and 15). More `--with` devices than failed members are queued as
spares for the next failure. A whole *dead* nested group (see RAID 51 / 15 above) still needs the offline `sfs rebuild`.

**Hot spares.** `-o spare=/dev/sdX` at mount time (repeatable, fstab-friendly) or `sfs spare add [-f] NAME /dev/sdX` while
mounted. When a member fails (an I/O error, or `sfs fail`), the first spare takes over automatically and the rebuild starts at
once; `sfs spare list|remove` manage the list. A spare that contains another filesystem or partition data is refused
(use `wipefs -a`, or `spare add -f` to allow SFS to overwrite it). Spares are not remembered across a remount unless they are
in the mount options. A real disk error takes the same path as `sfs fail` (the member is marked failed and the spare takes over), but the
tests can only simulate it with `sfs fail`: no real failing disk was available. A volume mounted degraded gets its spare rebuild at mount time.

**SMART.** Every `smart=SECONDS` (default 600; `-o nosmart` or `smart=0` disables) the daemon runs `smartctl -j -a` (package
`smartmontools`) on each member that is a real block device (partitions are mapped to their disk) and logs a warning to
syslog when a disk gets worse: pending/reallocated/uncorrectable sectors, NVMe media errors, endurance above 90 %, spare
capacity below its threshold (WARNING); a failed overall health check, NVMe critical warning flags (FAILING). `sfs smart NAME`
and `sfs status NAME` show the latest result. SFS only *tells* you: it never removes a disk because of SMART; use `sfs fail`
(a spare then takes over) or `sfs rebuild`. Not tested on real disks (the sandbox has none): the parser is unit-tested against
representative ATA and NVMe JSON and the monitoring path with a fake `smartctl`.

## Snapshots (1.0.0)
A snapshot is a frozen, **read-only** view of the whole filesystem at one moment, kept under `/.snapshots/NAME` of the mounted volume.

```
sfs snapshot create before-upgrade NAME     # NAME = volume name or member devices; works mounted or unmounted
sfs snapshot list NAME
ls /mnt/.snapshots/before-upgrade/etc       # browse it like a directory
cp /mnt/.snapshots/before-upgrade/etc/fstab /mnt/etc/fstab    # restore one file (shares the blocks again: instant)
sfs snapshot delete before-upgrade NAME
```
* **How it works.** Creating a snapshot copies the *metadata* only: one new inode per file and directory, plus the index blocks of
  each file. The data blocks are shared through the reference table, so a snapshot of 40 MiB of data cost under 300 blocks in the
  tests. The filesystem is copy-on-write throughout, so overwriting or deleting live data allocates new blocks and the snapshot keeps
  the old ones; a block is freed when the last file *or snapshot* that uses it lets go. Hard links, symbolic links, special files,
  sparse files (also 4 PiB ones), extended attributes and ACLs are all preserved.
* **Read-only means read-only.** Every inode in a snapshot refuses writes, truncation, chmod/chown, xattr changes, renames, links and
  creating or removing entries (`EROFS`); so does `/.snapshots` itself, which is why snapshots are made and removed with `sfs snapshot`.
* **Crash safe.** A snapshot being built or deleted is marked on disk; if the machine dies in the middle, the next mount finishes the
  deletion, so you get either the complete snapshot or none. (Tested with `kill -9` at several moments of creating and deleting a
  snapshot of 14 000 files, followed by a deep scrub.)
* **Costs and limits.**
  * Creation takes time proportional to the number of files and runs under the filesystem lock: the mounted volume pauses meanwhile
    (a fraction of a second per 10 000 files in the sandbox). Run `sync` first if programs are still writing: a snapshot contains what
    SFS has received.
  * It needs **free inodes**: one per file and directory (the inode count is fixed at mkfs, about one per 64 KiB). If they do not
    suffice the command fails cleanly with "not enough free space or inodes".
  * Deleting live data does not return space while a snapshot still holds it. Deleting a snapshot is refused while a file in it is open.
  * Snapshots cover the whole filesystem (no per-directory snapshots), cannot be written to or cloned, and there is no "roll back" command:
    copy what you need out of the snapshot (`cp -a`, which shares blocks) or snapshot, then restore files individually.
  * The name `.snapshots` in the root directory is reserved. A snapshot does not contain the other snapshots.
* **The reference table is now ranges.** Shared blocks are stored as (first block, length, extra references) with neighbours merged, so
  a snapshot of a mostly contiguous filesystem is a few ranges, not one entry per block (reflinks used one 12-byte entry per block and
  the whole table was rewritten at each commit). Old tables are read unchanged.
* **Compatibility.** The new table format is written whenever any block is shared (reflinks or snapshots). SFS 0.9 and older then report
  "refcount table is malformed" and refuse the volume instead of misreading it. Volumes without shared blocks stay readable by older releases.
* Snapshots protect against deletion, overwriting and mistakes, **not** against disk failure: they live on the same disks. Back up too.

## Growing and reshaping (0.9.0)
All of this is **offline**: unmount first. Nothing here needs the volume to be re-created.

| you want | do | what happens |
|---|---|---|
| more room, same disks count (bigger disks) | replace each disk with a bigger one (`sfs rebuild`, one at a time, on RAID 1/5/6/nested) or enlarge the devices, then `sfs grow NAME` | the volume uses the smallest member's size; **no data moves**; the filesystem is extended in place (seconds) |
| another RAID 1 mirror | `sfs reshape --with /dev/sdX NAME` (also `sfs add`) | the data is copied onto the new disk, which becomes one more mirror (a scrub afterwards verifies it) |
| a wider RAID 0/5/6 | `sfs reshape --with /dev/sdX [--with /dev/sdY] NAME`, then `sfs grow NAME` (or `--grow` to do both) | the whole volume is re-striped over the larger set in 16 MiB steps; takes as long as reading and rewriting the volume |
| continue after a crash / power loss | `sfs reshape --resume NAME` (progress: `--status`) | picks up exactly where it stopped |

* **How the reshape stays safe.** Rows are converted in logical order. Writing the new geometry overwrites rows of the old one, so
  while the two overlap (the first rows) each step first stores its data, with a checksum, in a recovery area at the end of the
  first new disk and syncs it. Past that point the old data is out of the way and a step can simply be redone. Progress is recorded
  in every member's label after each step (label version 6). A volume in the middle of a reshape refuses a normal mount.
  Tests inject crashes before/after the backup, with a destroyed half-written row, after the write and after the label update, at the
  start and in the middle of the run, on RAID 0, 5 and 6, plus random `kill -9`.
* **The filesystem can only grow up to the size its bitmap was laid out for.** New volumes reserve room for 4x their initial size
  (at most 8 TiB; costs 0.003 % of the space plus RAM for the bitmap): `mkfs.sfs --grow-limit 2T` chooses another limit (rounded up to
  whole 127 MiB bitmap blocks). Volumes made by older releases can grow within the unused part of their last bitmap block
  (up to the next multiple of 127 MiB, 4 KiB blocks); `sfs grow` says what the limit is. The inode count is fixed at mkfs, so inode
  *density* falls as the filesystem grows.
* **Compatibility.** `--grow-limit none` writes the old layout, which releases before 0.9.0 can open. A volume made with the default
  limit, a grown filesystem, or a volume with a reshape in progress (label version 6) cannot be opened by older releases.
* **Not supported:** shrinking, online (mounted) grow or reshape, reshaping nested volumes, changing level (RAID 5 -> 6), removing a
  disk. After a reshape the recovery area is just free space again.
* Test-only environment variable: `SFS_RESHAPE_FAULT=STEP:WHERE` (backup|torn|written|label) exits abruptly at that point.

## Changes in 1.0.1 (bug fixes; on-disk format unchanged, no reformat needed)
Snapshots:
* **A crash while taking a snapshot could leave a broken one that looked complete.** Every file's index blocks were
  copied in one transaction, so a large file (or many files) made a transaction bigger than the 1000-block journal; it
  was then written in several journal steps, and a crash between them left a snapshot whose "incomplete" marker was
  already cleared but whose index blocks and reference counts were half-written (checksum errors, and reference counts
  that could later free blocks a live file still uses). Snapshots are now built one index block at a time, every clone
  is linked into the snapshot before it is filled, the work commits whenever the transaction grows, and the snapshot is
  marked complete in a final transaction of its own. Deletion commits the same way.
* **A snapshot of a filesystem with more than about 4096 directories crashed the daemon's control thread** (a directory
  evicted from the cache by a commit was assumed to still be there). The volume stayed mounted, but the control socket
  was dead until the next mount.
* **Snapshots were not read-only for RENAME_EXCHANGE**: a live file could be swapped into a snapshot. Exchanging a
  directory with one inside a snapshot **hung the whole filesystem** (an endless loop under the filesystem lock, because
  a snapshot's root was its own parent). Both are refused now; `/.snapshots` itself can no longer be renamed away, and
  new snapshots get `/.snapshots` as their parent.
* Deleting a snapshot (or finishing an interrupted deletion) only ever destroys inodes that belong to a snapshot.

From 0.6.1 (these fixes were not in 0.7.0-1.0.0):
* **Crash safety of large copies**: one big `copy_file_range` (`cp --reflink`, and `cp` on recent coreutils) could
  overflow the journal the same way; a crash could leave the volume unmountable. Long copies now commit part-way.
  A commit that would still be split logs a warning.
* **One writer per volume**: every writer holds an exclusive lock on the members, so a second read-write mount, or
  `fsck.sfs`, `scrub --repair`, an offline snapshot, `grow`, `reshape`, `bitmap`, `rebuild`, `label --set`, `trim`,
  `passwd` or `mkfs` on a volume that is mounted read-write, is refused ("the volume is in use") instead of corrupting it.
  This matters more since 1.0.0, where most commands decide "mounted or not" by reaching the daemon's control socket.
  `sfs status` and `-o ro` mounts still work alongside a mount.
* Scrub compares the copies of inode-table blocks on mirrors and parity (a rotted copy on the second mirror went
  unnoticed until the first was lost); RAID 5/6 healing through Q also repairs P; a member failing during a
  full-stripe write is handled degraded instead of returning EIO; a failed commit no longer releases the blocks it was
  freeing; labels that disagree about the layout are rejected (they could cause a panic); `df` leaves out the metadata
  reserve; `scrub --repair` rewrites only bitmap blocks that change; `--size` overflow is rejected.

Also: the control-socket directory must be owned by the daemon's user (the `/tmp` fallback could be pre-created by
someone else); the build is warning-free. New `regress_test.sh` (26 checks) covers all of the above.

## Changes in 1.0.0
* New: snapshots (`sfs snapshot create|delete|list`, `/.snapshots/NAME`), read-only enforcement for snapshot inodes, crash recovery of half-made snapshots.
* Format: the reference-count table is stored as ranges (version 2); old tables are converted when next written. Releases before 1.0.0 refuse a volume whose table is non-empty.

## Changes in 0.9.0
* New: `sfs grow`, `sfs reshape` / `sfs add` (RAID 1 mirror, RAID 0/5/6 wider), `mkfs.sfs --grow-limit`; label version 6 (only while a reshape is running); the superblock records the size the filesystem can grow to.
* Format: the default mkfs layout now has a larger block bitmap (see above), so releases before 0.9.0 cannot open volumes made with the default `--grow-limit`; volumes from older releases open unchanged.
* Fix: offline `scrub` no longer panics when the volume is larger than the filesystem on it.

## Changes in 0.8.0
* New: write-intent bitmap for RAID 5/6 (`--no-bitmap`, `sfs bitmap`), label version 5.

## Changes in 0.7.0
* New: control socket in the mount daemon; online scrub; `sfs fail`; online rebuild with writes in flight; hot spares (`-o spare=`, `sfs spare`); SMART monitoring (`sfs smart`, `-o smart=`/`nosmart`).
* No on-disk format change: volumes made by 0.6.x mount unchanged and vice versa.
* Environment variables for tests: `SFS_RUNDIR` (socket directory), `SFS_SMARTCTL`, `SFS_SMART_FORCE`, `SFS_BG_SLEEP_MS`.

## Changes in 0.6.0
* New: RAID 6 (P+Q), nested arrays 10 / 50 / 60 / 51 / 61 / 15 / 16, `-g/--group-size`, `rebuild --with`, in-place resync of stale members.
* The redundancy code moved into `src/array.rs` (a tree of mirror/stripe/parity nodes); flat RAID 0/1/5 behave as before and all earlier suites still pass.
* On-disk label version 4 is used only for nested volumes; flat volumes keep versions 2/3 and stay readable by 0.5.x, except RAID 6.

## Changes in 0.5.0

* `mkfs --hash blake3|sha256|sha3-256` (`-H`), default **BLAKE3**; `sfs status` shows the algorithm.
* Parallel hashing for writes, reads and scrub (rayon).
* Existing 0.4.x volumes open unchanged (SHA3-256 volumes keep label version 2).
* Build: `Cargo.lock` is written in the older lock-file format and the new crates are pinned, so the build also works with
  Ubuntu 24.04's apt toolchain (verified with rustc/cargo 1.76).
* New `hash_test.sh`.

## Changes in 0.4.1

* `-o rootfs` mount option and the root-on-SFS support files (above); new `rootfs_test.sh`.
* **Bug fix:** `sfs mount -d` (and `mount -t sfs`) with a *relative* mount point failed with "mount failed", because the
  daemon changes directory to `/` before mounting. The path is now made absolute first.
* Format is unchanged from 0.4.0 (no reformat needed).

## Changes in 0.4.0
* **Checksums are now SHA3-256** everywhere (block pointers, superblock, bitmaps, journal, inodes, member labels), replacing
  xxh3-64. For bit-rot detection both are overwhelmingly good; the point of SHA3 is that nobody can craft a different
  block with the same checksum, and that it is a standard, vetted function. **This is an on-disk format change
  (v3 → v4): old volumes cannot be opened by this release.**
  Cost, measured here (200 MiB sequential through FUSE, x86-64, software Keccak ≈ 330 MB/s per core):
  write 420 → ~210 MB/s, read 900 → ~310 MB/s, scrub 0.07 s → 0.55 s per 200 MiB. Indirect-block checksums are computed
  once per commit rather than per update, which is what kept writes from being 3x slower still.
* **Volume names** (above).
* Pointers are 40 bytes, so an indirect block holds 102 instead of 256 pointers: 6 levels instead of 5 (max file ≈ 4.1 PiB).

## Changes in 0.3.2
* **New:** TRIM/discard support (above).
* **Fixed (both bugs were in 0.3.1; neither could corrupt data, both leaked space or left stale metadata):**
  1. When the volume filled up part-way through writing a directory, an xattr table or the reflink refcount table, the
     short write was treated as success. A full volume could therefore leave a directory with lost entries
     (unreachable inodes) or a refcount table that disagreed with the block tree. A short internal write is now an
     error (`ENOSPC`) and the transaction is retried instead of being marked clean.
  2. Files that were unlinked while the kernel's (lazy) `release` was still pending were never deleted at unmount,
     leaving orphaned inodes, leaked blocks and over-counted reflink references. Unmount now finishes deleting them.
  3. A reflink clone (`copy_file_range`) on an almost-full volume no longer consumes the metadata reserve, and a
     partly completed clone reports the bytes it did copy instead of an error.
  `sfs scrub` reports all of these as leaked blocks / orphans / refcount disagreements and `scrub --repair` reclaims them.

## Honest limitations
* **RAID 5/6 write hole.** A crash between writing data and parity can leave a stripe's parity stale.
  Mitigations: the write-intent bitmap (0.8.0) limits the resync at the next mount to the stripes that were in flight (volumes
  without one resync the *whole* array), and the checksum tree means stale parity can only produce a detected `EIO`,
  never silent bad data. RAID 1 after an unclean shutdown relies on checksum-verified reads to choose the
  right copy; unreferenced blocks may differ until `scrub --repair`.
* Grow/reshape exist since 0.9.0 but only offline, with no shrinking or level conversion (hot spares and online rebuild exist since 0.7.0), no automatic device
  discovery (list the members, or use `-o device=`). Mixed-size members use the smallest. A failure is
  noticed through I/O errors, not timeouts (SMART warnings are advisory). RAID 5/6 small writes read the other data units (no stripe cache). Nested layouts are tested only on image files.
* **Encryption caveats.** XTS is deterministic per (key, block): someone who can snapshot the disk at several
  times can see *which* 16-byte units of a block changed (the standard dm-crypt trade-off). The superblock
  stays plaintext (geometry, KDF parameters, wrapped key); sizes, free-space layout and access patterns are
  visible. Integrity comes from the checksum tree (BLAKE3 by default), which is an unkeyed hash and not a MAC (anyone who can write the raw device can recompute it), and it does not prevent rollback to
  an older consistent state. One key slot only. Keys live in process memory (core dumps disabled, not `mlock`ed).
  `scrub` needs the key. A forgotten passphrase means lost data — there is no recovery key.
* Detects and heals via redundancy, but a **single-device** volume has nothing to heal from; use RAID 1/5.
* Tested with image files and loop devices and process-level crashes; **not** on physical disks, and not with
  real power loss / write-cache reordering. Correctness relies on the device honouring flushes.
* A FUSE filesystem is slower than an in-kernel one. Durability points: `fsync`, unmount, and a 5 s timer
  (the global `sync(1)` does not force a commit — fuser 0.14 has no `FUSE_SYNCFS`).
* **Crash and unlinked-but-open files.** If the daemon is killed (or the machine loses power) while a file that was
  already unlinked is still open, its blocks stay allocated until `sfs scrub --repair` reclaims them (there is no
  on-disk orphan list). A clean unmount reclaims them.
* Not implemented: `RENAME_WHITEOUT`, `fallocate`, `SEEK_HOLE/SEEK_DATA`, quotas, compression.
  Directories are rewritten whole at commit (huge directories are slow).
* **Reflinks via `ioctl(FICLONE)` cannot work over FUSE** (the ioctl carries a file descriptor, which a user-space
  daemon cannot resolve), so `cp --reflink=always` fails; `cp`, `cp --reflink=auto` and `copy_file_range()` share
  blocks. Sharing is block-granular; since 1.0.0 the refcount table is stored as ranges, so sharing large contiguous
  files (or taking snapshots) is cheap in RAM and on disk, while heavily fragmented sharing still costs about 60 bytes per range. Reflinks exist only within one filesystem.
* Multi-user setups need `-o allow_other` (a FUSE rule, not an SFS choice); ACLs and device nodes are only
  meaningful with the mount options noted above. Extended attributes are capped at 64 KiB per value / 256 KiB per file.
* A read-only mount of a volume that needs journal replay holds the replayed blocks in RAM (≤ 4 MiB).
* **On-disk format v4 is not compatible with earlier releases** (0.3.x and before used xxh3-64 checksums, 16-byte pointers
  and 512-byte inodes). Opening an old volume gives a clear error; mount it with the old release, copy the data off and
  re-create the volume. Inodes are 1 KiB (they carry 15 block pointers of 40 bytes), density ~1 inode per 64 KiB.
