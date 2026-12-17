#!/usr/bin/env bash
# Volume names (labels) and SHA3-256 checksums (--hash sha3-256). Needs root + loop devices.
BIN=${BIN:-$(dirname "$(readlink -f "$0")")/target/release/sfs}
OLD_SFS=${OLD_SFS:-}            # optional: an SFS 0.3.x binary, to check that old-format volumes are refused clearly
D=/tmp/sfs-label; MNT=$D/mnt; pass=0; fail=0; LOOPS=()
ok()  { pass=$((pass+1)); echo "    PASS  $1"; }
bad() { fail=$((fail+1)); echo "    FAIL  $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
cleanup() { cd /; fusermount3 -u $MNT 2>/dev/null; sleep 0.4; pkill -f "sfs mount" 2>/dev/null; for l in "${LOOPS[@]}"; do losetup -d $l 2>/dev/null; done; rm -rf $D; }
trap cleanup EXIT; rm -rf $D; mkdir -p $MNT; cd $D
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 1; }
newloop() { truncate -s ${2:-64M} $D/$1.img; local l; l=$(losetup -f --show $D/$1.img); LOOPS+=("$l"); eval "$1=$l"; }
wipe() { for l in "$@"; do dd if=/dev/zero of=$l bs=1M count=2 2>/dev/null; done; }
umnt() { cd $D; fusermount3 -u $MNT; for i in $(seq 40); do pgrep -f "sfs mount" >/dev/null || return 0; sleep 0.1; done; }
newloop a; newloop b; newloop c; newloop d; newloop e

echo "== naming a RAID 5 array"
$BIN mkfs -f -L tank -r 5 $a $b $c >/dev/null 2>&1
check "sfs list shows the name, level and 3/3 members" '$BIN list | grep -E "^tank .*raid5 +3/3"'
check "sfs status NAME reports the label and every member" '$BIN status tank | grep -q "label: tank" && [ "$($BIN status tank | grep -c online)" = 3 ]'
check "status LABEL=NAME and status UUID=... agree with status NAME" 'u=$($BIN list | awk "/^tank/{print \$2}"); [ "$($BIN status LABEL=tank)" = "$($BIN status tank)" ] && [ "$($BIN status UUID=$u)" = "$($BIN status tank)" ] && [ "$($BIN status UUID=${u:0:8})" = "$($BIN status tank)" ]'
check "sfs scrub NAME verifies the volume" '$BIN scrub tank 2>&1 | grep -q "filesystem is clean"'
check "fsck.sfs accepts a name too" 'ln -sf $BIN $D/fsck.sfs; $D/fsck.sfs -n tank 2>&1 | grep -q "filesystem is clean"'
check "sfs trim NAME works (RAID 5 never discards, so 0 bytes is fine)" '$BIN trim tank 2>&1 | grep -qE "trimmed|RAID 5|discard"'
check "sfs label NAME prints the name" '[ "$($BIN label tank)" = tank ]'

echo "== mounting and using it by name"
$BIN mount -d tank $MNT && echo "hello by name" > $MNT/f.txt && sync && ok "sfs mount NAME MOUNTPOINT" || bad "sfs mount NAME MOUNTPOINT"
check "refuses to rename a mounted volume" '! $BIN label --set other tank 2>/dev/null'
umnt
check "data is there when mounted through LABEL=" '$BIN mount -d LABEL=tank $MNT && [ "$(cat $MNT/f.txt)" = "hello by name" ]'; umnt
ln -sf $BIN $D/mount.sfs
check "mount.sfs LABEL=NAME MOUNTPOINT (what mount -t sfs / fstab runs)" '$D/mount.sfs LABEL=tank $MNT && [ "$(cat $MNT/f.txt)" = "hello by name" ]'; umnt

echo "== renaming"
check "label --set renames on every member" '$BIN label --set vault tank | grep -q vault && $BIN list | grep -qE "^vault .*3/3" && ! $BIN list | grep -q "^tank"'
check "the old name no longer resolves, with a clear message" '$BIN status tank 2>&1 | grep -q "no SFS volume labelled .tank."'
check "the new name works and data survived" '$BIN scrub vault 2>&1 | grep -q clean && $BIN mount -d vault $MNT && [ "$(cat $MNT/f.txt)" = "hello by name" ]'; umnt
check "label --clear removes the name; the volume is still reachable by device" '$BIN label --clear vault >/dev/null && $BIN list | grep -qE "^- " && $BIN status $a $b $c | grep -q "(none)"'
check "an unnamed volume can be named again" '$BIN label --set tank $a $b $c >/dev/null && [ "$($BIN label tank)" = tank ]'

echo "== validation and ambiguity"
check "invalid names are rejected by mkfs" '! $BIN mkfs -f -L "bad name" $d 2>/dev/null && ! $BIN mkfs -f -L -x $d 2>/dev/null && ! $BIN mkfs -f -L "$(printf x%.0s {1..40})" $d 2>/dev/null'
check "invalid names are rejected by label --set" '! $BIN label --set "a/b" tank 2>/dev/null'
check "mkfs refuses a name already used by another volume, even with -f" '! $BIN mkfs -f -L tank $d 2>/dev/null; $BIN mkfs -f -L tank $d 2>&1 | grep -q "already labelled"; $BIN list | grep -c "^tank" | grep -q "^1$"'
$BIN mkfs -f --allow-duplicate-label -L tank $d >/dev/null 2>&1
check "--allow-duplicate-label permits it, and then the name is reported as ambiguous with UUIDs to choose from" 'o=$($BIN status tank 2>&1); echo "$o" | grep -q "several SFS volumes" && [ "$(echo "$o" | grep -c "^  UUID=")" = 2 ]'
check "UUID= still picks exactly one of the two" 'u=$($BIN list | awk "/^tank.*raid5/{print \$2}"); $BIN status UUID=$u | grep -q raid5'
wipe $d
check "a file or device that exists beats a bare name (no surprises with relative paths)" 'cd $D && cp d.img tank && cp e.img x && $BIN mkfs -f -s 64M $D/tank >/dev/null 2>&1; $BIN status tank | grep -q "volume: single"; rm -f $D/tank'
check "unknown name gives an error, not a crash" '$BIN scrub nosuchvolume 2>&1 | grep -q "no SFS volume labelled"'

echo "== degraded arrays are found by name, and rebuilt by name"
$BIN mkfs -f -L mirror -r 1 $d $e >/dev/null 2>&1
$BIN mount -d mirror $MNT; echo precious > $MNT/p; umnt
losetup -d $e; LOOPS=("${LOOPS[@]/$e}"); 
check "with a member gone the volume is still found (1/2) and listed as such" '$BIN list | grep -qE "^mirror .*raid1 +1/2"'
check "mounting needs --degraded, as before" '! $BIN mount -d mirror $MNT 2>/dev/null && $BIN mount -d --degraded mirror $MNT && [ "$(cat $MNT/p)" = precious ]'; umnt
newloop e2
check "sfs rebuild NEWDEV NAME restores redundancy" '$BIN rebuild -f $e2 mirror >/dev/null 2>&1 && $BIN list | grep -qE "^mirror .*raid1 +2/2" && $BIN scrub mirror 2>&1 | grep -q clean'
check "the rebuilt member carries the name" '[ "$($BIN label $e2)" = mirror ]'

echo "== encrypted volumes by name"
echo -n "correct horse battery staple extra-long-key" > $D/key
newloop f
$BIN mkfs -f -L secret -e --keyfile $D/key --kdf-fast $f >/dev/null 2>&1
check "scrub secret --keyfile works by name" '$BIN scrub --keyfile $D/key secret 2>&1 | grep -q clean'
check "mount secret --keyfile works by name" '$BIN mount -d --keyfile $D/key secret $MNT && echo x > $MNT/x'; umnt
check "wrong key is still refused through the name" '! $BIN scrub --keyfile /dev/null secret 2>/dev/null'

echo "== SHA3-256 checksums"
newloop g; $BIN mkfs -f -L sha -H sha3-256 $g >/dev/null 2>&1
check "volume label block ends with SHA3-256 of the rest (verified with Python hashlib)" 'python3 -I - <<PY
import hashlib,sys
b=open("$g","rb").read(4096)
sys.exit(0 if hashlib.sha3_256(b[:4064]).digest()==b[4064:4096] else 1)
PY'
check "superblock ends with SHA3-256 of the rest (hashlib)" 'python3 -I - <<PY
import hashlib,sys
f=open("$g","rb"); f.seek(4096); b=f.read(4096)
sys.exit(0 if b[:8]==b"SFSv0001" and hashlib.sha3_256(b[:4064]).digest()==b[4064:4096] else 1)
PY'
$BIN mount -d sha $MNT; head -c 300000 /dev/urandom > $MNT/data; cp $MNT/data $D/data.ref; umnt
check "every file block pointer is a SHA3-256: flip one data bit and scrub names the damaged file block" 'python3 -I - <<PY
import os,sys
# find the data block: the random content is somewhere in the image; flip one bit inside it
ref=open("$D/data.ref","rb").read(); img=open("$g","r+b"); blob=img.read()
i=blob.find(ref[100000:100064]); assert i>0
img.seek(i+5); img.write(bytes([blob[i+5]^1])); img.close()
PY
$BIN scrub sha 2>&1 | grep -q "CHECKSUM MISMATCH"'
check "and nothing but that block is reported" '$BIN scrub sha 2>&1 | grep -c "CHECKSUM MISMATCH" | grep -q "^1$"'
check "files larger than the old 4 PiB-at-256-fanout design still reach the limit (6 indirect levels): 3 PiB sparse file" '$BIN scrub --repair sha >/dev/null 2>&1; $BIN mkfs -f -s 256M $D/big.img >/dev/null 2>&1 && $BIN mount -d $D/big.img $MNT && truncate -s 3P $MNT/huge && echo end | dd of=$MNT/huge bs=1 seek=$((3*1024*1024*1024*1024*1024-4)) conv=notrunc 2>/dev/null && [ "$(tail -c 4 $MNT/huge)" = "end" ]'; umnt
if [ -n "$OLD_SFS" ] && [ -x "$OLD_SFS" ]; then
  echo "== old-format (0.3.x, xxh3) volumes"
  newloop h; $OLD_SFS mkfs -f $h >/dev/null 2>&1
  check "are refused with an explanation, not mis-read" '$BIN status $h 2>&1 | grep -q "format 3"'
else echo "  (skipped: set OLD_SFS=/path/to/0.3.x/sfs to check the old-format message)"; fi
echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
