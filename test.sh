#!/usr/bin/env bash
# End-to-end tests: functionality, bit-rot detection, crash recovery.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
IMG=${IMG:-/tmp/sfs-test.img}
MNT=${MNT:-/tmp/sfs-mnt}
FUSEUMOUNT=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok()   { echo "  PASS: $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
mnt()  { mkdir -p $MNT; $BIN mount $IMG $MNT >/tmp/sfs.log 2>&1 & MPID=$!; for i in $(seq 50); do mountpoint -q $MNT && return; sleep 0.1; done; echo "mount failed"; cat /tmp/sfs.log; }
umnt() { $FUSEUMOUNT -u $MNT; wait $MPID 2>/dev/null; }

rm -f $IMG
echo "== mkfs"; $BIN mkfs $IMG 64M || exit 1

echo "== basic operations"
mnt
cd $MNT
mkdir -p a/b/c; echo hello > a/b/f.txt; echo more >> a/b/f.txt
check "read/append"          '[ "$(cat a/b/f.txt)" = "$(printf "hello\nmore")" ]'
ln -s a/b/f.txt sym;  check "symlink"       '[ "$(cat sym | head -1)" = hello ]'
ln a/b/f.txt hard;    check "hard link nlink=2" '[ "$(stat -c %h hard)" = 2 ]'
mv a/b/f.txt a/g.txt; check "rename file"   '[ -f a/g.txt ] && [ ! -e a/b/f.txt ]'
mv a/b/c top;         check "rename dir across parents" '[ -d top ] && [ "$(stat -c %h a/b)" = 2 ]'
echo new > ren1; echo old > ren2; mv ren1 ren2; check "rename over existing file" '[ ! -e ren1 ] && [ "$(cat ren2)" = new ]'
rmdir a 2>/dev/null;  check "rmdir non-empty fails" '[ -d a ]'
dd if=/dev/urandom of=big bs=1M count=20 status=none
SUM=$(md5sum < big)
check "20 MiB file roundtrip"  '[ "$(md5sum < big)" = "$SUM" ]'
dd if=/dev/urandom of=patch bs=4k count=3 status=none
dd if=patch of=big bs=4k seek=100 conv=notrunc status=none
dd if=patch of=big bs=1000 seek=777 count=2 conv=notrunc status=none 2>/dev/null
cp big big.copy; sync
check "random overwrites consistent" 'cmp -s big big.copy'
truncate -s 5000 big; check "truncate shrink" '[ "$(stat -c %s big)" = 5000 ]'
truncate -s 1M big;   check "truncate grow reads zeros past EOF" '[ "$(tail -c 100 big | tr -d "\0" | wc -c)" = 0 ]'
truncate -s 3G sparse; echo x | dd of=sparse bs=1 seek=2G conv=notrunc status=none
check "sparse 3 GiB file, 'x' at 2 GiB" '[ "$(dd if=sparse bs=1 skip=2G count=1 status=none)" = x ]'
check "sparse file uses little space" '[ $(stat -c %b sparse) -lt 100 ]'
rm sparse
for i in $(seq 300); do echo $i > top/f$i; done
check "300 files in a dir"     '[ "$(ls top | wc -l)" = 300 ]'
rm -r top
df -h . | tail -1
cd /; umnt
echo "== scrub after clean unmount"
$BIN scrub $IMG | tail -4; check "scrub clean" '$BIN scrub $IMG >/dev/null'

echo "== persistence across remount"
mnt; check "data persisted" '[ "$(md5sum < $MNT/big.copy)" != "" ] && [ -f $MNT/hard ] && [ "$(readlink $MNT/sym)" = a/b/f.txt ]'; umnt

echo "== bit rot detection"
rm -f $IMG; $BIN mkfs $IMG 64M >/dev/null
mnt
python3 -c "
import os
open('$MNT/precious.bin','wb').write(os.urandom(40960) + (b'IMPORTANT-DATA-0123456789abcdef' * 700)[:20000])
"
cp $MNT/precious.bin /tmp/precious.orig
umnt
OFF=$(grep -abo "IMPORTANT-DATA" $IMG | head -1 | cut -d: -f1)
echo "  data found at byte offset $OFF; flipping one bit"
python3 - <<PY
f=open("$IMG","r+b"); f.seek($OFF+5); b=f.read(1); f.seek($OFF+5); f.write(bytes([b[0]^0x04])); f.close()
PY
echo "  -- offline scrub:"; $BIN scrub $IMG | grep -E "MISMATCH|damaged|PROBLEMS"
check "scrub reports corruption" '! $BIN scrub $IMG >/dev/null'
mnt
check "read of rotted file returns EIO (not silent bad data)" '! cat $MNT/precious.bin >/dev/null 2>&1'
check "blocks that are intact stay readable" '[ "$(head -c 40960 $MNT/precious.bin | wc -c)" = 40960 ] && cmp -n 40960 /tmp/precious.orig $MNT/precious.bin'
check "kernel log shows checksum mismatch" 'grep -q "CHECKSUM MISMATCH" /tmp/sfs.log'
check "rewriting the damaged block heals it" 'dd if=/tmp/precious.orig of=$MNT/precious.bin bs=4096 conv=notrunc status=none 2>/dev/null && cmp -s /tmp/precious.orig $MNT/precious.bin'
umnt
check "scrub clean after rewrite" '$BIN scrub $IMG >/dev/null'

echo "== superblock + inode corruption"
python3 - <<PY
f=open("$IMG","r+b"); f.seek(4096+100); f.write(b"\xff\xff\xff\xff"); f.close()   # logical block 0 = physical block 1
PY
check "mounts using backup superblock" 'mnt; mountpoint -q $MNT; r=$?; umnt; [ $r = 0 ]'
python3 - <<PY
f=open("$IMG","r+b"); f.seek(100); f.write(b"\xff\xff\xff\xff"); f.close()        # physical block 0 = volume label
PY
check "mounts using backup volume label" 'mnt; mountpoint -q $MNT; r=$?; umnt; [ $r = 0 ]'

echo "== crash recovery (kill -9 mid-write, no clean unmount)"
rm -f $IMG; $BIN mkfs $IMG 64M >/dev/null
mnt
( cd $MNT; mkdir d; for i in $(seq 200); do echo "file $i" > d/f$i; done
  dd if=/dev/urandom of=survivor bs=1M count=5 conv=fsync status=none   # fsync => durable
  dd if=/dev/urandom of=inflight bs=1M count=30 status=none & 
  sleep 0.15; kill -9 $MPID; wait ) 2>/dev/null
$FUSEUMOUNT -u $MNT 2>/dev/null || $FUSEUMOUNT -uz $MNT 2>/dev/null
sleep 0.5
echo "  -- scrub right after the crash (journal replay happens on open):"
$BIN scrub $IMG 2>&1 | tail -5
check "filesystem consistent after crash" '$BIN scrub $IMG >/dev/null 2>&1'
mnt
check "synced files survived the crash" '[ "$(ls $MNT/d | wc -l)" = 200 ] && [ "$(stat -c %s $MNT/survivor)" = 5242880 ]'
umnt

echo "== bitmap damage + repair"
python3 - <<PY
import struct
f=open("$IMG","rb"); f.seek(4096); sb=f.read(4096)      # superblock = logical block 0 = physical block 1
bb=struct.unpack_from("<Q",sb,24+5*8)[0]
f=open("$IMG","r+b"); f.seek((bb+1)*4096+16); f.write(b"\xde\xad"); f.close()
PY
check "mount refuses damaged bitmap" '! $BIN mount $IMG $MNT 2>/dev/null'
$BIN scrub $IMG --repair | tail -3
check "scrub --repair rebuilds bitmaps" '$BIN scrub $IMG >/dev/null'
mnt; check "usable after repair" '[ "$(ls $MNT/d | wc -l)" = 200 ]'; umnt

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
