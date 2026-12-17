#!/usr/bin/env bash
# Scale tests: lazy inode-table initialisation, bitmap-guided/deep scrub, and scrub memory/time on huge volumes.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
OLD=${OLD:-/tmp/oldrel/target/release/sfs}       # build of the previous release, for the compatibility check
D=/tmp/sfs-scale; MNT=$D/mnt; IMG=$D/a.img
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 100); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mnt(){ $BIN mount "$@" $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ cd /; $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
trap 'cd /; $FU -uz $MNT 2>/dev/null; rm -rf $D' EXIT
rm -rf $D; mkdir -p $MNT
# where the inode table lives (physical block = logical + 1 on a single-device volume)
geom(){ python3 - "$1" <<'PY'
import struct,sys
f=open(sys.argv[1],'rb'); f.seek(4096); sb=f.read(4096)
v=struct.unpack_from('<10Q',sb,24)   # total,inodes,jstart,ib_start,ib_blocks,bb_start,bb_blocks,it_start,it_blocks,data_start
print(v[7]+1, v[8])
PY
}
flip(){ python3 -c "
f=open('$1','r+b'); f.seek($2); b=f.read(1); f.seek($2); f.write(bytes([b[0]^4])); f.close()"; }

echo "== lazy inode table: mkfs no longer zeroes it"
head -c 64M /dev/urandom > $IMG; cp $IMG $D/orig.img
$BIN mkfs -f $IMG >/dev/null
read ITSTART ITBLOCKS <<<"$(geom $IMG)"
DIFF=$(python3 - $IMG $D/orig.img $ITSTART $ITBLOCKS <<'PY'
import sys
a=open(sys.argv[1],'rb'); b=open(sys.argv[2],'rb'); s=int(sys.argv[3]); n=int(sys.argv[4]); d=0
for k in range(n):
    a.seek((s+k)*4096); b.seek((s+k)*4096)
    if a.read(4096)!=b.read(4096): d+=1
print(d)
PY
)
check "mkfs on a used disk left the inode table alone ($DIFF of $ITBLOCKS blocks written: just the root/system inodes)" '[ $DIFF -le 2 ]'
mnt $IMG; cd $MNT
for i in $(seq 120); do echo "file $i" > f$i; done; mkdir -p d/e; for i in $(seq 20); do echo $i > d/e/g$i; done; setfattr -n user.a -v 1 f1
check "files work on a volume whose inode table holds random garbage" '[ "$(cat f77)" = "file 77" ] && [ "$(ls d/e | wc -l)" = 20 ]'
umnt
check "default scrub clean (garbage in free slots is ignored)" '$BIN scrub $IMG 2>&1 | grep -q "filesystem is clean"'
check "deep scrub clean too" '$BIN scrub --deep $IMG 2>&1 | grep -q "filesystem is clean"'
check "...and reports no spurious inode errors" '! $BIN scrub --deep $IMG 2>&1 | grep -qi "CHECKSUM MISMATCH in\|inode [0-9]*: CHECKSUM"'

echo "== re-formatting a used SFS volume must not resurrect its old inodes"
rm -f $IMG; $BIN mkfs -s 64M $IMG >/dev/null
mnt $IMG; cd $MNT; for i in $(seq 80); do echo "old $i" > old$i; done; mkdir olddir; umnt
$BIN mkfs -f $IMG >/dev/null
mnt $IMG; cd $MNT
check "the new filesystem is empty" '[ -z "$(ls -A)" ]'
echo fresh > newfile; umnt
OUT=$($BIN scrub --deep $IMG 2>&1)
check "deep scrub: old valid inodes (different seed) are not mistaken for live ones" 'echo "$OUT" | grep -q "filesystem is clean" && echo "$OUT" | grep -q "0 unmarked"'
echo "$OUT" | grep "inodes," | sed 's/^/    /'

echo "== default (bitmap-guided) vs --deep scrub"
rm -f $IMG; $BIN mkfs -s 64M $IMG >/dev/null
mnt $IMG; cd $MNT; for i in $(seq 30); do echo $i > f$i; done; umnt
read ITSTART ITBLOCKS <<<"$(geom $IMG)"
echo "    bitmap-guided: $($BIN scrub $IMG 2>&1 | grep 'inode scan' | sed 's/scrub: //')"
# forge a perfectly valid inode in a slot the bitmap says is free, in an otherwise empty inode-table block
python3 - $IMG $ITSTART $ITBLOCKS <<'PY'
import sys
f=open(sys.argv[1],'r+b'); s=int(sys.argv[2]); n=int(sys.argv[3])
f.seek((s+0)*4096+1024*3); slot=f.read(1024)                      # a live inode (ino 4) ...
f.seek((s+n-1)*4096+1024*2); f.write(slot)                       # ... copied into the last table block, slot 5
PY
check "default scrub skips blocks with no marked inodes (so it does not see the forged inode)" '$BIN scrub $IMG 2>&1 | grep -q "filesystem is clean"'
OUT=$($BIN scrub --deep $IMG 2>&1)
check "--deep finds the valid-but-unmarked inode" 'echo "$OUT" | grep -q "PROBLEMS FOUND" && echo "$OUT" | grep -q "1 unmarked"'
python3 - $IMG $ITSTART $ITBLOCKS <<'PY'
import sys
f=open(sys.argv[1],'r+b'); s=int(sys.argv[2]); n=int(sys.argv[3]); f.seek((s+n-1)*4096+1024*2); f.write(b'\0'*1024)
PY
check "removing the forged slot makes both scrubs clean again" '$BIN scrub --deep $IMG 2>&1 | grep -q "filesystem is clean"'
flip $IMG $(( (ITSTART)*4096 + 1024*3 + 20 ))
OUT=$($BIN scrub $IMG 2>&1)
check "a bit flipped in an ALLOCATED inode is caught by the default scrub" 'echo "$OUT" | grep -q "inode 4: CHECKSUM MISMATCH"'

echo "== RAID 1 healing of an inode block that has stale neighbours (non-fresh devices)"
head -c 64M /dev/urandom > $D/m1.img; head -c 64M /dev/urandom > $D/m2.img
$BIN mkfs -f -r 1 $D/m1.img $D/m2.img >/dev/null
$BIN mount $D/m1.img $D/m2.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT; for i in $(seq 20); do echo $i > f$i; done; umnt
read ITSTART ITBLOCKS <<<"$(geom $D/m1.img)"
flip $D/m1.img $(( ITSTART*4096 + 512*0 + 33 ))       # root inode, member 0 (the neighbours in that block are random garbage)
$BIN mount $D/m1.img $D/m2.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT
check "directory listing works: root inode healed from the mirror" '[ "$(ls | wc -l)" = 20 ]'
umnt
check "...and the heal was logged" 'grep -q "repaired from redundancy" $D/log'
check "mirrors identical again, scrub clean" '$BIN scrub --deep $D/m1.img $D/m2.img 2>&1 | grep -q "filesystem is clean"'
rm -f $D/m1.img $D/m2.img

echo "== images made by the previous release (inode checksums unseeded) still work"
if [ -x $OLD ]; then
  rm -f $IMG; $OLD mkfs -s 64M $IMG >/dev/null
  $OLD mount $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT; for i in $(seq 40); do echo "legacy $i" > l$i; done; mkdir ld; setfattr -n user.k -v v l1; umnt
  check "current build mounts it and reads the data" 'mnt $IMG; cd $MNT; [ "$(cat l33)" = "legacy 33" ] && [ "$(getfattr -n user.k --only-values l1)" = v ]; r=$?; echo more > new1; umnt; [ $r = 0 ]'
  check "deep scrub of the legacy image is clean after new writes" '$BIN scrub --deep $IMG 2>&1 | grep -q "filesystem is clean"'
else echo "  SKIP: previous-release binary not available"; fi

echo "== scrub on huge volumes (memory and time)"
for S in 12T 8T 4T 2T; do if truncate -s $S $D/huge.img 2>/dev/null; then HUGE=$S; break; fi; done
echo "  using a $HUGE sparse volume"
$BIN mkfs -f $D/huge.img >/dev/null
$BIN mount $D/huge.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT
dd if=/dev/urandom of=data bs=1M count=64 conv=fsync status=none; mkdir -p x; for i in $(seq 100); do echo $i > x/f$i; done
python3 -c "
import os; fd=os.open('far',os.O_RDWR|os.O_CREAT); os.pwrite(fd,b'far',3000<<30)"
umnt
read S RSS <<<"$(python3 - $BIN $D/huge.img <<'PY'
import subprocess,sys,time,resource
t=time.time(); p=subprocess.run([sys.argv[1],'scrub',sys.argv[2]],capture_output=True,text=True)
print("%.1f %d"%(time.time()-t, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss//1024))
PY
)"
echo "    default scrub of the $HUGE volume: ${S}s, peak RSS ${RSS} MiB"
check "default scrub completes (it aborted with a 16 GiB allocation before) and is clean" '$BIN scrub $D/huge.img 2>&1 | grep -q "filesystem is clean"'
check "scrub memory stays far below 1 GiB per TiB (peak ${RSS} MiB)" '[ "${RSS:-99999}" -lt 1500 ]'
check "default scrub of a mostly empty huge volume takes seconds, not minutes (${S}s)" '[ "${S%.*}" -lt 60 ]'
DS=$(python3 - $BIN $D/huge.img <<'PY'
import subprocess,sys,time
t=time.time(); p=subprocess.run([sys.argv[1],'scrub','--deep',sys.argv[2]],capture_output=True,text=True,timeout=250)
print("%.0f"%(time.time()-t), "clean" if "filesystem is clean" in p.stdout else "NOT-CLEAN")
PY
)
echo "    --deep scrub of the same volume: $DS"
check "--deep scrub of the huge volume completes clean" 'echo "$DS" | grep -q clean'
rm -f $D/huge.img

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
