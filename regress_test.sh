#!/usr/bin/env bash
# Regression tests for bugs fixed in 0.6.1 and 1.0.1:
#  * a huge copy_file_range (reflinked or plain) overflowed the journal: a crash then left the volume unmountable
#  * a volume could be mounted read-write twice, and scrub/rebuild ran under a live mount
#  * scrub never compared the mirror copies of inode-table blocks, so a rotted copy survived until the good one was lost
#  * on RAID 6, healing a block whose P was also bad rewrote the data and left the parity wrong
#  1.0.1 (snapshots):
#  * a crash while snapshotting a big file left a snapshot that looked complete but was torn (wrong refcounts)
#  * a snapshot of a tree with more than ~4096 directories panicked the daemon's control thread
#  * RENAME_EXCHANGE could swap files into a read-only snapshot, and exchanging a directory with one inside a snapshot
#    hung the whole filesystem (endless loop under the filesystem lock); /.snapshots itself could be renamed away
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=${D:-/tmp/sfs-regress}
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok()   { echo "  PASS: $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitm(){ for i in $(seq 50); do mountpoint -q $1 && return 0; sleep 0.1; done; return 1; }
rm -rf $D; mkdir -p $D/m $D/m2 $D/run
export SFS_RUNDIR=$D/run

echo "== large copy_file_range stays crash-consistent"
$BIN mkfs -f $D/base.img 2G >/dev/null || exit 1
$BIN mount $D/base.img $D/m >/dev/null 2>&1 & P=$!; waitm $D/m
dd if=/dev/urandom of=$D/m/src bs=1M count=500 status=none; sync; $FU -u $D/m; wait $P 2>/dev/null
for mode in reflink plain; do
  allok=yes
  for n in 1 2 3; do
    cp --sparse=always $D/base.img $D/t.img
    SFS_FAULT=after_journal SFS_FAULT_N=$n $BIN mount $D/t.img $D/m >$D/log 2>&1 & P=$!; waitm $D/m
    python3 -I - "$D/m" "$mode" <<'EOF' >/dev/null 2>&1
import os, sys
m, mode = sys.argv[1], sys.argv[2]
s = os.open(m + '/src', os.O_RDONLY); d = os.open(m + '/dst', os.O_WRONLY | os.O_CREAT, 0o644)
try:
    if mode == 'reflink': os.copy_file_range(s, d, 500 << 20)
    else: os.copy_file_range(s, d, 500 << 20, 1, 0)   # unaligned: copied, not shared
    os.fsync(d)
except OSError: pass
EOF
    $FU -u $D/m 2>/dev/null; wait $P 2>/dev/null
    grep -q 'exceeds the journal' $D/log && allok=no
    $BIN mount $D/t.img $D/m >/dev/null 2>&1 & P=$!
    if waitm $D/m; then $FU -u $D/m; wait $P 2>/dev/null; else allok=no; fi
    $BIN scrub $D/t.img >/dev/null 2>&1 || allok=no
  done
  check "$mode copy of 500 MiB: crash in any of the first commits leaves a mountable, scrub-clean volume" '[ $allok = yes ]'
done
$BIN mount $D/base.img $D/m >$D/log 2>&1 & P=$!; waitm $D/m
python3 -I -c "import os; s=os.open('$D/m/src',os.O_RDONLY); d=os.open('$D/m/dst',os.O_WRONLY|os.O_CREAT,0o644); n=0
while True:
    k=os.copy_file_range(s,d,1<<31)
    if k==0: break
    n+=k
os.fsync(d)"
check "the reflinked copy is complete and identical" 'cmp -s $D/m/src $D/m/dst'
check "no transaction outgrew the journal" '! grep -q "exceeds the journal" $D/log'
$FU -u $D/m; wait $P 2>/dev/null
check "scrub clean afterwards" '$BIN scrub $D/base.img >/dev/null 2>&1'

echo "== a volume has one writer at a time"
$BIN mount $D/base.img $D/m >/dev/null 2>&1 & P=$!; waitm $D/m
$BIN mount $D/base.img $D/m2 >$D/log2 2>&1 & P2=$!
if waitm $D/m2; then bad "second read-write mount refused"; $FU -u $D/m2; else check "second read-write mount refused" 'grep -q "in use" $D/log2'; fi
wait $P2 2>/dev/null
ln -sf $BIN $D/fsck.sfs
check "fsck.sfs (which does not ask the daemon) refuses a mounted volume" '! $D/fsck.sfs -y $D/base.img >$D/fl 2>&1 && grep -q "in use" $D/fl'
check "an offline snapshot is refused when the daemon cannot be reached" '! SFS_RUNDIR=$D/elsewhere $BIN snapshot create x $D/base.img >$D/fl 2>&1 && grep -q "in use" $D/fl'
check "mkfs refuses a mounted image (and leaves it untouched)" '! $BIN mkfs -f -s 64M $D/base.img >/dev/null 2>&1 && [ $(stat -c %s $D/base.img) = $((2<<30)) ]'
check "sfs status still works on a mounted volume" '$BIN status $D/base.img >/dev/null 2>&1'
$BIN mount -o ro $D/base.img $D/m2 >/dev/null 2>&1 & P2=$!
check "a read-only mount alongside is allowed" 'waitm $D/m2 && cmp -s $D/m/src $D/m2/src'
$FU -u $D/m2; wait $P2 2>/dev/null; $FU -u $D/m; wait $P 2>/dev/null
check "after unmounting, scrub works again" '$BIN scrub $D/base.img >/dev/null 2>&1'
check "df's available space leaves out the metadata reserve" '$BIN mount $D/base.img $D/m >/dev/null 2>&1 & P=$!; waitm $D/m; read -r fr av <<< "$(stat -f -c "%f %a" $D/m)"; $FU -u $D/m; wait $P 2>/dev/null; [ $(( fr - av )) = 256 ]'

echo "== RAID 1: rot in the second mirror's copy of an inode-table block"
$BIN mkfs -f -r 1 -s 64M $D/r0 $D/r1 >/dev/null
$BIN mount $D/r0 $D/r1 $D/m >/dev/null 2>&1 & P=$!; waitm $D/m
echo hello > $D/m/f; sync; $FU -u $D/m; wait $P 2>/dev/null
IT=$(python3 -I -c "
t=(64<<20)//4096-2; cap=min(t*4, max(t, 1<<31)); ino=((max(t//16,64))+7)//8*8; B=508*64
print(1+1024+(-(-ino//B))+(-(-cap//B)))")   # the block bitmap is laid out for the default --grow-limit (4x)
printf '\xff\xff\xff\xff' | dd of=$D/r1 bs=1 seek=$(( (1+IT)*4096 + 100 )) conv=notrunc status=none
check "scrub reports the inconsistent copy" '! $BIN scrub $D/r0 $D/r1 >/dev/null 2>&1'
$BIN scrub --repair $D/r0 $D/r1 >/dev/null 2>&1
mv $D/r0 $D/r0.lost
check "after scrub --repair the second mirror alone is intact" '$BIN scrub $D/r1 >/dev/null 2>&1'
$BIN mount --degraded $D/r1 $D/m >/dev/null 2>&1 & P=$!
check "...and mounts with the file readable" 'waitm $D/m && [ "$(cat $D/m/f)" = hello ]'
$FU -u $D/m; wait $P 2>/dev/null

echo "== RAID 6: a read that heals through Q also repairs P"
rm -f $D/s[0-4]; $BIN mkfs -f -r 6 --chunk 4 -s 64M $D/s0 $D/s1 $D/s2 $D/s3 $D/s4 >/dev/null
$BIN mount $D/s0 $D/s1 $D/s2 $D/s3 $D/s4 $D/m >/dev/null 2>&1 & P=$!; waitm $D/m
python3 -I -c "open('$D/m/f','wb').write(b'SFSPATTERN-0123456789'*195)"; sync; $FU -u $D/m; wait $P 2>/dev/null
# find the member holding the data block, the stripe row, then that row's P member (left-symmetric, n=5)
LOC=$(python3 -I - $D <<'EOF'
import sys
d = sys.argv[1]
for m in range(5):
    b = open(f'{d}/s{m}', 'rb').read()
    o = b.find(b'SFSPATTERN-0123456789')
    if o >= 0 and o % 4096 == 0:
        k = o // 4096 - 1; p = 4 - (k % 5); print(m, p, o); break
EOF
)
set -- $LOC
for mm in $1 $2; do printf 'ROTROTROT' | dd of=$D/s$mm bs=1 seek=$(( $3 + 50 )) conv=notrunc status=none; done
$BIN mount $D/s0 $D/s1 $D/s2 $D/s3 $D/s4 $D/m >/dev/null 2>&1 & P=$!; waitm $D/m
check "file reads back correctly (rebuilt from Q)" 'head -c 21 $D/m/f | grep -q SFSPATTERN'
$FU -u $D/m; wait $P 2>/dev/null
check "afterwards scrub finds data and both parities consistent" '$BIN scrub $D/s0 $D/s1 $D/s2 $D/s3 $D/s4 >/dev/null 2>&1'

echo "== snapshots"
$BIN mkfs -f $D/s.img 2G >/dev/null
$BIN mount $D/s.img $D/m >/dev/null 2>&1 & P=$!; waitm $D/m
dd if=/dev/urandom of=$D/big.src bs=1M count=400 status=none; cp $D/big.src $D/m/big; sync; $FU -u $D/m; wait $P 2>/dev/null
allok=yes
for n in 1 2 3; do
  cp --sparse=always $D/s.img $D/t.img
  SFS_FAULT=after_journal SFS_FAULT_N=$n $BIN mount $D/t.img $D/m >$D/log 2>&1 & P=$!; waitm $D/m
  $BIN snapshot create s1 $D/t.img >/dev/null 2>&1
  $FU -u $D/m 2>/dev/null; wait $P 2>/dev/null
  grep -q 'exceeds the journal' $D/log && allok=no
  $BIN mount $D/t.img $D/m >/dev/null 2>&1 & P=$!
  if waitm $D/m; then cmp -s $D/m/big $D/big.src || allok=no; $FU -u $D/m; wait $P 2>/dev/null; else allok=no; fi
  $BIN scrub $D/t.img >/dev/null 2>&1 || allok=no
done
check "crash in any commit of a 400 MiB snapshot: mountable, live file intact, scrub clean" '[ $allok = yes ]'
$BIN mount $D/s.img $D/m >$D/log 2>&1 & P=$!; waitm $D/m
python3 -I - "$D/m" <<'PY'
import os, sys
for i in range(4500): os.makedirs(sys.argv[1] + '/d%d/e' % i)
PY
check "snapshot of 9000 directories completes" '$BIN snapshot create many $D/s.img >/dev/null 2>&1 && [ $(ls $D/m/.snapshots/many | wc -l) = 4501 ] && cmp -s $D/m/.snapshots/many/big $D/big.src'
check "no transaction outgrew the journal" '! grep -q "exceeds the journal" $D/log'
XCH='import ctypes, sys; l = ctypes.CDLL(None, use_errno=True); sys.exit(0 if l.renameat2(-100, sys.argv[1].encode(), -100, sys.argv[2].encode(), 2) == 0 else ctypes.get_errno())'
echo new > $D/m/g
check "RENAME_EXCHANGE cannot swap a file into a snapshot" 'timeout 10 python3 -I -c "$XCH" $D/m/g $D/m/.snapshots/many/big; [ $? = 30 ] && cmp -s $D/m/.snapshots/many/big $D/big.src'
check "exchanging a directory with one in a snapshot is refused (and does not hang)" 'timeout 10 python3 -I -c "$XCH" $D/m/d1 $D/m/.snapshots/many/d2/e; [ $? = 30 ]'
check "/.snapshots cannot be renamed away" '! mv -T $D/m/.snapshots $D/m/elsewhere 2>/dev/null && [ -d $D/m/.snapshots/many ]'
check "deleting the snapshot works" '$BIN snapshot delete many $D/s.img >$D/dl 2>&1 && sleep 1.5 && [ ! -e $D/m/.snapshots/many ] && cmp -s $D/m/big $D/big.src'
$FU -u $D/m; wait $P 2>/dev/null
check "scrub clean at the end" '$BIN scrub $D/s.img >/dev/null 2>&1'

rm -rf $D
echo "passed=$pass failed=$fail"
[ $fail = 0 ]
