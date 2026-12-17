#!/usr/bin/env bash
# RAID 5 creation without a parity scan: proves that stale parity on used disks can never lose or corrupt data.
# Everything runs on disks full of random garbage (so unwritten stripes have junk data AND junk parity), and every
# byte read back is compared against a reference copy kept outside the filesystem.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-r5init; MNT=$D/mnt; REF=$D/ref; PAY=$D/pay
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 100); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mnt(){ $BIN mount "$@" $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ cd /; $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
same(){ diff -r $REF $MNT >/dev/null 2>&1; }
both(){ (cd $MNT && "$@") && (cd $REF && "$@"); }       # apply the same operation to the filesystem and to the reference
trap 'cd /; $FU -uz $MNT 2>/dev/null; rm -rf $D' EXIT
rm -rf $D; mkdir -p $MNT $REF $PAY
for i in 1 2 3 4 5 6; do head -c $((i*3000000+777)) /dev/urandom > $PAY/p$i; done
junk(){ for m in a b c; do head -c 64M /dev/urandom > $D/$m.img; done; }
members="$D/a.img $D/b.img $D/c.img"

echo "== creation is instant on used disks"
junk
S=$(date +%s.%N); OUT=$($BIN mkfs -f -r 5 $members 2>&1); E=$(date +%s.%N)
T=$(python3 -c "print(round($E-$S,2))")
echo "    mkfs -r 5 on three used 64 MiB disks: ${T}s   ($(echo "$OUT" | grep 'not pre-initialised' | cut -c1-60))"
check "mkfs does not scan the array by default" 'echo "$OUT" | grep -q "not pre-initialised"'
check "…and finishes in well under a second (${T}s)" 'python3 -c "import sys; sys.exit(0 if $T < 2 else 1)"'

echo "== healthy operation on garbage stripes"
mnt $members
both cp $PAY/p1 big1; both cp $PAY/p5 big5; both mkdir d; for i in 1 2 3 4 5 6 7 8 9 10; do both sh -c "head -c $((i*1531)) $PAY/p2 > d/s$i"; done
both dd if=$PAY/p3 of=big1 bs=4k seek=37 count=300 conv=notrunc status=none          # partial-stripe overwrites
both dd if=$PAY/p4 of=big5 bs=1000 seek=123 count=900 conv=notrunc status=none       # unaligned
check "writes read back exactly" 'same'
umnt
check "scrub: every stripe that holds data has consistent parity" '$BIN scrub $members 2>&1 | grep -q "filesystem is clean"'

echo "== degraded writes into never-written stripes (the one path that trusts old parity), then rebuild, then lose a DIFFERENT member"
mv $D/b.img $D/b.away
mnt --degraded $D/a.img $D/c.img
check "degraded: existing data readable (reconstructed)" 'same'
both cp $PAY/p6 new6; both mkdir e; both cp $PAY/p2 e/x; both dd if=$PAY/p1 of=big5 bs=4k seek=500 count=200 conv=notrunc status=none
check "degraded: new data and overwrites read back exactly" 'same'
umnt
rm -f $D/b.img; head -c 64M /dev/zero > $D/b.img; $BIN rebuild $D/b.img $D/a.img $D/c.img >/dev/null
check "after rebuild: everything intact" 'mnt $members; same; r=$?; umnt; [ $r = 0 ]'
check "after rebuild: scrub clean" '$BIN scrub $members 2>&1 | grep -q "filesystem is clean"'
for victim in a b c; do
  mv $D/$victim.img $D/$victim.away; others=$(ls $D/[abc].img)
  mnt --degraded $others
  check "member $victim lost: ALL data (incl. degraded-era writes) reconstructs byte-exact" 'same'
  both sh -c "echo after-$victim > mark-$victim"; umnt
  head -c 64M /dev/zero > $D/$victim.img; $BIN rebuild $D/$victim.img $others >/dev/null; rm -f $D/$victim.away
  check "member $victim rebuilt: data intact and scrub clean" 'mnt $members; same; r=$?; umnt; [ $r = 0 ] && $BIN scrub $members 2>&1 | grep -q "filesystem is clean"'
done

echo "== crash (kill -9) mid-write, parity resync at next mount, then lose a member"
mnt $members
( cd $MNT; for i in $(seq 1 25); do dd if=$PAY/p$((i%6+1)) of=w$i bs=1M conv=fsync status=none && echo $i >> $D/acked; done ) 2>/dev/null &   # acknowledged = fsync returned
sleep 0.5; kill -9 $MPID; wait 2>/dev/null; $FU -uz $MNT 2>/dev/null; sleep 0.3
ACKED=$(wc -l < $D/acked 2>/dev/null || echo 0); echo "    daemon killed after $ACKED acknowledged files"
check "status shows the array was not cleanly unmounted" '$BIN status $members | grep -q UNCLEAN'
mnt $members
check "mount re-synchronised parity" 'grep -q "re-synchronising" $D/log'
GOOD=1; for i in $(seq 1 $ACKED); do cmp -s $PAY/p$((i%6+1)) $MNT/w$i || GOOD=0; done
check "all $ACKED acknowledged files intact after the crash" '[ $GOOD = 1 ]'
umnt
mv $D/c.img $D/c.away; mnt --degraded $D/a.img $D/b.img
GOOD=1; for i in $(seq 1 $ACKED); do cmp -s $PAY/p$((i%6+1)) $MNT/w$i || GOOD=0; done
check "…and still intact with a member lost afterwards" '[ $GOOD = 1 ]'
umnt; mv $D/c.away $D/c.img

echo "== --init-parity: the explicit full scan (parallel, batched)"
junk; rm -rf $REF/* ; 
S=$(date +%s.%N); OUT=$($BIN mkfs -f -r 5 --init-parity $members 2>&1); E=$(date +%s.%N)
echo "    full parity scan of three used 64 MiB disks: $(python3 -c "print(round($E-$S,2))")s   ($(echo "$OUT" | grep 'parity initialised' | sed 's/^sfs: //'))"
check "--init-parity scans and corrects the stripes" 'echo "$OUT" | grep -q "parity initialised ([1-9][0-9]* stripe"'
mnt $members; both cp $PAY/p4 q; check "array works after a full init" 'same'; umnt
mv $D/b.img $D/b.away; mnt --degraded $D/a.img $D/c.img; check "…and reads back with a member lost" 'same'; umnt

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
