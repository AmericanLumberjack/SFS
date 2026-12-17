#!/usr/bin/env bash
# RAID 6 (double parity): creation rules, every 1- and 2-member loss, writes while degraded, rebuild of two members,
# silent corruption of data / P / Q, parity resync after a crash.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-raid6; MNT=$D/mnt
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 80); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mnt(){ $BIN mount "$@" $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
flipbit(){ python3 - "$1" "$2" <<'PY'
import sys
f=open(sys.argv[1],"r+b"); f.seek(int(sys.argv[2])); b=f.read(1); f.seek(int(sys.argv[2])); f.write(bytes([b[0]^0x08])); f.close()
PY
}
trap 'umnt; rm -rf $D' EXIT
rm -rf $D; mkdir -p $MNT
N=5
imgs(){ local out=(); for i in $(seq 0 $((N-1))); do out+=($D/d$i.img); done; echo "${out[@]}"; }
# members except the ones listed
without(){ local out=(); for i in $(seq 0 $((N-1))); do local skip=0; for x in "$@"; do [ $x = $i ] && skip=1; done; [ $skip = 0 ] && out+=($D/d$i.img); done; echo "${out[@]}"; }
mk(){ rm -f $D/d*.img $D/n*.img; $BIN mkfs -f -r 6 -L r6 -s 40M $(imgs) >/dev/null 2>$D/mk.err; }

echo "== creation rules"
check "raid6 with 3 devices is refused" '! $BIN mkfs -f -r 6 -s 20M $D/x1.img $D/x2.img $D/x3.img 2>/dev/null'
check "raid6 with 4 devices is accepted" '$BIN mkfs -f -r 6 -s 20M $D/x1.img $D/x2.img $D/x3.img $D/x4.img >/dev/null 2>&1'
check "status shows raid6 and 4 members" '$BIN status $D/x1.img $D/x2.img $D/x3.img $D/x4.img | grep -q "volume: raid6  members: 4"'
rm -f $D/x*.img
mk
check "5-member raid6: usable size is 3 data members" '$BIN status $(imgs) | grep -q "size: 1[0-9][0-9] MiB"'

populate(){ mk; mnt $(imgs)
  head -c 5000000 /dev/urandom > $MNT/big; cp $MNT/big $D/big.ref
  for i in $(seq 1 60); do echo "small file $i $RANDOM" > $MNT/s$i; done; (cd $MNT && sha256sum s* > $D/small.sums)
  mkdir $MNT/dir; head -c 777777 /dev/urandom > $MNT/dir/odd; cp $MNT/dir/odd $D/odd.ref
  umnt; }
readall(){ cmp $MNT/big $D/big.ref && cmp $MNT/dir/odd $D/odd.ref && (cd $MNT && sha256sum -c $D/small.sums >/dev/null); }

echo "== data survives"
populate
check "scrub is clean (P and Q consistent where data lives)" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'
check "files read back" 'mnt $(imgs); readall; r=$?; umnt; [ $r = 0 ]'

echo "== any single member lost"
for lost in 0 1 2 3 4; do
  populate
  check "member $lost missing: everything readable" 'mnt --degraded $(without $lost); readall; r=$?; umnt; [ $r = 0 ]'
done

echo "== any two members lost (all 10 pairs)"
for a in 0 1 2 3 4; do for b in $(seq $((a+1)) 4); do
  populate
  check "members $a and $b missing: everything readable" 'mnt --degraded $(without $a $b); readall; r=$?; umnt; [ $r = 0 ]'
done; done
check "three members missing: refused" '! $BIN mount --degraded $(without 0 1 2) $MNT 2>/dev/null'

populate
echo "== writing while two members are down, then rebuilding both"
mnt --degraded $(without 1 3)
head -c 3000000 /dev/urandom > $MNT/while_degraded; cp $MNT/while_degraded $D/wd.ref
echo changed > $MNT/s7; echo changed > $D/s7.new
dd if=/dev/urandom of=$MNT/big bs=4k count=50 seek=100 conv=notrunc status=none; cp $MNT/big $D/big.ref
(cd $MNT && sha256sum s* > $D/small.sums)
umnt
check "degraded data is intact after remount" 'mnt --degraded $(without 1 3); cmp $MNT/while_degraded $D/wd.ref && cmp $MNT/big $D/big.ref; r=$?; umnt; [ $r = 0 ]'
check "the stale members are recognised as out of date (not trusted if given back)" '$BIN status $(imgs) 2>&1 | grep -c "STALE" | grep -qE "^[12]$"'
rm -f $D/n1.img $D/n3.img; truncate -s 40M $D/n1.img $D/n3.img
check "rebuild both members onto two new devices" '$BIN rebuild -f --with $D/n1.img --with $D/n3.img $(without 1 3) 2>&1 | grep -q "rebuilt"'
NEW=($D/d0.img $D/n1.img $D/d2.img $D/n3.img $D/d4.img)
check "full array scrubs clean after rebuild" '$BIN scrub ${NEW[@]} 2>&1 | grep -q "filesystem is clean"'
check "every file identical after rebuild (using ONLY the rebuilt members + 3 originals)" 'mnt ${NEW[@]}; cmp $MNT/while_degraded $D/wd.ref && cmp $MNT/big $D/big.ref && (cd $MNT && sha256sum -c $D/small.sums >/dev/null); r=$?; umnt; [ $r = 0 ]'
check "...and again with the originally-surviving members 0 and 2 removed" 'mnt --degraded $D/n1.img $D/n3.img $D/d4.img; cmp $MNT/while_degraded $D/wd.ref && cmp $MNT/big $D/big.ref; r=$?; umnt; [ $r = 0 ]'

echo "== silent corruption"
mk; mnt $(imgs); python3 -c "
open('$MNT/marker','wb').write(b'MARKER-RAID6-0123456789'*400)"; cp $MNT/marker $D/marker.ref; umnt
FIRST=$(for i in 0 1 2 3 4; do o=$(grep -abo MARKER-RAID6 $D/d$i.img | head -1 | cut -d: -f1); [ -n "$o" ] && echo "$i $o" && break; done)
MI=${FIRST% *}; MO=${FIRST#* }
check "flip a bit in the marker's data block" '[ -n "$FIRST" ]'
flipbit $D/d$MI.img $((MO+9))
check "scrub reports the damage as recoverable" '! $BIN scrub $(imgs) >/dev/null 2>&1 && $BIN scrub $(imgs) 2>&1 | grep -qE "recoverable|CHECKSUM"'
check "scrub --repair heals it" '$BIN scrub --repair $(imgs) >/dev/null 2>&1; $BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'
check "marker content correct after repair" 'mnt $(imgs); cmp $MNT/marker $D/marker.ref; r=$?; umnt; [ $r = 0 ]'
echo "  -- damaged data block AND a member missing at the same time"
flipbit $D/d$MI.img $((MO+9))
OTHER=$(( (MI+1) % N ))
check "recovers through Reed-Solomon even though another member is gone" 'mnt --degraded $(without $OTHER); cmp $MNT/marker $D/marker.ref; r=$?; umnt; [ $r = 0 ]'
echo "  -- stale P / Q parity in a used stripe"
mk; mnt $(imgs); head -c 200000 /dev/urandom > $MNT/f; umnt
python3 - "$D" > $D/hit <<'PY'
import sys
D=sys.argv[1]
for r in range(8):
    pass
PY
# parity rows rotate; corrupt every member at the offset of the row that holds data and see that scrub notices
OFFS=$(python3 - <<PY
import os
# find a 4 KiB block position that differs between members only through parity: use the first written row (row 0 starts at block 1 of each member)
print(4096*1)
PY
)
flipbit $D/d$(( (N-1) % N )).img $OFFS   # row 0: P is on member N-1 (P = n-1-(row%n))
check "scrub detects a stale P in a used stripe" '$BIN scrub $(imgs) 2>&1 | grep -qE "[1-9][0-9]* parity inconsistenc"'
$BIN scrub --repair $(imgs) >/dev/null 2>&1
check "repair fixes it" '$BIN scrub $(imgs) 2>&1 | grep -q "0 parity inconsistenc"'
flipbit $D/d0.img $OFFS   # row 0: Q is on member 0 (q = (p+1)%n)
check "scrub detects a stale Q in a used stripe" '$BIN scrub $(imgs) 2>&1 | grep -qE "[1-9][0-9]* parity inconsistenc"'
$BIN scrub --repair $(imgs) >/dev/null 2>&1
check "repair fixes it" '$BIN scrub $(imgs) 2>&1 | grep -q "0 parity inconsistenc"'

echo "== crash recovery"
mk; mnt $(imgs); head -c 4000000 /dev/urandom > $D/c1.ref; dd if=$D/c1.ref of=$MNT/c1 bs=1M conv=fsync status=none
kill -9 $MPID 2>/dev/null; $FU -uz $MNT 2>/dev/null; wait $MPID 2>/dev/null; sleep 0.5
check "mount after kill -9 resynchronises parity and serves the data" 'mnt $(imgs); cmp $MNT/c1 $D/c1.ref; r=$?; umnt; [ $r = 0 ]'
check "scrub clean afterwards" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
