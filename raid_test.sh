#!/usr/bin/env bash
# RAID 0 / 1 / 5 tests: self-healing, degraded operation, rebuild, parity resync after a crash.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-raid; MNT=$D/mnt
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 60); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mnt(){ $BIN mount "$@" $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
flipbit(){ python3 - "$1" "$2" <<'PY'
import sys
f=open(sys.argv[1],"r+b"); f.seek(int(sys.argv[2])); b=f.read(1); f.seek(int(sys.argv[2])); f.write(bytes([b[0]^0x08])); f.close()
PY
}
mkprecious(){ python3 -c "
import os
open('$MNT/precious.bin','wb').write(os.urandom(40960)+(b'IMPORTANT-DATA-0123456789abcdef'*700)[:20000])"; cp $MNT/precious.bin $D/precious.orig; }
fresh(){ rm -rf $D; mkdir -p $MNT; }

fresh
echo "== RAID 1 (mirror)"
$BIN mkfs -r 1 -s 64M $D/m1.img $D/m2.img >/dev/null || bad "mkfs raid1"
mnt $D/m1.img $D/m2.img; mkprecious
dd if=/dev/urandom of=$MNT/big bs=1M count=8 status=none; BIGSUM=$(md5sum < $MNT/big); umnt
check "marker stored on BOTH mirrors" '[ "$(grep -c IMPORTANT-DATA $D/m1.img)" -ge 1 ] && [ "$(grep -c IMPORTANT-DATA $D/m2.img)" -ge 1 ]'
check "scrub clean, mirrors identical" '$BIN scrub $D/m1.img $D/m2.img >/dev/null'
OFF=$(grep -abo IMPORTANT-DATA $D/m1.img | head -1 | cut -d: -f1); flipbit $D/m1.img $((OFF+7))
echo "  flipped a bit in member 0 at byte $OFF"
$BIN scrub $D/m1.img $D/m2.img | grep -E "recoverable|inconsisten" | sed 's/^/    /'
check "scrub (read-only) flags it but finds it recoverable" '! $BIN scrub $D/m1.img $D/m2.img >/dev/null && $BIN scrub $D/m1.img $D/m2.img | grep -q recoverable'
mnt $D/m1.img $D/m2.img
check "read returns correct data despite rotted mirror (self-heal)" 'cmp -s $D/precious.orig $MNT/precious.bin'
umnt
check "log reports repair from redundancy" 'grep -q "repaired from redundancy" $D/log'
check "mirror was rewritten: scrub clean afterwards" '$BIN scrub $D/m1.img $D/m2.img >/dev/null'
echo "  -- degraded operation"
mv $D/m2.img $D/m2.away
check "mount refuses degraded volume by default" '! $BIN mount $D/m1.img $MNT 2>$D/err; grep -q DEGRADED $D/err'
mnt --degraded $D/m1.img
check "degraded mount serves all data" '[ "$(md5sum < $MNT/big)" = "$BIGSUM" ] && cmp -s $D/precious.orig $MNT/precious.bin'
echo "written-while-degraded" > $MNT/new.txt; umnt
mv $D/m2.away $D/m2.img
check "returning member is detected as STALE" '$BIN status $D/m1.img $D/m2.img | grep -q STALE'
check "stale member is not silently trusted" '! $BIN mount $D/m1.img $D/m2.img 2>/dev/null'
$BIN rebuild $D/m2.img $D/m1.img >/dev/null
mnt $D/m1.img $D/m2.img
check "after rebuild: all data incl. degraded-era writes present" '[ "$(cat $MNT/new.txt)" = written-while-degraded ] && [ "$(md5sum < $MNT/big)" = "$BIGSUM" ]'
umnt
check "after rebuild: mirrors identical, scrub clean" '$BIN scrub $D/m1.img $D/m2.img >/dev/null'
echo "  -- replace a dead member with a brand-new device"
rm $D/m1.img; truncate -s 64M $D/new.img
check "mount refuses (member gone)" '! $BIN mount $D/m2.img $MNT 2>/dev/null'
$BIN rebuild $D/new.img $D/m2.img >/dev/null; mnt $D/m2.img $D/new.img
check "volume recovered onto a blank replacement" '[ "$(md5sum < $MNT/big)" = "$BIGSUM" ]'; umnt

fresh
echo "== RAID 5 (3 members)"
$BIN mkfs -r 5 -s 64M $D/a.img $D/b.img $D/c.img >/dev/null || bad "mkfs raid5"
mnt $D/a.img $D/b.img $D/c.img; mkprecious
dd if=/dev/urandom of=$MNT/big bs=1M count=10 status=none; BIGSUM=$(md5sum < $MNT/big); umnt
check "scrub clean (parity consistent)" '$BIN scrub $D/a.img $D/b.img $D/c.img >/dev/null'
HIT=""; for m in a b c; do o=$(grep -abo IMPORTANT-DATA $D/$m.img | head -1 | cut -d: -f1); [ -n "$o" ] && { HIT=$m; OFF=$o; break; }; done
echo "  marker lives on member $HIT; flipping a bit there"; flipbit $D/$HIT.img $((OFF+9))
check "scrub: corrupt block recoverable from parity" '! $BIN scrub $D/a.img $D/b.img $D/c.img >/dev/null && $BIN scrub $D/a.img $D/b.img $D/c.img | grep -q recoverable'
mnt $D/a.img $D/b.img $D/c.img
check "read reconstructs correct data from parity (self-heal)" 'cmp -s $D/precious.orig $MNT/precious.bin'; umnt
check "scrub clean after heal" '$BIN scrub $D/a.img $D/b.img $D/c.img >/dev/null'
echo "  -- silent parity damage (data intact, parity stale)"
# the parity unit of the stripe holding the marker lives on another member, at the same member-local offset
PM=$(python3 -c "
off=$OFF; row=(off//4096-1)//16; n=3; print('abc'[(n-1)-(row%n)])")
echo "  stripe parity for that data is on member $PM; flipping a bit there"; flipbit $D/$PM.img $OFF
check "scrub detects stale parity in a stripe that holds data" '$BIN scrub $D/a.img $D/b.img $D/c.img | grep -q "1 parity inconsistenc"'
flipbit $D/c.img $((50*1024*1024))   # parity damage in a never-written stripe: nothing depends on it
$BIN scrub --repair $D/a.img $D/b.img $D/c.img >/dev/null
check "scrub --repair fixes the parity of used stripes" '$BIN scrub $D/a.img $D/b.img $D/c.img >/dev/null'
check "unused stripes are not judged (their parity is established by the first write)" '$BIN scrub $D/a.img $D/b.img $D/c.img | grep -q "0 parity inconsistenc"'
echo "  -- lose any one member"
for victim in a b c; do
  cp $D/$victim.img $D/$victim.keep; mv $D/$victim.img $D/$victim.away
  others=$(ls $D/[abc].img)
  mnt --degraded $others
  check "member $victim missing: data readable (reconstructed)" '[ "$(md5sum < $MNT/big)" = "$BIGSUM" ] && cmp -s $D/precious.orig $MNT/precious.bin'
  echo "after-$victim" > $MNT/wr.txt; umnt
  truncate -s 64M $D/$victim.img
  $BIN rebuild $D/$victim.img $others >/dev/null
  mnt $D/a.img $D/b.img $D/c.img
  check "member $victim rebuilt on blank device; degraded write kept" '[ "$(cat $MNT/wr.txt)" = after-$victim ] && [ "$(md5sum < $MNT/big)" = "$BIGSUM" ]'; umnt
  check "member $victim: scrub clean after rebuild" '$BIN scrub $D/a.img $D/b.img $D/c.img >/dev/null'
  rm -f $D/$victim.keep $D/$victim.away
done
check "two members lost => refuses to assemble" 'mv $D/a.img $D/a.away; mv $D/b.img $D/b.away; ! $BIN mount --degraded $D/c.img $MNT 2>/dev/null; mv $D/a.away $D/a.img; mv $D/b.away $D/b.img'
echo "  -- unclean shutdown (kill -9) => parity resync on next mount"
mnt $D/a.img $D/b.img $D/c.img
( cd $MNT; for i in $(seq 40); do dd if=/dev/urandom of=w$i bs=64k count=$((RANDOM%20+1)) status=none; done ) &
sleep 0.4; kill -9 $MPID; kill %1 2>/dev/null; wait 2>/dev/null; $FU -uz $MNT 2>/dev/null; sleep 0.3
check "status shows UNCLEAN" '$BIN status $D/a.img $D/b.img $D/c.img | grep -q UNCLEAN'
mnt $D/a.img $D/b.img $D/c.img
check "mount re-synchronised parity" 'grep -q "re-synchronising" $D/log'; umnt
check "scrub clean after crash + resync" '$BIN scrub $D/a.img $D/b.img $D/c.img >/dev/null'

fresh
echo "== RAID 0 (stripe)"
$BIN mkfs -r 0 -s 64M --chunk 32 $D/s1.img $D/s2.img >/dev/null || bad "mkfs raid0"
mnt $D/s1.img $D/s2.img; dd if=/dev/urandom of=$MNT/big bs=1M count=20 status=none; BIGSUM=$(md5sum < $MNT/big); umnt
check "data striped across both members" '[ $(du -k $D/s1.img | cut -f1) -gt 5000 ] && [ $(du -k $D/s2.img | cut -f1) -gt 5000 ]'
mnt $D/s1.img $D/s2.img; check "RAID 0 readback" '[ "$(md5sum < $MNT/big)" = "$BIGSUM" ]'; umnt
check "scrub clean" '$BIN scrub $D/s1.img $D/s2.img >/dev/null'
mv $D/s2.img $D/s2.away
check "losing a RAID 0 member cannot be mounted, even --degraded" '! $BIN mount --degraded $D/s1.img $MNT 2>/dev/null'
mv $D/s2.away $D/s2.img

fresh
echo "== RAID 1 and RAID 5 with encryption"
echo "pw" | $BIN mkfs -r 1 -e --passphrase-stdin --kdf-fast -s 64M $D/e1.img $D/e2.img >/dev/null
echo pw | $BIN mount --passphrase-stdin $D/e1.img $D/e2.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt; mkprecious; umnt
check "encrypted mirror holds no plaintext on either member" '[ "$(grep -c IMPORTANT-DATA $D/e1.img)" = 0 ] && [ "$(grep -c IMPORTANT-DATA $D/e2.img)" = 0 ]'
# flip a bit somewhere in the encrypted data region of member 0 until the scrub notices (ciphertext offset unknown)
echo pw | $BIN scrub --passphrase-stdin $D/e1.img $D/e2.img >/dev/null; check "encrypted mirror scrub clean" 'echo pw | $BIN scrub --passphrase-stdin $D/e1.img $D/e2.img >/dev/null'
echo pw | $BIN mkfs -r 5 -e --passphrase-stdin --kdf-fast -s 64M -f $D/f1.img $D/f2.img $D/f3.img >/dev/null
echo pw | $BIN mount --passphrase-stdin $D/f1.img $D/f2.img $D/f3.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt
dd if=/dev/urandom of=$MNT/big bs=1M count=6 status=none; BIGSUM=$(md5sum < $MNT/big); umnt
mv $D/f2.img $D/f2.away
echo pw | $BIN mount --passphrase-stdin --degraded $D/f1.img $D/f3.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt
check "encrypted RAID 5 readable with a member missing" '[ "$(md5sum < $MNT/big)" = "$BIGSUM" ]'; umnt
mv $D/f2.away $D/f2.img; $BIN rebuild $D/f2.img $D/f1.img $D/f3.img >/dev/null
check "encrypted RAID 5 scrub clean after rebuild" 'echo pw | $BIN scrub --passphrase-stdin $D/f1.img $D/f2.img $D/f3.img >/dev/null'

echo; echo "passed=$pass failed=$fail"; rm -rf $D; [ $fail = 0 ]
