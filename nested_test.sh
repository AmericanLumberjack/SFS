#!/usr/bin/env bash
# Nested arrays: RAID 10, 50, 60, 51, 15. Loss patterns each layout must survive (and must refuse), writing while degraded,
# rebuilding single disks from their group and whole dead groups from the outer level, bit rot, label compatibility.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-nested; MNT=$D/mnt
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
clean(){ find "${D:?}" -maxdepth 1 -name '*.img' -delete 2>/dev/null; }
trap 'umnt; find "${D:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${D:?}" 2>/dev/null' EXIT
mkdir -p $MNT; clean
N=0
imgs(){ local o=(); for i in $(seq 0 $((N-1))); do o+=($D/d$i.img); done; echo "${o[@]}"; }
without(){ local o=(); for i in $(seq 0 $((N-1))); do local s=0; for x in "$@"; do [ $x = $i ] && s=1; done; [ $s = 0 ] && o+=($D/d$i.img); done; echo "${o[@]}"; }
# mkvol N raid-args...   (fresh volume of N 40 MiB members d0..d(N-1))
mkvol(){ N=$1; shift; clean; $BIN mkfs -f -s 40M "$@" $(imgs) >$D/mk.log 2>&1 || { cat $D/mk.log; return 1; }; }
populate(){ mnt $(imgs)
  head -c 3000000 /dev/urandom > $MNT/big; cp $MNT/big $D/big.ref
  for i in $(seq 1 40); do echo "small file $i $RANDOM" > $MNT/s$i; done; (cd $MNT && sha256sum s* > $D/small.sums)
  mkdir $MNT/dir; head -c 555555 /dev/urandom > $MNT/dir/odd; cp $MNT/dir/odd $D/odd.ref
  umnt; }
readall(){ cmp $MNT/big $D/big.ref && cmp $MNT/dir/odd $D/odd.ref && (cd $MNT && sha256sum -c $D/small.sums >/dev/null); }
newdevs(){ for x in "$@"; do rm -f "${D:?}/${x:?}.img"; truncate -s 40M "$D/$x.img"; done; }
survives(){ local desc=$1; shift; mkvol $N_ $RA >/dev/null 2>&1; populate
  check "$desc: lose {$*}: everything readable" 'mnt --degraded $(without '"$*"'); readall; r=$?; umnt; [ $r = 0 ]'; }
refuses(){ local desc=$1; shift; mkvol $N_ $RA >/dev/null 2>&1; populate
  check "$desc: lose {$*}: refused" '! $BIN mount --degraded $(without '"$*"') $MNT 2>/dev/null'; }

echo "== argument rules"
check "-r 10 needs groups: 3 devices refused" '! $BIN mkfs -f -s 20M -r 10 $D/a1 $D/a2 $D/a3 2>/dev/null'
check "-r 10 with 2 devices (one group) refused" '! $BIN mkfs -f -s 20M -r 10 $D/a1 $D/a2 2>/dev/null'
check "-r 50 -g 3 needs a multiple of 3 devices" '! $BIN mkfs -f -s 20M -r 50 -g 3 $D/a1 $D/a2 $D/a3 $D/a4 $D/a5 2>/dev/null'
check "-r 40 (inner RAID 0) refused" '! $BIN mkfs -f -s 20M -r 40 $D/a1 $D/a2 $D/a3 $D/a4 2>/dev/null'
check "--group-size without a nested layout refused" '! $BIN mkfs -f -s 20M -r 5 -g 3 $D/a1 $D/a2 $D/a3 2>/dev/null'
check "-r 10 -g 1 refused" '! $BIN mkfs -f -s 20M -r 10 -g 1 $D/a1 $D/a2 $D/a3 $D/a4 2>/dev/null'
find "${D:?}" -maxdepth 1 -name 'a[0-9]*' -delete

echo "== RAID 10 (stripe of mirrors, 4 devices: groups {0,1} {2,3})"
N_=4; RA="-r 10 -L r10"
mkvol 4 -r 10 -L r10
check "status describes the layout" '$BIN status $(imgs) | grep -q "volume: raid10  members: 4" && $BIN status $(imgs) | grep -q "layout: raid0 over 2 groups, each a raid1 of 2 devices"'
check "capacity is two members worth, not four" '$BIN status $(imgs) | grep -qE "size: (7[0-9]|6[0-9]) MiB"'
check "sfs list shows the nested name" 'SFS_SCAN_EXTRA=$(imgs | tr " " ":") $BIN list | grep -qE "^r10 .*raid10 +4/4"'
check "label of a nested volume has version 4 (older builds refuse it)" '[ "$(python3 -I -c "import struct;print(struct.unpack(\"<Q\",open(\"$D/d0.img\",\"rb\").read(16)[8:16])[0])")" = 4 ]'
check "group size is recorded in the label" '[ "$(python3 -I -c "import struct;print(struct.unpack(\"<Q\",open(\"$D/d0.img\",\"rb\").read(160)[144:152])[0])")" = 2 ]'
populate
check "scrub clean" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'
survives "RAID 10" 0 2
survives "RAID 10" 1 3
survives "RAID 10" 0 3
survives "RAID 10" 1
refuses "RAID 10" 0 1
refuses "RAID 10" 2 3

echo "  -- RAID 10: write while degraded, rebuild single disks from their mirror partner"
mkvol 4 -r 10 -L r10 >/dev/null; populate
mnt --degraded $(without 0 2); head -c 1500000 /dev/urandom > $MNT/new; cp $MNT/new $D/new.ref; echo changed > $MNT/s5; (cd $MNT && sha256sum s* > $D/small.sums); umnt
newdevs n0 n2
check "rebuild both onto new devices" '$BIN rebuild -f --with $D/n0.img --with $D/n2.img $(without 0 2) 2>&1 | grep -q "rebuilt"'
NEW=($D/n0.img $D/d1.img $D/n2.img $D/d3.img)
check "scrub clean after rebuild" '$BIN scrub ${NEW[@]} 2>&1 | grep -q "filesystem is clean"'
check "data identical using only the rebuilt disks (partners removed)" 'mnt --degraded $D/n0.img $D/n2.img; cmp $MNT/new $D/new.ref && cmp $MNT/big $D/big.ref && (cd $MNT && sha256sum -c $D/small.sums >/dev/null); r=$?; umnt; [ $r = 0 ]'
echo "  -- RAID 10: bit rot is healed from the other half of the mirror"
mkvol 4 -r 10 -L r10 >/dev/null; mnt $(imgs); python3 -c "open('$MNT/marker','wb').write(b'MARKER-R10-0123456789'*400)"; cp $MNT/marker $D/marker.ref; umnt
FIRST=$(for i in 0 1 2 3; do o=$(grep -abo MARKER-R10 $D/d$i.img | head -1 | cut -d: -f1); [ -n "$o" ] && echo "$i $o" && break; done); MI=${FIRST% *}; MO=${FIRST#* }
flipbit $D/d$MI.img $((MO+7))
check "scrub reports it recoverable" '! $BIN scrub $(imgs) >/dev/null 2>&1 && $BIN scrub $(imgs) 2>&1 | grep -qE "recoverable|CHECKSUM"'
check "scrub --repair heals; clean afterwards" '$BIN scrub --repair $(imgs) >/dev/null 2>&1; $BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'

echo "== RAID 50 (stripe of RAID 5 groups, 6 devices: groups {0,1,2} {3,4,5})"
N_=6; RA="-r 50 -g 3 -L r50"
mkvol 6 -r 50 -g 3 -L r50
check "status describes the layout" '$BIN status $(imgs) | grep -q "layout: raid0 over 2 groups, each a raid5 of 3 devices"'
populate
check "scrub clean" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'
survives "RAID 50" 0 3
survives "RAID 50" 2 4
survives "RAID 50" 1
refuses "RAID 50" 0 1
refuses "RAID 50" 3 5
echo "  -- RAID 50: parity damage found and repaired inside a group"
mkvol 6 -r 50 -g 3 -L r50 >/dev/null; mnt $(imgs); head -c 400000 /dev/urandom > $MNT/f; umnt
flipbit $D/d2.img 4096     # row 0 of group 0: with 3 members the parity is on member 2
check "scrub detects stale parity inside a group" '$BIN scrub $(imgs) 2>&1 | grep -qE "[1-9][0-9]* group/array inconsistenc"'
$BIN scrub --repair $(imgs) >/dev/null 2>&1
check "repair fixes it" '$BIN scrub $(imgs) 2>&1 | grep -q "0 group/array inconsistenc"'
echo "  -- RAID 50: crash and parity resync"
mkvol 6 -r 50 -g 3 -L r50 >/dev/null; mnt $(imgs); head -c 3000000 /dev/urandom > $D/c1.ref; dd if=$D/c1.ref of=$MNT/c1 bs=1M conv=fsync status=none
kill -9 $MPID 2>/dev/null; $FU -uz $MNT 2>/dev/null; wait $MPID 2>/dev/null; sleep 0.5
check "remount after kill -9 serves the data and scrubs clean" 'mnt $(imgs); cmp $MNT/c1 $D/c1.ref; r=$?; umnt; [ $r = 0 ] && $BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'

echo "== RAID 60 (stripe of RAID 6 groups, 8 devices: groups {0..3} {4..7})"
N_=8; RA="-r 60 -g 4 -L r60"
mkvol 8 -r 60 -g 4 -L r60; populate
survives "RAID 60" 0 1 4 5
survives "RAID 60" 1 3 6 7
refuses "RAID 60" 0 1 2
echo "  -- RAID 60: rebuild lost disks in both groups"
mkvol 8 -r 60 -g 4 -L r60 >/dev/null; populate
mnt --degraded $(without 1 2 5 6); head -c 900000 /dev/urandom > $MNT/new; cp $MNT/new $D/new.ref; umnt
newdevs n1 n2 n5 n6
check "rebuild four members at once" '$BIN rebuild -f --with $D/n1.img --with $D/n2.img --with $D/n5.img --with $D/n6.img $(without 1 2 5 6) 2>&1 | grep -q "rebuilt"'
ALL8="$D/d0.img $D/n1.img $D/n2.img $D/d3.img $D/d4.img $D/n5.img $D/n6.img $D/d7.img"
check "scrub clean" '$BIN scrub $ALL8 2>&1 | grep -q "filesystem is clean"'
check "data intact" 'mnt $ALL8; cmp $MNT/new $D/new.ref && readall; r=$?; umnt; [ $r = 0 ]'

echo "== RAID 51 (mirror of RAID 5 groups, 6 devices: groups {0,1,2} {3,4,5})"
N_=6; RA="-r 51 -g 3 -L r51"
mkvol 6 -r 51 -g 3 -L r51; populate
check "status describes the layout" '$BIN status $(imgs) | grep -q "layout: raid1 over 2 groups, each a raid5 of 3 devices"'
survives "RAID 51" 0 3
survives "RAID 51" 0 1            # a whole group's own redundancy exhausted: the other group carries the volume
survives "RAID 51" 3 4
survives "RAID 51" 0 1 3          # one group dead, the other degraded
refuses "RAID 51" 0 1 3 4
echo "  -- RAID 51: a dead group is rebuilt from the other group"
mkvol 6 -r 51 -g 3 -L r51 >/dev/null; populate
mnt --degraded $(without 0 1); head -c 1800000 /dev/urandom > $MNT/new; cp $MNT/new $D/new.ref; echo changed > $MNT/s9; (cd $MNT && sha256sum s* > $D/small.sums); umnt
check "status reports the dead group and the stale survivor" '$BIN status $(without 0 1) 2>&1 | grep -q "group 0: DEAD" && $BIN status $(without 0 1) 2>&1 | grep -q "STALE"'
newdevs n0 n1
check "rebuild: replacements for the two lost disks; the stale third is resynchronised in place" '$BIN rebuild -f --with $D/n0.img --with $D/n1.img $(without 0 1) 2>&1 | grep -q "rebuilt"'
NEW=($D/n0.img $D/n1.img $D/d2.img $D/d3.img $D/d4.img $D/d5.img)
check "scrub clean" '$BIN scrub ${NEW[@]} 2>&1 | grep -q "filesystem is clean"'
check "rebuilt group alone serves identical data (other group removed)" 'mnt --degraded $D/n0.img $D/n1.img $D/d2.img; cmp $MNT/new $D/new.ref && cmp $MNT/big $D/big.ref && (cd $MNT && sha256sum -c $D/small.sums >/dev/null); r=$?; umnt; [ $r = 0 ]'
echo "  -- RAID 51: too few replacement devices is explained"
mkvol 6 -r 51 -g 3 -L r51 >/dev/null; populate
mnt --degraded $(without 0 1); echo x > $MNT/y; umnt
newdevs n0
check "one replacement for two lost members of a dead group is refused with an explanation" '$BIN rebuild -f --with $D/n0.img $(without 0 1) 2>&1 | grep -qE "needs a replacement|more needed"'

echo "== RAID 15 (RAID 5 over mirrored pairs, 6 devices: pairs {0,1} {2,3} {4,5})"
N_=6; RA="-r 15 -L r15"
mkvol 6 -r 15 -L r15; populate
check "status describes the layout" '$BIN status $(imgs) | grep -q "layout: raid5 over 3 groups, each a raid1 of 2 devices"'
check "scrub clean" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'
survives "RAID 15" 0 2 4
survives "RAID 15" 0 1             # an entire mirrored pair gone: the outer parity covers it
survives "RAID 15" 2 3 4
refuses "RAID 15" 0 1 2 3
echo "  -- RAID 15: a dead pair is rebuilt from the other pairs' parity"
mkvol 6 -r 15 -L r15 >/dev/null; populate
mnt --degraded $(without 0 1); head -c 1200000 /dev/urandom > $MNT/new; cp $MNT/new $D/new.ref; umnt
newdevs n0 n1
check "rebuild the pair onto two new devices" '$BIN rebuild -f --with $D/n0.img --with $D/n1.img $(without 0 1) 2>&1 | grep -q "rebuilt"'
NEW=($D/n0.img $D/n1.img $D/d2.img $D/d3.img $D/d4.img $D/d5.img)
check "scrub clean" '$BIN scrub ${NEW[@]} 2>&1 | grep -q "filesystem is clean"'
check "data identical when pair 1 is gone, so the rebuilt pair is needed" 'mnt --degraded $D/n0.img $D/n1.img $D/d4.img $D/d5.img; cmp $MNT/new $D/new.ref && readall; r=$?; umnt; [ $r = 0 ]'

echo "== other combinations are accepted"
check "raid61 (mirror of RAID 6 groups, 8 devices) creates and mounts" 'clean; $BIN mkfs -f -s 40M -r 61 -g 4 $D/e0.img $D/e1.img $D/e2.img $D/e3.img $D/e4.img $D/e5.img $D/e6.img $D/e7.img >/dev/null 2>&1 && mnt $D/e[0-7].img && echo ok > $MNT/f; r=$?; umnt; [ $r = 0 ]'
check "raid16 (RAID 6 over mirrored pairs, 8 devices) creates and mounts" 'clean; $BIN mkfs -f -s 40M -r 16 $D/e0.img $D/e1.img $D/e2.img $D/e3.img $D/e4.img $D/e5.img $D/e6.img $D/e7.img >/dev/null 2>&1 && mnt $D/e[0-7].img && echo ok > $MNT/f; r=$?; umnt; [ $r = 0 ]'

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
