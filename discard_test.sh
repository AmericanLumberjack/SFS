#!/usr/bin/env bash
# TRIM / discard tests. Uses loop devices, whose backing files turn discards into hole punches, so "how much storage
# does the device really occupy" can be measured with stat(1). Needs root.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-discard; MNT=$D/mnt; LOOPS=/tmp/sfs-discard-loops
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 100); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mnt(){ $BIN mount "$@" $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ cd /; $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
crash(){ cd /; kill -9 $MPID 2>/dev/null; wait $MPID 2>/dev/null; $FU -uz $MNT 2>/dev/null; sleep 0.3; }
commit(){ python3 -c "import os; fd=os.open('$MNT',os.O_RDONLY); os.fsync(fd)"; }
alloc(){ echo $(( $(stat -c %b "$1") * 512 / 1048576 )); }          # MiB the backing file really occupies
mkloop(){ local f=$D/$1.img; if [ "${2:-fill}" = fill ]; then head -c ${3:-256M} /dev/urandom > $f; else truncate -s ${3:-256M} $f; fi
          local l=$(losetup -f --show $f) || return 1; echo $l >> $LOOPS; echo $l; }
waitalloc(){ for i in $(seq ${3:-40}); do [ $(alloc $1) -le $2 ] && return 0; sleep 0.5; done; return 1; }   # file, max MiB, tries
cleanup(){ cd /; $FU -uz $MNT 2>/dev/null; for l in $(cat $LOOPS 2>/dev/null); do losetup -d $l 2>/dev/null; done; rm -rf $D $LOOPS; }
trap cleanup EXIT
rm -rf $D $LOOPS; mkdir -p $MNT
as(){ setpriv --reuid=$1 --regid=$1 --clear-groups "${@:2}"; }

echo "== mkfs discards the device (like mkfs.ext4)"
L=$(mkloop a); F=$D/a.img; B0=$(alloc $F)
OUT=$($BIN mkfs -f $L 2>&1)
check "a used 256 MiB device is discarded at format time ($B0 -> $(alloc $F) MiB really occupied)" '[ $(alloc $F) -le 12 ] && echo "$OUT" | grep -q "discarded 256 MiB"'
head -c 256M /dev/urandom > $F        # (loop devices see the rewritten file)
$BIN mkfs -f --no-discard $L >/dev/null 2>&1
check "--no-discard leaves the old contents alone" '[ $(alloc $F) -ge 200 ]'
IMG=$D/plain.img; head -c 64M /dev/urandom > $IMG; $BIN mkfs -f $IMG >/dev/null 2>&1
check "image files are not punched unless asked" '[ $(alloc $IMG) -ge 60 ]'
$BIN mkfs -f --discard $IMG >/dev/null 2>&1
check "--discard on an image file punches the old data out of the host file" '[ $(alloc $IMG) -le 8 ]'

echo "== automatic background discard (default on block devices that support it)"
$BIN mkfs -f $L >/dev/null 2>&1
mnt $L; cd $MNT
dd if=/dev/urandom of=big bs=1M count=60 conv=fsync status=none; dd if=/dev/urandom of=keep bs=1M count=5 conv=fsync status=none; SUM=$(md5sum < keep)
A1=$(alloc $F); rm big; commit
check "deleting 60 MiB does not trim instantly (blocks settle for ~2 s in case they are reused)" '[ $(alloc $F) -ge $((A1-10)) ]'
check "...then the background discard releases it (occupied: $A1 MiB -> <=14)" 'waitalloc $F 14'
check "the data that is still live is untouched" '[ "$(md5sum < keep)" = "$SUM" ]'
umnt; check "scrub clean" '$BIN scrub $L 2>&1 | grep -q "filesystem is clean"'
check "status reports discard support" '$BIN status $L | grep -q "discard/TRIM: supported"'

echo "== -o nodiscard + fstrim"
mnt -o nodiscard,allow_other $L; cd $MNT
dd if=/dev/urandom of=big bs=1M count=80 conv=fsync status=none; rm big; commit; sleep 4
check "with -o nodiscard nothing is trimmed by itself ($(alloc $F) MiB occupied)" '[ $(alloc $F) -ge 70 ]'
OUT=$(fstrim -v $MNT 2>&1); echo "    $OUT"
check "fstrim -v works through the FUSE ioctl and reports the trimmed bytes" 'echo "$OUT" | grep -q "trimmed"'
check "...and the space is really released" '[ $(alloc $F) -le 14 ]'
check "fstrim by an unprivileged user is refused" '! as 1234 fstrim $MNT 2>/dev/null'
check "the surviving data is intact after fstrim" '[ "$(md5sum < keep)" = "$SUM" ]'
umnt

echo "== offline: sfs trim"
mnt -o nodiscard $L; cd $MNT; dd if=/dev/urandom of=big bs=1M count=50 conv=fsync status=none; rm big; commit; sleep 1
check "sfs trim refuses a mounted volume" '! $BIN trim $L 2>$D/err; grep -q "is mounted" $D/err'
umnt
check "...but trims it once unmounted ($(alloc $F) MiB occupied before)" '$BIN trim $L 2>&1 | grep -q "trimmed" && [ $(alloc $F) -le 14 ]'
mnt $L; check "volume intact after the offline trim" '[ "$(md5sum < $MNT/keep)" = "$SUM" ]'; umnt
check "scrub clean" '$BIN scrub $L 2>&1 | grep -q "filesystem is clean"'

echo "== reflinks: shared blocks are never trimmed while still referenced"
mnt $L; cd $MNT
dd if=/dev/urandom of=orig bs=1M count=30 conv=fsync status=none; S2=$(md5sum < orig); cp orig clone1; cp orig clone2; commit
rm orig; commit; sleep 4; fstrim $MNT >/dev/null 2>&1
check "after deleting the original and trimming, both clones are intact" '[ "$(md5sum < clone1)" = "$S2" ] && [ "$(md5sum < clone2)" = "$S2" ]'
rm clone1; commit; sleep 4; fstrim $MNT >/dev/null 2>&1
check "after deleting one clone as well, the last reference is still intact" '[ "$(md5sum < clone2)" = "$S2" ]'
umnt; check "scrub clean (refcounts agree)" '$BIN scrub $L 2>&1 | grep -q "filesystem is clean"'

echo "== image files: opt-in with -o discard"
rm -f $IMG; $BIN mkfs -s 128M $IMG >/dev/null; mnt $IMG; cd $MNT
dd if=/dev/urandom of=big bs=1M count=40 conv=fsync status=none; rm big; commit; sleep 4
check "default for image files: no automatic punching ($(alloc $IMG) MiB occupied)" '[ $(alloc $IMG) -ge 30 ]'
umnt; mnt -o discard $IMG; cd $MNT; dd if=/dev/urandom of=big bs=1M count=40 conv=fsync status=none; rm big; commit
check "-o discard releases the freed space inside the image file" 'waitalloc $IMG 12'
umnt

echo "== RAID 1: both members are trimmed"
L1=$(mkloop r1 fill 128M); L2=$(mkloop r2 fill 128M)
$BIN mkfs -f -r 1 $L1 $L2 >/dev/null 2>&1
check "mkfs discards every member" '[ $(alloc $D/r1.img) -le 8 ] && [ $(alloc $D/r2.img) -le 8 ]'
mnt $L1 $L2; cd $MNT; dd if=/dev/urandom of=big bs=1M count=40 conv=fsync status=none; dd if=/dev/urandom of=keep bs=1M count=3 conv=fsync status=none; S3=$(md5sum < keep)
check "40 MiB written to both mirrors" '[ $(alloc $D/r1.img) -ge 40 ] && [ $(alloc $D/r2.img) -ge 40 ]'
rm big; commit
check "after the delete, BOTH members shrink" 'waitalloc $D/r1.img 12 && waitalloc $D/r2.img 12'
check "live data intact" '[ "$(md5sum < keep)" = "$S3" ]'
umnt; check "RAID 1 scrub clean (mirrors agree where it matters)" '$BIN scrub $L1 $L2 2>&1 | grep -q "filesystem is clean"'

echo "== RAID 5 never discards"
M1=$(mkloop p1 fill 96M); M2=$(mkloop p2 fill 96M); M3=$(mkloop p3 fill 96M)
OUT=$($BIN mkfs -f -r 5 --discard $M1 $M2 $M3 2>&1)
check "mkfs --discard on RAID 5 is declined with an explanation" 'echo "$OUT" | grep -q "RAID 5/6: not discarding" && [ $(alloc $D/p1.img) -ge 60 ]'
mnt $M1 $M2 $M3; cd $MNT; dd if=/dev/urandom of=big bs=1M count=30 conv=fsync status=none; A5=$(alloc $D/p1.img); rm big; commit; sleep 5
check "RAID 5: freed space is not trimmed ($A5 -> $(alloc $D/p1.img) MiB)" '[ $(alloc $D/p1.img) -ge $((A5-3)) ]'
check "fstrim on RAID 5 reports that discard is not supported" 'fstrim $MNT 2>&1 | grep -qi "not supported"'
umnt
check "sfs trim refuses RAID 5" '$BIN trim $M1 $M2 $M3 2>&1 | grep -qi "cannot discard"'
check "status says so" '$BIN status $M1 $M2 $M3 | grep -q "discard/TRIM: not available"'

echo "== encrypted volume"
E=$(mkloop e fill 128M); echo pw | $BIN mkfs -f -e --passphrase-stdin --kdf-fast $E >/dev/null 2>&1
echo pw | $BIN mount --passphrase-stdin $E $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT
dd if=/dev/urandom of=big bs=1M count=40 conv=fsync status=none; dd if=/dev/urandom of=keep bs=1M count=3 conv=fsync status=none; S4=$(md5sum < keep); rm big; commit
check "encrypted volumes are trimmed too" 'waitalloc $D/e.img 14'
check "...and the live data is intact" '[ "$(md5sum < keep)" = "$S4" ]'
umnt; check "scrub with the key is clean" 'echo pw | $BIN scrub --passphrase-stdin $E 2>&1 | grep -q "filesystem is clean"'

echo "== safety: discard must never destroy live data (random workload + reflinks + kill -9)"
S=$(mkloop s fill 192M); $BIN mkfs -f $S >/dev/null 2>&1
cat > $D/work.py <<'PY'
import os, random, sys, hashlib, json
M=sys.argv[1]; seed=int(sys.argv[2]); dur=float(sys.argv[3]); state=sys.argv[4]
random.seed(seed)
import time
snap=json.load(open(state)) if os.path.exists(state) else {}      # name -> md5 of files known durable
def md5(b): return hashlib.md5(b).hexdigest()
t0=time.time(); n=0
while time.time()-t0<dur:
    n+=1; op=random.random()
    try:
        names=[k for k in os.listdir(M) if k.startswith('c')]   # chaos files only
        if op<0.45 or not names:
            sz=random.choice([4096,100000,700000,3000000]); data=os.urandom(sz)
            p=f"{M}/c{seed}_{n}"; fd=os.open(p,os.O_WRONLY|os.O_CREAT); os.write(fd,data); os.fsync(fd); os.close(fd)
        elif op<0.7:
            os.unlink(f"{M}/{random.choice(names)}")
        elif op<0.85:
            src=random.choice(list(snap) or names); s=f"{M}/{src}"
            fi=os.open(s,os.O_RDONLY); fo=os.open(f"{M}/c{seed}_{n}",os.O_WRONLY|os.O_CREAT)
            os.copy_file_range(fi,fo,os.fstat(fi).st_size); os.fsync(fo); os.close(fi); os.close(fo)   # reflink clone
        else:
            v=random.choice(names); fd=os.open(f"{M}/{v}",os.O_WRONLY); os.pwrite(fd,os.urandom(4096),0); os.fsync(fd); os.close(fd)
    except OSError: pass
PY
mnt $S; cd $MNT
python3 - $MNT <<'PY'
import os, hashlib, json, random, sys
M=sys.argv[1]; snap={}
for i in range(25):
    d=os.urandom(random.choice([50000,400000,2000000])); p=f"{M}/snap{i}"
    fd=os.open(p,os.O_WRONLY|os.O_CREAT); os.write(fd,d); os.fsync(fd); os.close(fd); snap[f"snap{i}"]=hashlib.md5(d).hexdigest()
json.dump(snap,open("/tmp/sfs-discard/snap.json","w"))
PY
commit; umnt
bad_rounds=0
for round in 1 2 3 4 5 6; do
  mnt $S; cd $MNT
  python3 $D/work.py $MNT $round $(python3 -c "import random; print(round(random.uniform(3.5,7),1))") $D/snap.json &
  WP=$!; sleep $(python3 -c "import random; print(round(random.uniform(2.5,6),1))")
  if [ $((round%2)) = 0 ]; then crash; kill $WP 2>/dev/null; wait $WP 2>/dev/null; else kill $WP 2>/dev/null; wait $WP 2>/dev/null; umnt; fi
  SC=$($BIN scrub $S 2>&1)
  if [ $((round%2)) = 0 ]; then
    # after kill -9, files that were unlinked while still open can linger as reclaimable orphans; that is leakage, never damage
    echo "$SC" | grep -qE "[1-9][0-9]* checksum errors|[1-9][0-9]* in-use blocks marked free|[1-9][0-9]* duplicate refs|[1-9][0-9]* dangling" && { bad "round $round: DAMAGE after kill -9"; echo "$SC" | tail -6; bad_rounds=1; }
    if echo "$SC" | grep -q "PROBLEMS FOUND"; then $BIN scrub --repair $S >/dev/null 2>&1; $BIN scrub $S 2>&1 | grep -q "filesystem is clean" || { bad "round $round: scrub --repair did not return the volume to clean"; bad_rounds=1; }; fi
  else
    echo "$SC" | grep -q "PROBLEMS FOUND" && { bad "round $round: scrub reports errors after a clean unmount"; echo "$SC" | tail -5; bad_rounds=1; }
  fi
  mnt $S
  python3 - $MNT <<'PY' || { bad "round $round: SNAPSHOT FILE CORRUPTED"; bad_rounds=1; }
import os, hashlib, json, sys
snap=json.load(open("/tmp/sfs-discard/snap.json")); M=sys.argv[1]
bad=[k for k,v in snap.items() if hashlib.md5(open(f"{M}/{k}","rb").read()).hexdigest()!=v]
print("   corrupted:",bad) if bad else None
sys.exit(1 if bad else 0)
PY
  umnt
done
check "all 25 pre-existing files stayed byte-exact through 6 rounds of churn (3 clean unmounts, 3 kill -9)" '[ $bad_rounds = 0 ]'
check "final deep scrub clean" '$BIN scrub --deep $S 2>&1 | grep -q "filesystem is clean"'
echo "    the workload freed and re-used lots of space: loop file now occupies $(alloc $D/s.img) MiB of 192 MiB"

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
