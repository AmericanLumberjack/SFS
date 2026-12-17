#!/usr/bin/env bash
# Full-volume behaviour: a volume that fills up (ENOSPC) while files are created, cloned, overwritten and deleted must
# stay consistent, and unlinked-while-open files must be reclaimed at unmount. Regression tests for two 0.3.1 bugs:
#   * internal writers (directories, xattr and refcount tables) treated a short write as success
#   * files unlinked while the kernel's lazy `release` was still pending were never deleted at unmount
BIN=${BIN:-$(dirname "$(readlink -f "$0")")/target/release/sfs}
D=/tmp/sfs-enospc; MNT=$D/mnt; pass=0; fail=0
ok()  { pass=$((pass+1)); echo "    PASS  $1"; }
bad() { fail=$((fail+1)); echo "    FAIL  $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
cleanup() { cd /; fusermount3 -u $MNT 2>/dev/null; fusermount -u $MNT 2>/dev/null; sleep 0.5; pkill -f "sfs mount $D" 2>/dev/null; rm -rf $D; }
trap cleanup EXIT; cleanup; mkdir -p $MNT
mnt()  { $BIN mount $1 $MNT >$D/mount.log 2>&1 & for i in $(seq 40); do mountpoint -q $MNT && return; sleep 0.1; done; }
umnt() { cd /; fusermount3 -u $MNT 2>/dev/null || fusermount -u $MNT; for i in $(seq 40); do pgrep -f "sfs mount $D" >/dev/null || return; sleep 0.1; done; }
cat > $D/work.py <<'PY'
import os, random, sys, json, time
M=sys.argv[1]; seed=int(sys.argv[2]); dur=float(sys.argv[3]); snap=json.load(open(sys.argv[4]))
random.seed(seed); t0=time.time(); n=0; full=0
while time.time()-t0<dur:
    n+=1
    try:
        names=[k for k in os.listdir(M) if k.startswith('c')]; p=random.choice('cukw')
        if p=='c' or not names:
            fd=os.open(f"{M}/c{seed}_{n}",os.O_WRONLY|os.O_CREAT); os.write(fd,os.urandom(random.choice([4096,100000,700000,3000000]))); os.fsync(fd); os.close(fd)
        elif p=='u': os.unlink(f"{M}/{random.choice(names)}")
        elif p=='k':
            fi=os.open(f"{M}/{random.choice(list(snap))}",os.O_RDONLY); fo=os.open(f"{M}/c{seed}_{n}",os.O_WRONLY|os.O_CREAT)
            os.copy_file_range(fi,fo,os.fstat(fi).st_size); os.fsync(fo); os.close(fi); os.close(fo)
        else:
            fd=os.open(f"{M}/{random.choice(names)}",os.O_WRONLY); os.pwrite(fd,os.urandom(4096),0); os.fsync(fd); os.close(fd)
    except OSError as e:
        if e.errno==28: full+=1
print(f"   {n} operations, {full} of them hit a full volume")
PY
echo "== churn on a small volume that fills up completely (create / clone / overwrite / delete)"
for round in 1 2 3; do
  rm -f $D/v.img; $BIN mkfs -s 24M $D/v.img >/dev/null 2>&1; mnt $D/v.img
  python3 - $MNT $D/snap.json <<'PY'
import os, sys, json, random
M=sys.argv[1]; snap={}
for i in range(8):
    fd=os.open(f"{M}/snap{i}",os.O_WRONLY|os.O_CREAT); os.write(fd,os.urandom(random.choice([50000,400000,2000000]))); os.fsync(fd); os.close(fd); snap[f"snap{i}"]=1
json.dump(snap,open(sys.argv[2],"w"))
PY
  python3 $D/work.py $MNT $round 5 $D/snap.json; umnt
  SC=$($BIN scrub $D/v.img 2>&1)
  check "round $round: volume is clean after running full ($(echo "$SC" | grep -c 'filesystem is clean') = 1)" 'echo "$SC" | grep -q "filesystem is clean"'
  [ $round = 3 ] && { echo "$SC" | tail -4; }
done
echo "== files unlinked while open are reclaimed at unmount"
rm -f $D/v.img; $BIN mkfs -s 24M $D/v.img >/dev/null 2>&1; mnt $D/v.img
python3 - $MNT <<'PY'
import os, sys
M=sys.argv[1]; fds=[]
for i in range(20):
    fd=os.open(f"{M}/f{i}",os.O_RDWR|os.O_CREAT); os.write(fd,os.urandom(300000)); fds.append(fd)
for i in range(20): os.unlink(f"{M}/f{i}")     # still open: must survive until closed
assert all(len(os.pread(fd,10,0))==10 for fd in fds), "open files lost their data"
print("   20 files unlinked while open; data still readable")
PY
umnt
check "no orphans or leaked blocks after unmount" '$BIN scrub $D/v.img 2>&1 | grep -q "filesystem is clean"'
echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
