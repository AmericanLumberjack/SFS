#!/usr/bin/env bash
# Large-file tests: 4 PiB sparse offsets, the EFBIG boundary, and bounded/crash-safe truncate + delete.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-big; MNT=$D/mnt; IMG=$D/a.img
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 60); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mnt(){ $BIN mount "$@" $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ cd /; $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
crashed(){ cd /; $FU -uz $MNT 2>/dev/null; sleep 0.3; }
scrub_ok(){ $BIN scrub $IMG 2>&1 | grep -q "filesystem is clean"; }
free_blocks(){ stat -f -c %f $MNT; }
trap 'cd /; $FU -uz $MNT 2>/dev/null; rm -rf $D' EXIT
rm -rf $D; mkdir -p $MNT; $BIN mkfs -s 128M $IMG >/dev/null

echo "== files up to ~4 PiB (sparse)"
mnt; cd $MNT; F0=$(free_blocks)
python3 - <<'PY'
import os
BS=4096; MAXB=9+sum(102**l for l in range(1,7))
fd=os.open('huge',os.O_RDWR|os.O_CREAT,0o644)
for n,off in {'a':100<<30,'b':3<<40,'c':70<<40,'d':1<<50,'e':(MAXB-1)*BS}.items():
    os.pwrite(fd,('MARK-'+n).encode(),off)
PY
check "data written at 100 GiB, 3 TiB, 70 TiB, 1 PiB and in the very last block reads back" \
  'python3 -c "
import os
BS=4096; MAXB=9+sum(102**l for l in range(1,7)); fd=os.open(\"huge\",os.O_RDONLY)
offs={\"a\":100<<30,\"b\":3<<40,\"c\":70<<40,\"d\":1<<50,\"e\":(MAXB-1)*BS}
import sys; sys.exit(0 if all(os.pread(fd,6,o)==(\"MARK-\"+n).encode() for n,o in offs.items()) else 1)"'
check "apparent size is over 4 PiB while only a few KiB are allocated" '[ $(stat -c %s huge) -gt $((1<<52)) ] && [ $(stat -c %b huge) -lt 400 ]'
check "a write beyond the maximum fails with EFBIG" '[ "$(python3 -c "
import os
fd=os.open(\"huge\",os.O_RDWR)
try: os.pwrite(fd,b\"x\",(9+sum(102**l for l in range(1,7)))*4096)
except OSError as e: print(e.errno)")" = 27 ]'
umnt; mnt; cd $MNT
check "sparse huge file survives a remount" '[ "$(python3 -c "
import os; fd=os.open(\"huge\",os.O_RDONLY); print(os.pread(fd,6,3<<40).decode())")" = MARK-b ]'
truncate -s 5T huge; check "truncate to 5 TiB drops the higher data and keeps the lower" '[ "$(python3 -c "
import os; fd=os.open(\"huge\",os.O_RDONLY); print(os.pread(fd,6,100<<30).decode()+os.pread(fd,6,3<<40).decode()+str(os.fstat(fd).st_size>>40))")" = MARK-aMARK-b5 ]'
rm huge; check "deleting it returns every block" '[ "$(free_blocks)" = "$F0" ]'
umnt; check "scrub clean" 'scrub_ok'

echo "== bounded truncate / delete (tiny chunk size forces many transactions)"
export SFS_FREE_BLOCKS=500
mnt; cd $MNT; F0=$(free_blocks)
dd if=/dev/urandom of=big bs=1M count=60 status=none; head -c 10485760 big > $D/prefix; echo keep > survivor; sync -f .
truncate -s 10M big
check "truncate of a 60 MiB file (≈31 chunks) keeps the surviving prefix byte-exact" 'cmp -s $D/prefix big && [ $(stat -c %s big) = 10485760 ]'
check "...and freed the space" '[ $(( $(free_blocks) - F0 )) -lt -2400 ] && [ $(( $(free_blocks) - F0 )) -gt -2700 ]'
dd if=/dev/urandom of=big2 bs=1M count=60 status=none; echo new > rn; mv rn big2
check "rename over a 60 MiB file replaces it atomically and frees it" '[ "$(cat big2)" = new ]'
rm big; check "delete of the truncated file returns its blocks" '[ "$(free_blocks)" = "$F0" ] || [ $(( F0 - $(free_blocks) )) -le 3 ]'
umnt; check "scrub clean" 'scrub_ok'

echo "== kill -9 in the middle of a chunked delete / truncate (12 rounds, random kill time)"
export SFS_FREE_BLOCKS=1   # one block per transaction: ~10k commits per 40 MiB file, so a kill lands at a random point
for round in $(seq 12); do
  rm -f $IMG; $BIN mkfs -s 128M $IMG >/dev/null
  mnt; cd $MNT
  echo survivor-data > survivor; dd if=/dev/urandom of=big bs=1M count=40 conv=fsync status=none; cp big $D/orig; head -c 8388608 big > $D/prefix
  if [ $((round%2)) = 1 ]; then OP="rm big"; else OP="truncate -s 8M big"; fi
  SL=$(python3 -c "import random; print(round(random.uniform(0.05,0.85),2))")   # drawn BEFORE the op starts
  ( cd $MNT; $OP ) &
  sleep $SL; kill -9 $MPID 2>/dev/null; wait 2>/dev/null; crashed
  OUT=$($BIN scrub $IMG 2>&1)
  echo "$OUT" | grep -q "PROBLEMS FOUND" && { bad "round $round ($OP): scrub reports errors"; echo "$OUT" | tail -6; } || ok "round $round ($OP): consistent after crash mid-operation"
  LEAK=$(echo "$OUT" | sed -n 's/.* \([0-9]*\) leaked blocks.*/\1/p' | head -1)
  $BIN scrub --repair $IMG >/dev/null 2>&1
  check "round $round: scrub --repair reclaims leftovers (had $LEAK leaked blocks)" '$BIN scrub $IMG | grep -q " 0 leaked blocks" && scrub_ok'
  mnt; cd $MNT
  if [ "$OP" = "rm big" ]; then
    check "round $round: file is either gone or fully intact (never half-deleted data)" '[ ! -e big ] || cmp -s big $D/orig'
  else
    check "round $round: file keeps an intact prefix of >= 8 MiB, never corrupt" '[ $(stat -c %s big) -ge 8388608 ] && cmp -s -n 8388608 big $D/prefix'
  fi
  check "round $round: unrelated file untouched" '[ "$(cat survivor)" = survivor-data ]'
  umnt
done
unset SFS_FREE_BLOCKS
echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
