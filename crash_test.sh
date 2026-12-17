#!/usr/bin/env bash
# Crash-consistency tests: abort the daemon at precise points inside a journal
# commit, then verify recovery. Also a randomized kill -9 stress loop.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
IMG=/tmp/sfs-crash.img; MNT=/tmp/sfs-crash-mnt
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
waitmnt(){ for i in $(seq 50); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
cleanup(){ $FU -u $MNT 2>/dev/null || $FU -uz $MNT 2>/dev/null; sleep 0.3; }

# writer: create files f1..f30, fsync each (=> one journal commit each), print the last acked number
WRITER='
import os,sys
d=sys.argv[1]; last=0
for k in range(1,31):
    try:
        fd=os.open(f"{d}/f{k}",os.O_WRONLY|os.O_CREAT,0o644)
        os.write(fd,(f"payload-{k}-"*500).encode()); os.fsync(fd); os.close(fd)
    except OSError:
        break
    last=k; print(last,flush=True)
'
run_point() {   # $1=fault point  $2=expect-in-flight-file-present(yes|no|either)
  rm -f $IMG; $BIN mkfs $IMG 64M >/dev/null; mkdir -p $MNT
  SFS_FAULT=$1 SFS_FAULT_N=8 $BIN mount $IMG $MNT >/tmp/crash.log 2>&1 &
  waitmnt || { bad "$1: mount"; return; }
  LAST=$(python3 -c "$WRITER" $MNT 2>/dev/null | tail -1); LAST=${LAST:-0}
  sleep 0.3; cleanup
  grep -q "FAULT INJECTION" /tmp/crash.log || { bad "$1: fault did not fire"; return; }
  echo "  [$1] daemon aborted; last acknowledged file: f$LAST"
  OUT=$($BIN scrub $IMG 2>&1)
  echo "$OUT" | grep -E "journal (replayed|discard)" | sed 's/^/    /'
  echo "$OUT" | grep -q "filesystem is clean" && ok "$1: consistent after recovery" || { bad "$1: scrub not clean"; echo "$OUT"; }
  $BIN mount $IMG $MNT >/tmp/crash2.log 2>&1 & waitmnt
  good=1; for k in $(seq 1 $LAST); do
     [ "$(cat $MNT/f$k 2>/dev/null)" = "$(python3 -c "print('payload-$k-'*500,end='')")" ] || good=0; done
  [ $good = 1 ] && ok "$1: all $LAST acknowledged files intact" || bad "$1: acknowledged data lost/corrupt"
  N=$((LAST+1)); present=0; [ -e $MNT/f$N ] && present=1
  case $2 in
    yes) [ $present = 1 ] && [ "$(cat $MNT/f$N | wc -c)" = "$(python3 -c "print(len('payload-$N-'*500))")" ] \
           && ok "$1: in-flight txn was durable -> replayed (f$N present, complete)" || bad "$1: in-flight txn should have been replayed";;
    no)  [ $present = 0 ] && ok "$1: uncommitted txn discarded atomically (f$N absent)" || bad "$1: uncommitted txn visible";;
  esac
  cleanup
}

echo "== crash injection inside commit #8"
run_point before_journal  no     # data written, no journal yet           -> txn lost, fs consistent
run_point torn_journal    no     # journal written w/o commit record      -> txn discarded
run_point after_journal   yes    # journal durable, nothing checkpointed  -> replay applies it
run_point mid_checkpoint  yes    # half the blocks checkpointed (torn)    -> replay completes it

cat > /tmp/sfs-crash-xchg.py <<'PY'
import ctypes, sys
libc=ctypes.CDLL(None,use_errno=True)
libc.renameat2(-100,sys.argv[1].encode(),-100,sys.argv[2].encode(),2)
PY
echo "== randomized kill -9 stress (8 rounds: files, dirs, rename/exchange, reflinks, xattrs, special files)"
rm -f $IMG; $BIN mkfs $IMG 64M >/dev/null; mkdir -p $MNT
for round in $(seq 8); do
  $BIN mount -o dev $IMG $MNT >/tmp/crash.log 2>&1 & MP=$!; waitmnt || { bad "round $round mount"; break; }
  ( cd $MNT; i=0; while true; do i=$((i+1)); d=dir$((RANDOM%6)); mkdir -p $d
      case $((RANDOM%9)) in
        0) head -c $((RANDOM*3)) /dev/urandom > $d/f$((RANDOM%20));;
        1) rm -rf $d/f$((RANDOM%20));;
        2) mv $d/f$((RANDOM%20)) dir$((RANDOM%6))/g$((RANDOM%20)) 2>/dev/null;;
        3) dd if=/dev/urandom of=$d/f$((RANDOM%20)) bs=1k seek=$((RANDOM%300)) count=$((RANDOM%50+1)) conv=notrunc,fsync status=none 2>/dev/null;;
        4) ln -sf x $d/l$((RANDOM%5)) 2>/dev/null; truncate -s $((RANDOM*5)) $d/f$((RANDOM%20)) 2>/dev/null;;
        5) cp $d/f$((RANDOM%20)) $d/c$((RANDOM%20)) 2>/dev/null;;                       # reflink clone (copy_file_range)
        6) setfattr -n user.k$((RANDOM%4)) -v $RANDOM $d/f$((RANDOM%20)) 2>/dev/null; setfattr -x user.k$((RANDOM%4)) $d/f$((RANDOM%20)) 2>/dev/null;;
        7) mkfifo $d/p$((RANDOM%5)) 2>/dev/null; mknod $d/n$((RANDOM%3)) c 1 3 2>/dev/null; rm -f $d/p$((RANDOM%5)) $d/n$((RANDOM%3));;
        8) python3 /tmp/sfs-crash-xchg.py $d/f$((RANDOM%20)) dir$((RANDOM%6))/g$((RANDOM%20)) >/dev/null 2>&1;;
      esac; done ) >/dev/null 2>&1 &
  WP=$!
  sleep 0.$((RANDOM%9+2)); kill -9 $MP; kill $WP 2>/dev/null; wait $WP 2>/dev/null; cleanup
  $BIN scrub $IMG 2>&1 | grep -q "filesystem is clean" && ok "round $round: clean after kill -9" || { bad "round $round: INCONSISTENT"; $BIN scrub $IMG 2>&1 | tail -8; }
done
echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
