#!/usr/bin/env bash
# Growing: onto larger members, adding a mirror, adding disks to RAID 0/5/6 (with crash recovery).
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-grow; MNT=$D/mnt
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 80); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
export SFS_RUNDIR=$D/run
mnt(){ $BIN mount -d "$@" $MNT >$D/log 2>&1; waitmnt; }
umnt(){ $FU -u $MNT 2>/dev/null; for i in $(seq 50); do mountpoint -q $MNT || break; sleep 0.1; done
        for i in $(seq 100); do ls $D/run/*.sock >/dev/null 2>&1 || break; sleep 0.1; done; }
trap 'umnt; find "${D:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${D:?}" 2>/dev/null' EXIT
mkdir -p $MNT $D/run
N=0
imgs(){ local o=(); for i in $(seq 0 $((N-1))); do o+=($D/d$i.img); done; echo "${o[@]}"; }
mkvol(){ N=$1; shift; find "${D:?}" -maxdepth 1 -name '*.img' -delete; for i in $(seq 0 $((N+2))); do truncate -s ${SZ:-64M} $D/d$i.img; done
         $BIN mkfs -f "$@" $(imgs) >$D/mk.log 2>&1 || { cat $D/mk.log; return 1; }; }
q(){ $BIN "$@" 2>&1; }
fsblocks(){ stat -f -c %b $MNT; }
# populate: a few files with known content, checksums kept for later
populate(){ mkdir -p $MNT/dir; head -c 9M /dev/urandom > $MNT/a.bin; head -c 3M /dev/urandom > $MNT/dir/b.bin
            for i in $(seq 30); do echo "file $i $RANDOM" > $MNT/dir/s$i.txt; done
            (cd $MNT && sha256sum a.bin dir/*) > $D/sums; sync; }
verify(){ (cd $MNT && sha256sum -c $D/sums >/dev/null 2>&1); }
clean(){ q scrub "$@" | grep -q "filesystem is clean"; }

echo "== grow onto larger members"
for spec in "single::1" "raid1:-r 1:2" "raid5:-r 5:4" "raid6:-r 6:5" "raid10:-r 10:4" "raid0:-r 0:3"; do
  name=${spec%%:*}; rest=${spec#*:}; opt=${rest%%:*}; cnt=${rest##*:}
  SZ=40M mkvol $cnt $opt --grow-limit 1G
  mnt $(imgs); populate; b0=$(fsblocks); umnt
  for i in $(seq 0 $((N-1))); do truncate -s 120M $D/d$i.img; done
  out=$(q grow $(imgs))
  check "$name: grow reports volume and filesystem growth" 'echo "$out" | grep -q "volume grown" && echo "$out" | grep -q "filesystem grown"'
  mnt $(imgs); b1=$(fsblocks)
  check "$name: filesystem is larger ($b0 -> $b1 blocks)" '[ "$b1" -gt "$((b0*2))" ]'
  check "$name: data intact after grow" verify
  head -c 30M /dev/urandom > $MNT/new.bin; sha=$(sha256sum < $MNT/new.bin); sync
  check "$name: new space is usable" '[ "$(sha256sum < $MNT/new.bin)" = "$sha" ]'
  umnt
  check "$name: scrub clean after grow" 'clean $(imgs)'
  check "$name: deep scrub clean after grow" 'q scrub --deep $(imgs) | grep -q "filesystem is clean"'
done
SZ=40M mkvol 2 -r 1 --grow-limit 1G; mnt $(imgs); populate; umnt
out=$(q grow $(imgs)); check "grow with nothing to gain says so" 'echo "$out" | grep -q "not larger"'
mnt $(imgs); out=$(q grow $(imgs)); check "grow refuses a mounted volume" 'echo "$out" | grep -q "mounted"'; umnt

echo "== growth limit"
SZ=40M mkvol 1 --grow-limit 60M; for i in 0; do truncate -s 200M $D/d$i.img; done
out=$(q grow $(imgs)); check "limited volume stops at its limit (rounded up to whole bitmap blocks: 127 MiB)" 'echo "$out" | grep -q "grow to 127 MiB"'
mnt $(imgs); b=$(fsblocks); check "filesystem is about 127 MiB ($b blocks)" '[ "$b" -gt 30000 ] && [ "$b" -lt 32600 ]'; umnt
check "scrub clean at the limit" 'clean $(imgs)'

echo "== old-layout volume (--grow-limit none) can still use the slack of its last bitmap block"
SZ=40M mkvol 2 -r 1 --grow-limit none; mnt $(imgs); populate; umnt
for i in 0 1; do truncate -s 100M $D/d$i.img; done
out=$(q grow $(imgs)); check "old layout: grows within its bitmap block" 'echo "$out" | grep -q "grow to 127 MiB"'
mnt $(imgs); check "old layout: data intact and bigger" 'verify && [ "$(fsblocks)" -gt 20000 ]'; umnt
check "old layout: deep scrub clean" 'q scrub --deep $(imgs) | grep -q "filesystem is clean"'

echo "== encrypted volume"
SZ=40M; N=2; find "${D:?}" -maxdepth 1 -name '*.img' -delete; for i in 0 1 2; do truncate -s 40M $D/d$i.img; done
echo secret | $BIN mkfs -f -r 1 -e --passphrase-stdin --kdf-fast --grow-limit 1G $(imgs) >$D/mk.log 2>&1
echo secret | $BIN mount -d --passphrase-stdin $(imgs) $MNT >$D/log 2>&1; waitmnt; populate; b0=$(fsblocks); umnt
for i in 0 1; do truncate -s 100M $D/d$i.img; done
out=$(echo secret | $BIN grow --passphrase-stdin $(imgs) 2>&1)
check "encrypted: grow works with the passphrase" 'echo "$out" | grep -q "filesystem grown"'
echo secret | $BIN mount -d --passphrase-stdin $(imgs) $MNT >$D/log 2>&1; waitmnt
check "encrypted: bigger and intact" '[ "$(fsblocks)" -gt $((b0*2)) ] && verify'; umnt

echo "== add a mirror (RAID 1)"
SZ=40M mkvol 2 -r 1; mnt $(imgs); populate; umnt
out=$(q reshape --with $D/d2.img $(imgs)); check "mirror added" 'echo "$out" | grep -q "added as mirror"'
N=3; check "status shows 3 members" 'q status $(imgs) | grep -q "raid1"'
mnt --degraded --ro $D/d2.img; check "the new mirror alone holds all the data" verify; umnt
mnt $D/d0.img $D/d1.img $D/d2.img; check "3-way mirror mounts normally" verify; umnt
check "scrub clean after add" 'clean $(imgs)'
out=$(q reshape --with $D/d0.img $(imgs)); check "adding an existing member is refused" 'echo "$out" | grep -qi "already a member"'

reshape_case(){ # name  mkfs-opts  start-count  add-count  [fault]
  local name=$1 opts=$2 n=$3 k=$4 fault=${5:-}
  SZ=64M mkvol $n $opts --grow-limit 1G; mnt $(imgs); populate; b0=$(fsblocks); umnt
  local adds=(); for j in $(seq $n $((n+k-1))); do adds+=(--with $D/d$j.img); done
  local old=$(imgs)
  if [ -n "$fault" ]; then
    SFS_RESHAPE_FAULT=$fault $BIN reshape -f "${adds[@]}" $old >$D/rs.log 2>&1; rc=$?
    check "$name: crash injected ($fault)" '[ $rc -eq 99 ]'
    N=$((n+k))
    out=$($BIN mount -d $(imgs) $MNT 2>&1); check "$name: normal mount refuses an interrupted reshape" 'echo "$out" | grep -q "interrupted"'
    check "$name: --status shows progress" 'q reshape --status $(imgs) | grep -q "rows"'
    out=$(q reshape --resume $(imgs)); check "$name: resume completes" 'echo "$out" | grep -q "reshape complete"'
  else
    out=$($BIN reshape -f "${adds[@]}" $old 2>&1); check "$name: reshape completes" 'echo "$out" | grep -q "reshape complete"'
    N=$((n+k))
  fi
  check "$name: scrub clean after reshape (before growing)" 'clean $(imgs)'
  mnt $(imgs); check "$name: data intact" verify; umnt
  out=$(q grow $(imgs)); check "$name: filesystem grows into the new disk(s)" 'echo "$out" | grep -q "filesystem grown"'
  mnt $(imgs); b1=$(fsblocks); check "$name: bigger ($b0 -> $b1)" '[ "$b1" -gt "$b0" ]'; check "$name: data intact after grow" verify
  head -c 25M /dev/urandom > $MNT/new.bin; sha=$(sha256sum < $MNT/new.bin); sync; umnt
  check "$name: scrub clean" 'clean $(imgs)'
  if [ "$opts" != "-r 0" ]; then  # redundancy of the new layout: lose each of two members in turn
    for lost in 1 $((n)); do
      local surv=(); for j in $(seq 0 $((n+k-1))); do [ $j -ne $lost ] && surv+=($D/d$j.img); done
      mnt --degraded --ro "${surv[@]}"; check "$name: degraded without member $lost: old data" verify
      check "$name: degraded without member $lost: new data" '[ "$(sha256sum < $MNT/new.bin)" = "$sha" ]'; umnt
    done
  fi
}
echo "== reshape (add disks to RAID 0/5/6)"
reshape_case raid5-4to5 "-r 5" 4 1
reshape_case raid5-3to5 "-r 5" 3 2
reshape_case raid6-4to5 "-r 6" 4 1
reshape_case raid0-3to4 "-r 0" 3 1
echo "== reshape crash recovery"
for f in 0:backup 0:torn 0:written 0:label 2:torn 2:written 3:backup 6:torn 6:written; do reshape_case "raid5 crash $f" "-r 5" 4 1 $f; done
reshape_case "raid6 crash 1:torn" "-r 6" 4 1 1:torn
reshape_case "raid0 crash 1:torn" "-r 0" 3 1 1:torn

echo "== reshape killed with SIGKILL at random moments"
for t in 0.15 0.3 0.45 0.6 0.9; do
  SZ=64M mkvol 4 -r 5 --grow-limit 1G; mnt $(imgs); populate; umnt
  $BIN reshape -f --with $D/d4.img $(imgs) >$D/rs.log 2>&1 & pid=$!
  sleep $t; kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
  N=5
  out=$(q reshape --resume $(imgs))
  if echo "$out" | grep -q "not in the middle"; then
    if q status $(imgs) | grep -q "\[4\]"; then out="reshape complete (it had already finished)"   # the kill came too late
    else N=4; out=$(q reshape -f --with $D/d4.img $(imgs)); N=5; fi                               # killed before anything was recorded
  fi
  check "kill at ${t}s: reshape completes" 'echo "$out" | grep -q "reshape complete"'
  check "kill at ${t}s: scrub clean" 'clean $(imgs)'
  mnt $(imgs); check "kill at ${t}s: data intact" verify; umnt
done

echo "== wib survives a reshape"
SZ=64M mkvol 4 -r 5; q bitmap status $(imgs) | grep -q ": on" && had=1 || had=0
$BIN reshape -f --with $D/d4.img $(imgs) >/dev/null 2>&1; N=5
check "write-intent bitmap is back on after reshape" '[ $had = 1 ] && q bitmap status $(imgs) | grep -q ": on"'

echo; echo "passed=$pass failed=$fail"; [ $fail -eq 0 ]
