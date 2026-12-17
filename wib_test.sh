#!/usr/bin/env bash
# Write-intent bitmap (RAID 5/6): after a crash only the marked regions are re-synchronised.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-wib; MNT=$D/mnt
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 80); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
export SFS_RUNDIR=$D/run
mnt(){ $BIN mount -d "$@" $MNT >$D/log 2>&1; waitmnt; }
umnt(){ $FU -u $MNT 2>/dev/null; for i in $(seq 50); do mountpoint -q $MNT || break; sleep 0.1; done
        for i in $(seq 100); do ls $D/run/*.sock >/dev/null 2>&1 || break; sleep 0.1; done; }
crash(){ pkill -9 -f "sfs mount.*$MNT" 2>/dev/null; sleep 0.2; $FU -uz $MNT 2>/dev/null; sleep 0.5; rm -f $D/run/*.sock; }
trap 'umnt; find "${D:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${D:?}" 2>/dev/null' EXIT
mkdir -p $MNT $D/run
N=0
imgs(){ local o=(); for i in $(seq 0 $((N-1))); do o+=($D/d$i.img); done; echo "${o[@]}"; }
mkvol(){ N=$1; shift; find "${D:?}" -maxdepth 1 -name '*.img' -delete; for i in $(seq 0 $((N-1))); do truncate -s ${SZ:-40M} $D/d$i.img; done; $BIN mkfs -f "$@" $(imgs) >$D/mk.log 2>&1 || { cat $D/mk.log; return 1; }; }
q(){ $BIN "$@" 2>&1; }
dirty(){ q status $(imgs) | sed -n 's/.*bitmap: on (\([0-9]*\) of.*/\1/p'; }
# write NAME MB: file whose every 4 KiB block starts with a marker (so blocks can be found in the images)
mk_marked(){ python3 -I - "$MNT/$1" "$2" "$1" <<'PY'
import sys,os
path,mb,tag=sys.argv[1],int(sys.argv[2]),sys.argv[3]
f=open(path,'wb')
for i in range(mb*256):
    f.write((tag+'-MARKER-%08d-'%i).encode().ljust(64,b'.')+os.urandom(4032))
f.flush(); os.fsync(f.fileno()); f.close()
PY
}
# corrupt_parity N LEVEL TAG INDEX: flip a byte in the parity (P) unit that protects the INDEX-th marked block
corrupt_parity(){ python3 -I - "$1" "$2" "$3" "$4" "$D" <<'PY'
import sys,re
n,level,tag,idx,D=int(sys.argv[1]),sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5]
pat=('%s-MARKER-%08d-'%(tag,idx)).encode()
chunk=16
for m in range(n):
    d=open('%s/d%d.img'%(D,m),'rb').read()
    o=d.find(pat)
    if o>=0 and o%4096==0:
        k=o//4096-1; row=k//chunk
        p=(n-1)-(row%n)
        off=(1+k)*4096+1000
        f=open('%s/d%d.img'%(D,p),'r+b'); f.seek(off); b=f.read(1); f.seek(off); f.write(bytes([b[0]^0x40])); f.close()
        print('corrupted parity of block',idx,'on disk',p,'row',row); sys.exit(0)
print('marker not found'); sys.exit(1)
PY
}

echo "== creation and visibility"
mkvol 4 -r 5 -L w5
check "RAID 5 volumes get a bitmap by default (label version 5)" '[ "$(python3 -I -c "import struct;print(struct.unpack(\"<Q\",open(\"$D/d0.img\",\"rb\").read(16)[8:16])[0])")" = 5 ] && q status $(imgs) | grep -q "write-intent bitmap: on (0 of 24576"'
mkvol 4 -r 5 -L w5n --no-bitmap
check "--no-bitmap keeps the old label format (version 3) and says so" '[ "$(python3 -I -c "import struct;print(struct.unpack(\"<Q\",open(\"$D/d0.img\",\"rb\").read(16)[8:16])[0])")" = 3 ] && q status $(imgs) | grep -q "write-intent bitmap: off"'
mkvol 3 -r 1 -L m1
check "RAID 1 has no bitmap line (nothing to resync)" '! q status $(imgs) | grep -q "write-intent"'
check "sfs bitmap status on RAID 1 says not applicable" 'q bitmap status $(imgs) | grep -q "not applicable"'
mkvol 4 -r 5 -L w5
mnt $(imgs); mk_marked A 3
check "writes mark regions (visible in status) ..." '[ "$(dirty)" -gt 0 ]'
sleep 7
check "... and the marks are cleared once the volume is idle" '[ "$(dirty)" = 0 ]'
check "sfs bitmap enable/disable refuse a mounted volume" '! $BIN bitmap disable $(imgs) >/dev/null 2>&1'
umnt
check "bitmap disable, then enable again, on an unmounted volume" '$BIN bitmap disable $(imgs) >/dev/null 2>&1 && q status $(imgs) | grep -q "bitmap: off" && $BIN bitmap enable $(imgs) >/dev/null 2>&1 && q status $(imgs) | grep -q "bitmap: on"'
check "an old-format RAID 5 volume can be upgraded" 'mkvol 4 -r 5 --no-bitmap -L up && $BIN bitmap enable $(imgs) >/dev/null 2>&1 && q status $(imgs) | grep -q "bitmap: on"'
check "enable on RAID 1 is refused" 'mkvol 3 -r 1 -L m1 && ! $BIN bitmap enable $(imgs) >/dev/null 2>&1'

echo "== crash recovery touches only the marked regions"
torn(){ # name, members, mkfs level args, extra mkfs flag
  local nm=$1 n=$2 lv=$3 extra=${4:-}
  mkvol $n $lv $extra -L t$nm >/dev/null || { bad "$nm: mkfs"; return; }
  mnt $(imgs); mk_marked A 4; sleep 7
  mk_marked B 2
  check "$nm: regions are marked at the moment of the crash" '[ "$(dirty)" -gt 0 ] || [ -n "'"$extra"'" ]'
  crash
  # tear parity in an OLD region (A, written 7 s ago and closed) and in a NEW one (B, in flight)
  corrupt_parity $n x A 300 >/dev/null; corrupt_parity $n x B 100 >/dev/null
  mnt $(imgs); sleep 1; umnt
  local out; out=$($BIN scrub $(imgs) 2>&1)
  if [ -n "$extra" ]; then
    check "$nm without a bitmap: the full resync fixes both torn stripes" 'echo "$out" | grep -q "0 parity inconsistenc"'
  else
    check "$nm: the torn stripe in the in-flight region was repaired by the recovery" 'echo "$out" | grep -qE "(^|[^0-9])1 parity inconsistenc"'
    check "$nm: the torn stripe in the untouched region was (correctly) not scanned" '$BIN scrub --repair $(imgs) >/dev/null 2>&1; $BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'
  fi
}
torn r5 4 "-r 5"
torn r5old 4 "-r 5" "--no-bitmap"
torn r6 5 "-r 6"

echo "== crash while data is flowing: data intact, scrub clean"
for spec in "5|4|-r 5" "6|5|-r 6" "50|6|-r 50 -g 3" "15|6|-r 15" "51|6|-r 51 -g 3"; do
  IFS='|' read nm n lv <<<"$spec"
  mkvol $n $lv -L c$nm >/dev/null; mnt $(imgs)
  head -c 3000000 /dev/urandom > $D/ref; dd if=$D/ref of=$MNT/f bs=1M conv=fsync 2>/dev/null
  ( while :; do head -c 100000 /dev/urandom > $MNT/busy 2>/dev/null; done ) & BP=$!
  sleep 0.7; crash; kill $BP 2>/dev/null; wait $BP 2>/dev/null
  mnt $(imgs); sleep 0.5
  check "raid$nm: remount after a crash under load; fsynced data intact" 'cmp $MNT/f $D/ref'
  umnt
  check "raid$nm: scrub clean afterwards" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'
done

echo "== degraded + crash"
mkvol 4 -r 5 -L dg; mnt $(imgs); mk_marked A 2; crash
check "a crashed bitmap volume still mounts degraded (no resync possible) and serves data" 'mnt --degraded $D/d0.img $D/d1.img $D/d3.img; ls -l $MNT/A | grep -q 2097152; r=$?; umnt; [ $r = 0 ]'

echo "== speed (information only)"
for nb in "" "--no-bitmap"; do
  SZ=200M mkvol 4 -r 5 $nb -L sp >/dev/null; mnt $(imgs)
  t=$(python3 -I -c "
import os,time
f=open('$MNT/s','wb'); t=time.time()
for i in range(2000): f.write(os.urandom(4096)); 
f.flush(); os.fsync(f.fileno()); print('%.2f'%(time.time()-t))")
  r=$(python3 -I -c "
import os,time,random
fd=os.open('$MNT/s',os.O_RDWR); t=time.time(); random.seed(1)
for i in range(400):
    os.pwrite(fd,os.urandom(4096),random.randrange(0,2000)*4096)
    if i%8==0: os.fsync(fd)
os.fsync(fd); print('%.2f'%(time.time()-t))")
  echo "  info: ${nb:-with bitmap}: 8 MiB sequential write+fsync ${t}s; 400 random 4 KiB writes (fsync every 8) ${r}s"
  umnt
done

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
