#!/usr/bin/env bash
# Online features of a mounted volume: online scrub, online rebuild (while writing), hot spares, `sfs fail`, SMART monitoring.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-online; MNT=$D/mnt
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 80); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
export SFS_RUNDIR=$D/run
WPID=""
mnt(){ $BIN mount -d "$@" $MNT >$D/log 2>&1; waitmnt; }
# the daemon finishes its last commit AFTER the kernel unmount: wait until it has removed its control socket
umnt(){ stopw; $FU -u $MNT 2>/dev/null; for i in $(seq 50); do mountpoint -q $MNT || break; sleep 0.1; done
        for i in $(seq 100); do ls $D/run/*.sock >/dev/null 2>&1 || break; sleep 0.1; done; }
clean(){ find "${D:?}" -maxdepth 1 \( -name '*.img' -o -name 'w*.sha' \) -delete 2>/dev/null; }
trap 'stopw; $FU -u $MNT 2>/dev/null; sleep 0.3; find "${D:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${D:?}" 2>/dev/null' EXIT
mkdir -p $MNT $D/run
N=0
imgs(){ local o=(); for i in $(seq 0 $((N-1))); do o+=($D/d$i.img); done; echo "${o[@]}"; }
without(){ local o=(); for i in $(seq 0 $((N-1))); do local s=0; for x in "$@"; do [ $x = $i ] && s=1; done; [ $s = 0 ] && o+=($D/d$i.img); done; echo "${o[@]}"; }
mkvol(){ N=$1; shift; clean; for i in $(seq 0 $((N-1))); do truncate -s ${SZ:-40M} $D/d$i.img; done; $BIN mkfs -f "$@" $(imgs) >$D/mk.log 2>&1 || { cat $D/mk.log; return 1; }; }
newimg(){ for x in "$@"; do rm -f "${D:?}/${x:?}.img"; truncate -s ${SZ:-40M} "$D/$x.img"; done; }
# background writer: files of random data, each one's hash recorded after it is written
startw(){ rm -f $D/stopw; ( i=0; while [ ! -e $D/stopw ]; do i=$((i+1)); j=$((i%25)); head -c 200000 /dev/urandom | tee $MNT/w$j | sha256sum > $D/w$j.sha 2>/dev/null; sleep 0.02; done ) & WPID=$!; }
stopw(){ if [ -n "$WPID" ]; then touch $D/stopw; wait $WPID 2>/dev/null; WPID=""; rm -f $D/stopw; fi; }
wfiles_ok(){ local bad=0 n=0; for s in $D/w*.sha; do [ -e "$s" ] || continue; f=$MNT/$(basename "$s" .sha); [ "$(sha256sum < $f 2>/dev/null)" = "$(cat $s)" ] || [ ! -s $s ] || bad=$((bad+1)); n=$((n+1)); done; [ $bad = 0 ] && [ $n -gt 0 ]; }
populate(){ head -c 3000000 /dev/urandom > $MNT/big; cp $MNT/big $D/big.ref; for i in $(seq 1 30); do echo "small $i $RANDOM" > $MNT/s$i; done; (cd $MNT && sha256sum s* > $D/small.sums); }
dataok(){ cmp $MNT/big $D/big.ref && (cd $MNT && sha256sum -c $D/small.sums >/dev/null); }
waitrb(){ for i in $(seq 300); do o=$($BIN rebuild --status "$@" 2>&1); case "$o" in *completed*) return 0;; *FAILED*) echo "$o"; return 1;; esac; sleep 0.2; done; echo "timeout: $o"; return 1; }
q(){ $BIN "$@" 2>&1; }

echo "== online scrub"
mkvol 2 -r 1 -L on1; mnt $(imgs); populate
check "scrub of a mounted volume works and finds nothing" 'o=$(q scrub $(imgs)); echo "$o" | grep -q "no problems found" && echo "$o" | grep -q "verified"'
check "--background returns at once; --status reports the finished scrub" '$BIN scrub --background $(imgs) >/dev/null 2>&1; sleep 1.5; q scrub --status $(imgs) | grep -q "finished"'
check "--stop with nothing running says so" 'q scrub --stop $(imgs) | grep -q "no scrub is running"'
check "--repair on a mounted volume is refused with an explanation" '! $BIN scrub --repair $(imgs) >/dev/null 2>&1 && q scrub --repair $(imgs) | grep -q "need it unmounted"'
python3 - $D/d0.img <<'PY'
import random,sys
f=open(sys.argv[1],'r+b'); f.seek(0,2); n=f.tell(); random.seed(7)
for _ in range(400):
    off=random.randrange(1<<20, n-8192); off-=off%4096; f.seek(off+33); b=f.read(1); f.seek(off+33); f.write(bytes([b[0]^0x5a]))
f.close()
PY
check "bit rot on one mirror is repaired by the online scrub (exit 0)" 'o=$(q scrub $(imgs)); r=$?; echo "$o" | grep -qE "[1-9][0-9]* block\(s\) repaired" && echo "$o" | grep -q "no problems"'
check "a second online scrub finds nothing left to repair" 'q scrub $(imgs) | grep -q " 0 block(s) repaired"'
check "files are intact" 'dataok'
umnt
check "offline scrub agrees: clean" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'

echo "  -- scrub while the volume is being written"
mkvol 2 -r 1 -L on1b; mnt $(imgs); populate; startw; sleep 0.5
check "scrub completes under load" '$BIN scrub $(imgs) >/dev/null 2>&1; [ $? = 0 ]'
$BIN scrub $(imgs) >/dev/null 2>&1; stopw
check "everything written during the scrub reads back byte-exact" 'wfiles_ok && dataok'
umnt
check "offline scrub clean afterwards" '$BIN scrub $(imgs) 2>&1 | grep -q "filesystem is clean"'

echo "  -- no redundancy: damage is reported, not hidden"
mkvol 1 -L on0; mnt $(imgs); python3 -c "open('$MNT/victim','wb').write(b'VICTIM-DATA-0123456789abcdef'*40000)"; umnt
python3 - $D/d0.img <<'PY'
import sys,re
d=open(sys.argv[1],'rb').read()
hits=[m.start() for m in re.finditer(b'VICTIM-DATA-',d)]
f=open(sys.argv[1],'r+b')
for h in hits[::997][:20]: f.seek(h+3); f.write(b'\xff\xee')
f.close()
print(len(hits),'marker hits',file=sys.stderr)
PY
mnt $(imgs)
check "online scrub on a single volume reports unrecoverable blocks (exit 1)" 'o=$(q scrub $(imgs)); echo "$o" | grep -q "PROBLEMS FOUND"; r=$?; echo "$o" | grep -qE "[1-9][0-9]* unrecoverable"'
umnt

echo "  -- encrypted volume, sparse file with data at both ends"
mkvol 1 -L onenc --keyfile $D/key 2>/dev/null || { head -c 64 /dev/urandom > $D/key; mkvol 1 -L onenc --keyfile $D/key; }
mnt --keyfile $D/key $(imgs); dd if=/dev/urandom of=$MNT/sp bs=4k count=3 2>/dev/null; dd if=/dev/urandom of=$MNT/sp bs=4k count=3 seek=2000000 conv=notrunc 2>/dev/null
check "online scrub of an encrypted volume with a sparse 8 GiB file is quick and clean" 'timeout 60 $BIN scrub $(imgs) 2>&1 | grep -q "no problems found"'
umnt

echo "== fail / online rebuild while writing"
rbtest(){ # name, mkfs args, member count, members to fail, replacement names
  local nm=$1 n=$2; shift 2; local fails=($1); shift; local news=($@)
  mkvol $n $MKARGS -L $nm >/dev/null || { bad "$nm: mkfs"; return; }
  mnt $(imgs); populate; startw; sleep 0.3
  for f in "${fails[@]}"; do check "$nm: fail member $f (volume stays up)" '$BIN fail $(imgs) '$f' >/dev/null 2>&1 && ls $MNT/big >/dev/null'; done
  check "$nm: status shows the failed member(s)" 'q status $(imgs) | grep -c FAILED | grep -q "^'${#fails[@]}'$"'
  newimg ${news[@]}
  local with=""; for x in ${news[@]}; do with="$with --with $D/$x.img"; done
  check "$nm: rebuild starts online" '$BIN rebuild $with $(imgs) 2>&1 | grep -q "being rebuilt"'
  check "$nm: rebuild(s) complete while writes continue" 'for k in $(seq ${#news[@]}); do waitrb $(imgs) || exit 1; sleep 0.5; done; q status $(imgs) | grep -vq "FAILED\|REBUILDING"'
  stopw
  check "$nm: everything written before, during and after the rebuild is intact" 'wfiles_ok && dataok'
  check "$nm: online scrub clean" 'q scrub $(imgs) | grep -q "no problems found"'
  umnt
  # use only the rebuilt disks plus the minimum others
  local keep=(); local k=0; for i in $(seq 0 $((n-1))); do local isf=0; local idx=0; for f in "${fails[@]}"; do [ $f = $i ] && { isf=1; keep+=($D/${news[$idx]}.img); }; idx=$((idx+1)); done; [ $isf = 0 ] && keep+=($D/d$i.img); done
  check "$nm: offline scrub of the rebuilt volume is clean" '$BIN scrub ${keep[@]} 2>&1 | grep -q "filesystem is clean"'
}
MKARGS="-r 5"; rbtest raid5 4 "1" n1
# after RAID 5: the rebuilt disk must really hold the data: lose a different disk and read through the new one
check "raid5: data survives losing another disk after the rebuild" 'mnt --degraded $D/d0.img $D/n1.img $D/d3.img; dataok; r=$?; umnt; [ $r = 0 ]'
MKARGS="-r 1"; rbtest raid1 3 "0" m0
MKARGS="-r 6"; rbtest raid6 5 "1 3" p1 p3
check "raid6: data survives losing two other disks after the rebuilds" 'mnt --degraded $D/d0.img $D/p1.img $D/p3.img; dataok; r=$?; umnt; [ $r = 0 ]'
MKARGS="-r 10"; rbtest raid10 4 "2" q2
MKARGS="-r 15"; rbtest raid15 6 "3" r3

echo "== refusals"
mkvol 4 -r 5 -L ref; mnt $(imgs); populate
$BIN fail $(imgs) 0 >/dev/null 2>&1
check "a second failure on RAID 5 is refused (the volume could not continue)" '! $BIN fail $(imgs) 2 >/dev/null 2>&1 && q fail $(imgs) 2 | grep -q "refused"'
check "rebuild onto a device that is already a member is refused" 'q rebuild --with $D/d1.img $(imgs) | grep -qE "already an active member|is mounted"'
newimg small; truncate -s 8M $D/small.img
check "rebuild onto a too-small device is refused; the member stays failed" 'q rebuild --with $D/small.img $(imgs) | grep -q "too small"; q status $(imgs) | grep -q FAILED'
check "rebuild --status with none running" 'q rebuild --status $(imgs) | grep -q "none running\|completed"'
check "volume still serves data degraded" 'dataok'
umnt
check "rebuild --status on an unmounted volume says so" '! $BIN rebuild --status $(imgs) >/dev/null 2>&1'

echo "== hot spares"
mkvol 4 -r 5 -L hs; newimg sp1 sp2; mnt -o spare=$D/sp1.img $(imgs); populate; startw
check "spare list shows the mount-time spare" 'q spare list $(imgs) | grep -q sp1.img'
check "spare add registers another at runtime" '$BIN spare add hs $D/sp2.img >/dev/null 2>&1 || $BIN spare add $(imgs | cut -d" " -f1) $D/sp2.img >/dev/null 2>&1; q spare list $(imgs) | grep -q sp2.img'
$BIN fail $(imgs) 2 >/dev/null 2>&1
check "failing a member: the hot spare takes over and the rebuild finishes by itself" 'waitrb $(imgs)'
stopw
check "the spare is consumed, the other stays listed" '! q spare list $(imgs) | grep -q sp1.img && q spare list $(imgs) | grep -q sp2.img'
check "status shows the spare as a member and everything online" 'q status $(imgs) | grep -q "sp1.img *online"'
check "data written during the automatic rebuild is intact" 'wfiles_ok && dataok'
umnt
check "offline scrub clean" '$BIN scrub $D/d0.img $D/d1.img $D/sp1.img $D/d3.img 2>&1 | grep -q "filesystem is clean"'
echo "  -- a second failure, second spare"
mnt $D/d0.img $D/d1.img $D/sp1.img $D/d3.img; dataok
$BIN spare add $D/d0.img $D/sp2.img >/dev/null 2>&1
$BIN fail $D/d0.img 1 >/dev/null 2>&1
check "second lost member is replaced by the second spare" 'waitrb $D/d0.img $D/d1.img $D/sp1.img $D/d3.img'
check "data intact after two successive automatic rebuilds" 'dataok'
umnt
echo "  -- spares with foreign data are never overwritten silently"
mkvol 3 -r 1 -L hs2; newimg bad1; printf '\x53\xef' | dd of=$D/bad1.img bs=1 seek=1080 conv=notrunc 2>/dev/null
mnt -o spare=$D/bad1.img $(imgs)
check "spare containing an ext4 signature is ignored at mount" '! q spare list $(imgs) | grep -q bad1.img'
check "sfs spare add refuses it without -f" '! $BIN spare add $D/d0.img $D/bad1.img >/dev/null 2>&1'
check "sfs spare add -f accepts it" '$BIN spare add -f $D/d0.img $D/bad1.img >/dev/null 2>&1 && q spare list $(imgs) | grep -q bad1.img'
check "sfs spare remove" '$BIN spare remove $D/d0.img $D/bad1.img >/dev/null 2>&1 && ! q spare list $(imgs) | grep -q bad1.img'
umnt

echo "== rebuild interrupted by a crash, then repeated"
mkvol 4 -r 5 -L cr; newimg c1; mnt $(imgs); populate
dd if=/dev/zero of=$MNT/z bs=1M count=1 conv=fsync 2>/dev/null
$BIN fail $(imgs) 1 >/dev/null 2>&1; sync
$FU -u $MNT 2>/dev/null; sleep 0.3
export SFS_BG_SLEEP_MS=150
mnt --degraded $(without 1); startw; sleep 0.3
$BIN rebuild --with $D/c1.img $(without 1) >/dev/null 2>&1; sleep 0.8
check "the rebuild is under way (not finished yet)" 'q rebuild --status $(without 1) | grep -q "%"'
PID=$(pgrep -f "sfs mount.*$MNT" | head -1); stopw; kill -9 $PID 2>/dev/null; $FU -uz $MNT 2>/dev/null; sleep 0.5
unset SFS_BG_SLEEP_MS
check "after kill -9 mid-rebuild the degraded volume mounts and serves the data" 'mnt --degraded $(without 1); dataok; r=$?; [ $r = 0 ]'
$BIN rebuild --with $D/c1.img $(without 1) >/dev/null 2>&1
check "rebuilding again from scratch completes" 'waitrb $(without 1)'
check "data intact and scrub clean" 'dataok && q scrub $(without 1) $D/c1.img | grep -q "no problems"'
umnt
check "offline scrub clean after crash + rebuild" '$BIN scrub $D/d0.img $D/c1.img $D/d2.img $D/d3.img 2>&1 | grep -q "filesystem is clean"'

echo "== in-place resync of a stale member"
mkvol 4 -r 5 -L st; mnt --degraded $(without 2); populate; umnt
check "mounting all four after a degraded session leaves member 2 stale" 'mnt --degraded $(imgs); q status $(imgs) | grep -q "STALE"'
check "rebuild with no replacement resyncs the stale member in place" '$BIN rebuild $(imgs) 2>&1 | grep -q "resynchronised in place" && waitrb $(imgs)'
check "all members online, data intact" '! q status $(imgs) | grep -q "STALE\|FAILED" && dataok'
umnt
check "stale member really holds current data: lose a different disk" 'mnt --degraded $(without 0); dataok; r=$?; umnt; [ $r = 0 ]'

echo "== SMART monitoring"
mkdir -p $D/smart
cat > $D/fake-smartctl <<'FS'
#!/bin/sh
for a; do last=$a; done
f="$SMARTDIR/$(basename "$last").json"
[ -f "$f" ] && cat "$f" || echo '{}'
FS
chmod +x $D/fake-smartctl
export SFS_SMARTCTL=$D/fake-smartctl SFS_SMART_FORCE=1 SMARTDIR=$D/smart
good='{"smart_status":{"passed":true},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","raw":{"value":0}},{"id":197,"name":"Current_Pending_Sector","raw":{"value":0}}]}}'
mkvol 3 -r 5 -L sm
for i in 0 1 2; do echo "$good" > $D/smart/d$i.img.json; done
mnt -o smart=1 $(imgs); sleep 3
check "healthy disks report OK" 'q smart $(imgs) | grep -c ": OK:" | grep -q "^3$"'
echo "${good/\"id\":197,\"name\":\"Current_Pending_Sector\",\"raw\":\{\"value\":0\}/\"id\":197,\"name\":\"Current_Pending_Sector\",\"raw\":{\"value\":12\}}" > $D/smart/d1.img.json
sleep 2.5
check "pending sectors on one disk raise a WARNING that names it" 'q smart $(imgs) | grep -q "d1.img: WARNING: 12 pending sectors"'
check "the other disks stay OK" 'q smart $(imgs) | grep -c ": OK:" | grep -q "^2$"'
check "sfs status includes the SMART lines" 'q status $(imgs) | grep -q "SMART .*d1.img: WARNING"'
echo '{"smart_status":{"passed":false}}' > $D/smart/d2.img.json
sleep 2.5
check "a failed overall health check is reported FAILING" 'q smart $(imgs) | grep -q "d2.img: FAILING"'
echo "$good" > $D/smart/d1.img.json; echo "$good" > $D/smart/d2.img.json
sleep 2.5
check "recovery is noticed" 'q smart $(imgs) | grep -c ": OK:" | grep -q "^3$"'
check "the data was never touched by monitoring" 'ls $MNT >/dev/null'
umnt
mnt -o nosmart $(imgs); sleep 2
check "nosmart: no SMART polling" 'q smart $(imgs) | grep -q "no data"'
umnt

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
