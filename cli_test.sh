#!/usr/bin/env bash
# mkfs.sfs / mount.sfs / fsck.sfs behaviour, whole-device formatting (loop devices), safety checks.
set -u
SRC=$(cd "$(dirname "$0")" && pwd)
D=/tmp/sfs-cli; MNT=$D/mnt; BIN=$D/sfs
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 60); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
LOOPLIST=/tmp/sfs-cli-loops
cleanup(){ umount $MNT 2>/dev/null; fusermount3 -uz $MNT 2>/dev/null; for l in $(cat $LOOPLIST 2>/dev/null); do losetup -d $l 2>/dev/null; done; rm -rf $D /sbin/mount.sfs $LOOPLIST; }
trap cleanup EXIT
rm -rf $D; mkdir -p $MNT; cp $SRC/target/release/sfs $BIN
for n in mkfs.sfs mount.sfs fsck.sfs; do ln -s $BIN $D/$n; done
mkloop(){ truncate -s ${2:-64M} $D/$1.img; l=$(losetup -f --show $D/$1.img) || return 1; echo $l >> $LOOPLIST; echo $l; }

echo "== multi-call binary and argument validation"
$D/mkfs.sfs -s 32M $D/a.img | grep -q formatted && ok "mkfs.sfs personality formats an image" || bad "mkfs.sfs personality"
check "refuses to overwrite an existing SFS volume without -f (non-interactive)" '! $D/mkfs.sfs $D/a.img 2>$D/err; grep -q "use -f" $D/err'
check "-f overwrites it" '$D/mkfs.sfs -f $D/a.img >/dev/null'
printf '\x53\xef' | dd of=$D/b.img bs=1 seek=1080 conv=notrunc status=none 2>/dev/null; truncate -s 32M $D/b.img
check "refuses a file carrying an ext4 signature" '! $D/mkfs.sfs $D/b.img 2>$D/err; grep -q "ext2/3/4" $D/err'
check "-f overrides the ext4 signature" '$D/mkfs.sfs -f $D/b.img >/dev/null'
check "raid5 with 2 devices is rejected" '! $D/mkfs.sfs -r 5 -s 32M $D/x1.img $D/x2.img 2>$D/err; grep -q "at least 3" $D/err'
check "several devices without --raid are rejected" '! $D/mkfs.sfs -s 32M $D/x1.img $D/x2.img 2>$D/err; grep -q "choose a RAID level" $D/err'
check "same device twice is rejected" '! $D/mkfs.sfs -r 1 -s 32M $D/x1.img $D/x1.img 2>/dev/null'
check "image under 16 MiB is rejected" '! $D/mkfs.sfs -s 8M $D/tiny.img 2>$D/err; grep -q "16 MiB" $D/err'

echo "== whole-drive formatting on a real block device (loop)"
L0=$(mkloop d0) || { echo "  SKIP: no loop devices"; echo "passed=$pass failed=$fail"; exit 0; }
echo "  using $L0"
if command -v mkfs.ext4 >/dev/null; then
  mkfs.ext4 -q -F $L0
  check "blkid sees ext4 before" 'blkid -o value -s TYPE $L0 | grep -q ext4'
  check "refuses to destroy an ext4 filesystem without -f" '! $D/mkfs.sfs $L0 2>$D/err; grep -q ext2/3/4 $D/err'
fi
check "--size is refused for a block device" '! $D/mkfs.sfs -f -s 64M $L0 2>/dev/null'
$D/mkfs.sfs -f $L0 | sed 's/^/    /'
check "ext4 signature is gone after format" '! blkid -o value -s TYPE $L0 | grep -q ext4'
check "no stray signature at the old btrfs/ext4 offsets" '[ "$(dd if=$L0 bs=1 skip=1080 count=2 status=none | xxd -p)" != 53ef ]'
$BIN mount $L0 $MNT >$D/log 2>&1 & MPID=$!; waitmnt
check "mounted device appears as the source in /proc/mounts" 'grep -q "^$L0 $MNT fuse" /proc/self/mounts'
check "mkfs refuses while the device is mounted (even with -f)" '! $D/mkfs.sfs -f $L0 2>$D/err; grep -q "is mounted" $D/err'
dd if=/dev/urandom of=$MNT/f bs=1M count=10 status=none; S=$(md5sum < $MNT/f); umount $MNT; wait $MPID 2>/dev/null
$BIN mount $L0 $MNT >$D/log 2>&1 & MPID=$!; waitmnt; check "data persisted on the raw block device" '[ "$(md5sum < $MNT/f)" = "$S" ]'; umount $MNT; wait $MPID 2>/dev/null
check "scrub of the block device is clean" '$BIN scrub $L0 >/dev/null'

echo "== formatting USED drives (wipe + RAID initialisation path)"
L1=$(mkloop d1); L2=$(mkloop d2); L3=$(mkloop d3)
for l in $L1 $L2 $L3; do dd if=/dev/urandom of=$l bs=1M status=none 2>/dev/null; done   # garbage everywhere
OUT=$($D/mkfs.sfs -f -r 5 --init-parity $L1 $L2 $L3 2>&1); echo "$OUT" | sed 's/^/    /' | tail -2
check "--init-parity on real block devices (parallel scan) corrects the garbage parity" 'echo "$OUT" | grep -q "parity initialised ([1-9][0-9]* stripe"'
check "RAID 5 on used drives: scrub clean" '$BIN scrub $L1 $L2 $L3 | grep -q "0 parity inconsistencies"'
$BIN mount $L1 $L2 $L3 $MNT >$D/log 2>&1 & MPID=$!; waitmnt
check "RAID 5 mount lists every member as the source" 'grep -q "^$L1,$L2,$L3 " /proc/self/mounts'
dd if=/dev/urandom of=$MNT/f bs=1M count=12 status=none; S=$(md5sum < $MNT/f)
check "mkfs refuses on ANY mounted member" '! $D/mkfs.sfs -f $L2 2>$D/err; grep -q "is mounted" $D/err'
umount $MNT; wait $MPID 2>/dev/null
$BIN mount --degraded $L1 $L3 $MNT >$D/log 2>&1 & MPID=$!; waitmnt
check "RAID 5 on real devices: survives a missing member" '[ "$(md5sum < $MNT/f)" = "$S" ]'; umount $MNT; wait $MPID 2>/dev/null
$BIN rebuild -f $L2 $L1 $L3 >/dev/null; check "rebuild onto the real device, scrub clean" '$BIN scrub $L1 $L2 $L3 >/dev/null'
echo "  -- default (no parity scan) on garbage-filled block devices"
for l in $L1 $L2 $L3; do dd if=/dev/urandom of=$l bs=1M status=none 2>/dev/null; done
S0=$(date +%s.%N); $D/mkfs.sfs -f -r 5 $L1 $L2 $L3 >$D/out 2>&1; E0=$(date +%s.%N)
check "default mkfs -r 5 skips the scan (took $(python3 -c "print(round($E0-$S0,2))")s)" 'grep -q "not pre-initialised" $D/out'
$BIN mount $L1 $L2 $L3 $MNT >$D/log 2>&1 & MPID=$!; waitmnt; dd if=/dev/urandom of=$MNT/g bs=1M count=10 status=none; S2=$(md5sum < $MNT/g); umount $MNT; wait $MPID 2>/dev/null
for victim in $L1 $L2 $L3; do
  others=$(for x in $L1 $L2 $L3; do [ $x != $victim ] && echo $x; done)
  $BIN mount --degraded $others $MNT >$D/log 2>&1 & MPID=$!; waitmnt
  check "lazy-initialised RAID 5 on block devices survives losing $victim" '[ "$(md5sum < $MNT/g)" = "$S2" ]'; umount $MNT; wait $MPID 2>/dev/null
  $BIN rebuild -f $victim $others >/dev/null      # the survivors moved on; the removed member is stale until rebuilt
done
check "scrub clean" '$BIN scrub $L1 $L2 $L3 >/dev/null'

echo "== mount helper (mount.sfs) runs as a daemon"
$D/mount.sfs $L0 $MNT -o rw >$D/helper.out 2>&1; rc=$?
check "mount.sfs returns promptly with success" '[ $rc = 0 ] && mountpoint -q $MNT'
check "the daemon keeps serving after the helper returned" 'echo hi > $MNT/h && [ "$(cat $MNT/h)" = hi ]'
PID=$(pgrep -f "sfs.*$MNT" | head -1); umount $MNT; sleep 0.8
ST=$(awk '/^State:/{print $2}' /proc/$PID/status 2>/dev/null)
check "daemon exits after umount (clean shutdown ran)" '[ -z "$ST" ] || [ "$ST" = Z ]'
if cp $BIN /sbin/mount.sfs 2>/dev/null && mount -t sfs $L0 $MNT 2>$D/err; then
  check "plain 'mount -t sfs DEVICE DIR' works through the helper" 'mountpoint -q $MNT && [ "$(cat $MNT/h)" = hi ]'; umount $MNT
else echo "  SKIP: mount(8) integration unavailable here ($(head -c 100 $D/err))"; fi
rm -f /sbin/mount.sfs

echo "== fsck.sfs"
check "fsck.sfs -n on a clean volume exits 0" '$D/fsck.sfs -n $L0 >/dev/null'
python3 - <<PY
f=open("$L1","r+b"); f.seek((1+1300)*4096+5); b=f.read(1); f.seek((1+1300)*4096+5); f.write(bytes([b[0]^1])); f.close()
PY
echo "  (corrupted one bit on member $L1; RAID 5 should recover it)"
check "fsck.sfs -n reports a recoverable error (exit 4, read-only)" '$D/fsck.sfs -n $L1 $L2 $L3 >/dev/null; [ $? = 4 ]'
check "fsck.sfs -y repairs it from parity" '$D/fsck.sfs -y $L1 $L2 $L3 >/dev/null && $D/fsck.sfs -n $L1 $L2 $L3 >/dev/null'

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
