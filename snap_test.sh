#!/usr/bin/env bash
# Snapshots: read-only copy-on-write copies of the whole tree under /.snapshots.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-snap; MNT=$D/mnt
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 80); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
export SFS_RUNDIR=$D/run
mnt(){ $BIN mount -d "$@" $MNT >$D/log 2>&1; waitmnt; }
umnt(){ $FU -u $MNT 2>/dev/null; for i in $(seq 50); do mountpoint -q $MNT || break; sleep 0.1; done
        for i in $(seq 100); do ls $D/run/*.sock >/dev/null 2>&1 || break; sleep 0.1; done; }
crash(){ pkill -9 -f "sfs mount.*$MNT"; sleep 0.3; $FU -uz $MNT 2>/dev/null; find "${D:?}/run" -name '*.sock' -delete 2>/dev/null; sleep 0.3; }
trap 'umnt; find "${D:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${D:?}" 2>/dev/null' EXIT
mkdir -p $MNT $D/run
N=0
imgs(){ local o=(); for i in $(seq 0 $((N-1))); do o+=($D/d$i.img); done; echo "${o[@]}"; }
mkvol(){ N=$1; shift; find "${D:?}" -maxdepth 1 -name '*.img' -delete; for i in $(seq 0 $((N-1))); do truncate -s ${SZ:-64M} $D/d$i.img; done
         $BIN mkfs -f "$@" $(imgs) >$D/mk.log 2>&1 || { cat $D/mk.log; return 1; }; }
q(){ $BIN "$@" 2>&1; }
clean(){ q scrub --deep "$@" | grep -q "filesystem is clean"; }
freeblk(){ stat -f -c %f $MNT; }
snaps(){ q snapshot list $(imgs); }

echo "== basics: contents are frozen, everything in a snapshot is read-only"
SZ=96M mkvol 1
mnt $(imgs)
mkdir -p $MNT/d/sub $MNT/empty; echo one > $MNT/d/f; echo deep > $MNT/d/sub/g; head -c 3M /dev/urandom > $MNT/big
ln $MNT/d/f $MNT/hl; ln -s d/f $MNT/sl; mkfifo $MNT/ff; setfattr -n user.k -v v1 $MNT/d/f
mkdir $MNT/acl; setfacl -m u:nobody:rx $MNT/acl 2>/dev/null; echo "ünï cödé" > "$MNT/ünï"
truncate -s 5G $MNT/sparse; printf 'MARK-A' | dd of=$MNT/sparse bs=1 seek=4000000000 conv=notrunc 2>/dev/null
(cd $MNT && sha256sum big d/f d/sub/g "ünï" > $D/sums); sync
out=$(q snapshot create s1 $(imgs)); check "create reports inodes" 'echo "$out" | grep -q "created (1[0-9] inodes)"'
check "list shows it" 'snaps | grep -q " s1\$"'
S=$MNT/.snapshots/s1
# change the live tree in every way
echo two > $MNT/d/f; printf 'OVER' | dd of=$MNT/big bs=1 seek=1000 conv=notrunc 2>/dev/null; echo more >> $MNT/d/sub/g
rm $MNT/hl; rmdir $MNT/empty; mv "$MNT/ünï" $MNT/renamed; truncate -s 100 $MNT/sparse; setfattr -n user.k -v v2 $MNT/d/f; rm -r $MNT/acl; sync
check "snapshot still has the old file contents" '(cd $S && sha256sum -c $D/sums >/dev/null 2>&1)'
check "old directory, hard link, symlink, fifo, empty dir exist" '[ -d $S/empty ] && [ "$(stat -c %h $S/hl)" = 2 ] && [ -L $S/sl ] && [ "$(readlink $S/sl)" = d/f ] && [ -p $S/ff ] && [ -d $S/acl ]'
check "the hard link inside the snapshot is one inode" '[ "$(stat -c %i $S/hl)" = "$(stat -c %i $S/d/f)" ]'
check "xattr as it was" '[ "$(getfattr -n user.k --only-values $S/d/f)" = v1 ] && [ "$(getfattr -n user.k --only-values $MNT/d/f)" = v2 ]'
check "ACL as it was" 'getfacl -p $S/acl 2>/dev/null | grep -q "user:nobody:r-x"'
check "sparse file keeps its size and data mark" '[ "$(stat -c %s $S/sparse)" = 5368709120 ] && [ "$(dd if=$S/sparse bs=1 skip=4000000000 count=6 2>/dev/null)" = MARK-A ]'
check "live tree is unaffected by the snapshot" '[ "$(cat $MNT/d/f)" = two ] && [ ! -e $MNT/hl ]'
check "snapshots do not contain snapshots" '[ ! -e $S/.snapshots ]'
echo x > $S/new 2>/dev/null; r1=$?; mkdir $S/nd 2>/dev/null; r2=$?; rm $S/big 2>/dev/null; r3=$?; rmdir $S/empty 2>/dev/null; r4=$?
mv $S/big $S/b2 2>/dev/null; r5=$?; mv $MNT/d/f $S/ 2>/dev/null; r6=$?; ln $S/big $MNT/lnk 2>/dev/null; r7=$?; ln $MNT/d/f $S/lnk 2>/dev/null; r8=$?
chmod 777 $S/big 2>/dev/null; r9=$?; chown 1:1 $S/big 2>/dev/null; r10=$?; truncate -s 0 $S/big 2>/dev/null; r11=$?
echo z >> $S/big 2>/dev/null; r12=$?; setfattr -n user.q -v 1 $S/big 2>/dev/null; r13=$?; setfattr -x user.k $S/d/f 2>/dev/null; r14=$?
ln -s x $S/symlink 2>/dev/null; r15=$?; mkfifo $S/ff2 2>/dev/null; r16=$?; touch $S/big 2>/dev/null; r17=$?
rmdir $MNT/.snapshots/s1 2>/dev/null; r18=$?; mkdir $MNT/.snapshots/s2 2>/dev/null; r19=$?; rm -r $MNT/.snapshots 2>/dev/null; r20=$?
check "every change inside a snapshot is refused (EROFS)" '[ $r1 -ne 0 ] && [ $r2 -ne 0 ] && [ $r3 -ne 0 ] && [ $r4 -ne 0 ] && [ $r5 -ne 0 ] && [ $r6 -ne 0 ] && [ $r7 -ne 0 ] && [ $r8 -ne 0 ] && [ $r9 -ne 0 ] && [ $r10 -ne 0 ] && [ $r11 -ne 0 ] && [ $r12 -ne 0 ] && [ $r13 -ne 0 ] && [ $r14 -ne 0 ] && [ $r15 -ne 0 ] && [ $r16 -ne 0 ] && [ $r17 -ne 0 ]'
check "nobody can delete or add snapshots with rm/mkdir" '[ $r18 -ne 0 ] && [ $r19 -ne 0 ] && [ $r20 -ne 0 ]'
check "the snapshot is unharmed by those attempts" '(cd $S && sha256sum -c $D/sums >/dev/null 2>&1)'
cp $S/d/f $MNT/restored; check "a file can be copied out of a snapshot" '[ "$(cat $MNT/restored)" = one ]'
echo changed > $MNT/restored; check "...and the copy is an ordinary writable file" '[ "$(cat $MNT/restored)" = changed ] && [ "$(cat $S/d/f)" = one ]'
out=$(q snapshot create s1 $(imgs)); check "duplicate name refused" 'echo "$out" | grep -q "already exists"'
out=$(q snapshot delete nosuch $(imgs)); check "deleting an unknown snapshot says so" 'echo "$out" | grep -q "no such snapshot"'
out=$(q snapshot create "a b" $(imgs)); check "bad names refused" 'echo "$out" | grep -qi "cannot contain"'
umnt
check "deep scrub is clean with a snapshot present" 'clean $(imgs)'
out=$(q scrub $(imgs)); check "scrub counts the shared blocks" 'echo "$out" | grep -Eq "\\([1-9][0-9]+ blocks shared"'
mnt $(imgs); check "snapshot survives unmount/mount" '(cd $MNT/.snapshots/s1 && sha256sum -c $D/sums >/dev/null 2>&1)'; umnt

echo "== space accounting"
SZ=96M mkvol 1; mnt $(imgs); head -c 40M /dev/urandom > $MNT/data; sync; f0=$(freeblk)
q snapshot create a $(imgs) >/dev/null; f1=$(freeblk)
check "a snapshot of 40 MiB of data costs almost nothing ($((f0-f1)) blocks)" '[ $((f0-f1)) -lt 300 ]'
rm $MNT/data; sync; f2=$(freeblk)
check "deleting the live file frees nothing while the snapshot holds it" '[ $((f2-f1)) -lt 300 ]'
check "...and the data is still readable from the snapshot" '[ "$(stat -c %s $MNT/.snapshots/a/data)" = 41943040 ]'
head -c 10M /dev/urandom > $MNT/new; sync; q snapshot create b $(imgs) >/dev/null; head -c 5M /dev/urandom | dd of=$MNT/new bs=1M conv=notrunc 2>/dev/null; sync
q snapshot delete a $(imgs) >/dev/null; sync; f3=$(freeblk)
check "deleting the snapshot returns its 40 MiB (less the 10 MiB file and its 5 MiB held by b): $((f3-f2)) blocks" '[ $((f3-f2)) -gt 6000 ] && [ $((f3-f2)) -lt 6800 ]'
check "snapshot b still intact after a was deleted" '[ "$(stat -c %s $MNT/.snapshots/b/new)" = 10485760 ] && [ "$(snaps | wc -l)" = 1 ]'
q snapshot delete b $(imgs) >/dev/null; sync; umnt
check "scrub clean after both are gone" 'clean $(imgs)'
mnt $(imgs); f4=$(freeblk); check "all space is back ($f4 vs start)" '[ $((f4)) -ge $((f0+7000)) ] && [ $((f4)) -le $((f0+8000)) ]'; ls -A $MNT | grep -qx ".snapshots" && ok ".snapshots directory remains (empty)" || ok "no leftover"; umnt

echo "== several snapshots, overwritten data, offline operation"
SZ=96M mkvol 1; mnt $(imgs); for i in 1 2 3; do head -c 2M /dev/urandom > $MNT/f; (cd $MNT && sha256sum f > $D/sum$i); sync; q snapshot create v$i $(imgs) >/dev/null; done; umnt
check "three snapshots listed in order" '[ "$(snaps | awk "{print \$NF}" | tr "\n" " ")" = "v1 v2 v3 " ]'
mnt $(imgs); ok_all=1; for i in 1 2 3; do (cd $MNT/.snapshots/v$i && sha256sum -c $D/sum$i >/dev/null 2>&1) || ok_all=0; done
check "each snapshot has the contents of its moment" '[ $ok_all = 1 ]'; umnt
out=$(q snapshot delete v2 $(imgs)); check "offline delete of the middle one" 'echo "$out" | grep -q "deleted"'
out=$(q snapshot create v4 $(imgs)); check "offline create" 'echo "$out" | grep -q "created"'
check "offline list" '[ "$(snaps | wc -l)" = 3 ]'
mnt $(imgs); ok_all=1; for i in 1 3; do (cd $MNT/.snapshots/v$i && sha256sum -c $D/sum$i >/dev/null 2>&1) || ok_all=0; done; check "remaining snapshots intact" '[ $ok_all = 1 ]'
exec 3<$MNT/.snapshots/v1/f; out=$(q snapshot delete v1 $(imgs)); check "a snapshot with an open file cannot be deleted" 'echo "$out" | grep -q "open"'; exec 3<&-
sleep 0.5; out=$(q snapshot delete v1 $(imgs)); check "...but can once it is closed" 'echo "$out" | grep -q "deleted"'
$BIN scrub --background $(imgs) >/dev/null 2>&1; sleep 2
check "online scrub finishes clean with snapshots present" 'q scrub --status $(imgs) | grep -q "finished.* 0 unrecoverable"'
umnt; check "deep scrub clean" 'clean $(imgs)'

echo "== RAID 5 + encryption, degraded"
SZ=64M N=4; find "${D:?}" -maxdepth 1 -name '*.img' -delete; for i in 0 1 2 3; do truncate -s 64M $D/d$i.img; done
echo pw | $BIN mkfs -f -r 5 -e --passphrase-stdin --kdf-fast $(imgs) >$D/mk.log 2>&1
echo pw | $BIN mount -d --passphrase-stdin $(imgs) $MNT >$D/log 2>&1; waitmnt
head -c 4M /dev/urandom > $MNT/r; (cd $MNT && sha256sum r > $D/sumr); sync
out=$(q snapshot create r1 $(imgs)); check "online create on an encrypted RAID 5" 'echo "$out" | grep -q created'
echo other > $MNT/r; sync; umnt
out=$(echo pw | $BIN snapshot create r2 --passphrase-stdin $(imgs) 2>&1); check "offline create needs and accepts the passphrase" 'echo "$out" | grep -q created'
echo pw | $BIN mount -d --degraded --ro --passphrase-stdin $D/d0.img $D/d1.img $D/d2.img $MNT >$D/log 2>&1; waitmnt
check "snapshot readable with a member missing" '(cd $MNT/.snapshots/r1 && sha256sum -c $D/sumr >/dev/null 2>&1)'; umnt
check "scrub clean" 'echo pw | $BIN scrub --deep --passphrase-stdin $(imgs) 2>&1 | grep -q "filesystem is clean"'

echo "== running out of inodes is clean"
SZ=64M mkvol 1; mnt $(imgs); mkdir $MNT/m; for i in $(seq 700); do : > $MNT/m/$i; done; sync
out=$(q snapshot create toobig $(imgs)); check "refused with ENOSPC when the inodes do not suffice" 'echo "$out" | grep -qi "not enough"'
check "no half-made snapshot left" '[ "$(snaps | wc -l)" = 1 ] && snaps | grep -q "no snapshots"'
umnt; check "scrub clean: nothing leaked" 'clean $(imgs)'
mnt $(imgs); rm -r $MNT/m; mkdir $MNT/m; for i in $(seq 200); do : > $MNT/m/$i; done; sync; out=$(q snapshot create fits $(imgs)); check "works once it fits" 'echo "$out" | grep -q created'; umnt

echo "== kill -9 in the middle of creating and deleting big snapshots"
export SZ=3G
for t in 0.5 1.0 1.6 2.4; do
  mkvol 1; mnt $(imgs); mkdir $MNT/m; (cd $MNT/m && seq 1 14000 | xargs touch); head -c 6M /dev/urandom > $MNT/m/data; sync
  ( q snapshot create big $(imgs) >/dev/null ) & sleep $t; crash; wait 2>/dev/null
  mnt $(imgs); st=$(snaps)
  check "kill after ${t}s during create: mounts, snapshot is either complete or gone" 'echo "$st" | grep -q "no snapshots" || { echo "$st" | grep -q " big$" && [ "$(ls $MNT/.snapshots/big/m | wc -l)" = 14001 ]; }'
  check "kill after ${t}s: live data intact" '[ "$(ls $MNT/m | wc -l)" = 14001 ]'
  umnt; check "kill after ${t}s: deep scrub clean" 'clean $(imgs)'
done
mkvol 1; mnt $(imgs); mkdir $MNT/m; (cd $MNT/m && seq 1 14000 | xargs touch); head -c 6M /dev/urandom > $MNT/m/data; sync; q snapshot create big $(imgs) >/dev/null
for t in 0.3 1.0; do
  ( q snapshot delete big $(imgs) >/dev/null ) & sleep $t; crash; wait 2>/dev/null
  mnt $(imgs); st=$(snaps)
  check "kill ${t}s into a delete: after remount the snapshot is gone" 'echo "$st" | grep -q "no snapshots"'
  check "live data intact after interrupted delete" '[ "$(ls $MNT/m | wc -l)" = 14001 ]'
  umnt; check "deep scrub clean after interrupted delete" 'clean $(imgs)'
  mnt $(imgs); q snapshot create big $(imgs) >/dev/null; umnt
done
unset SZ

echo; echo "passed=$pass failed=$fail"; [ $fail -eq 0 ]
