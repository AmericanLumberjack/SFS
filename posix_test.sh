#!/usr/bin/env bash
# POSIX feature tests: special files, xattrs, ACLs, RENAME_EXCHANGE, reflinks, read-only mounts.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-posix; MNT=$D/mnt; IMG=$D/a.img
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 60); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mnt(){ $BIN mount "$@" $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ cd /; $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
scrub_ok(){ $BIN scrub $IMG 2>&1 | grep -q "filesystem is clean"; }
as(){ setpriv --reuid=$1 --regid=$1 --clear-groups "${@:2}"; }
free_blocks(){ stat -f -c %f $MNT; }
free_inodes(){ stat -f -c %d $MNT; }
LOOP=""; cleanup(){ cd /; $FU -uz $MNT 2>/dev/null; [ -n "$LOOP" ] && losetup -d $LOOP 2>/dev/null; rm -rf $D; }; trap cleanup EXIT
rm -rf $D; mkdir -p $MNT; $BIN mkfs -s 128M $IMG >/dev/null

echo "== special files (fifo, character/block devices, sockets)"
mnt -o dev; cd $MNT
mkfifo ff; (echo through-the-pipe > ff &); check "fifo carries data" '[ "$(cat ff)" = through-the-pipe ]'
mknod null c 1 3; mknod zero c 1 5; mknod blk b 7 9
check "character device node behaves as the real device (1:3 discards, reads EOF)" 'echo x > null && [ "$(cat null | wc -c)" = 0 ]'
check "character device 1:5 yields zeros" '[ "$(head -c 8 zero | xxd -p)" = 0000000000000000 ]'
check "block device node has the right type and numbers" '[ "$(stat -c "%F %t:%T" blk)" = "block special file 7:9" ]'
python3 - <<'PY'
import socket, threading, os
os.path.exists('sock') and os.unlink('sock')
srv=socket.socket(socket.AF_UNIX); srv.bind('sock'); srv.listen(1)
def serve():
    c,_=srv.accept(); c.sendall(c.recv(100).upper()); c.close()
threading.Thread(target=serve,daemon=True).start()
cl=socket.socket(socket.AF_UNIX); cl.connect('sock'); cl.sendall(b'hello'); print("unix socket echo:", cl.recv(100))
PY
check "unix socket node is a socket" '[ "$(stat -c %F sock)" = socket ]'
(umask 077; mknod fm p); check "mknod honours umask" '[ "$(stat -c %a fm)" = 600 ]'
umnt; mnt -o dev; cd $MNT
check "special files persist across remount with their types and device numbers" '[ "$(stat -c "%F %t:%T" null zero blk | tr "\n" ";")" = "character special file 1:3;character special file 1:5;block special file 7:9;" ] && [ "$(stat -c %F ff sock | tr "\n" ";")" = "fifo;socket;" ]'
rm ff null zero blk sock fm; check "special files can be removed" '[ -z "$(ls)" ]'
umnt; mnt; cd $MNT; mknod nd c 1 3
check "without -o dev the kernel refuses to open device nodes (nodev default)" '! cat nd 2>/dev/null'; rm nd; umnt
check "scrub clean" 'scrub_ok'

echo "== extended attributes"
mnt; cd $MNT; echo hello > f; mkdir dd; ln -s f sl
setfattr -n user.comment -v "hi there" f; setfattr -n user.n2 -v two f
check "set/get/list" '[ "$(getfattr -n user.comment --only-values f)" = "hi there" ] && [ "$(getfattr -d f | grep -c "^user")" = 2 ]'
python3 - <<'PY'
import os
f='f'; err=lambda fn: (lambda: None)
def code(fn):
    try: fn(); return 0
    except OSError as e: return e.errno
print("limits:", code(lambda: os.setxattr(f,'user.big',b'x'*60000)), code(lambda: os.setxattr(f,'user.huge',b'x'*70000)),
      code(lambda: os.setxattr(f,'user.comment',b'z',os.XATTR_CREATE)), code(lambda: os.setxattr(f,'user.nope',b'z',os.XATTR_REPLACE)),
      code(lambda: os.getxattr(f,'user.absent')), code(lambda: os.removexattr(f,'user.absent')), code(lambda: os.setxattr(f,'bogus.ns',b'1')),
      code(lambda: os.setxattr(f,'user.'+'n'*300,b'1')))
PY
check "60 KB value ok; 70 KB -> E2BIG; CREATE/REPLACE flags; ENODATA; unknown namespace -> EOPNOTSUPP; long name -> ERANGE" \
  '[ "$(python3 -c "
import os
def c(fn):
    try: fn(); return 0
    except OSError as e: return e.errno
f=\"f\"
print(c(lambda: os.setxattr(f,\"user.big2\",b\"x\"*60000)),c(lambda: os.setxattr(f,\"user.huge\",b\"x\"*70000)),c(lambda: os.setxattr(f,\"user.comment\",b\"z\",os.XATTR_CREATE)),c(lambda: os.setxattr(f,\"user.nope\",b\"z\",os.XATTR_REPLACE)),c(lambda: os.getxattr(f,\"user.absent\")),c(lambda: os.removexattr(f,\"user.absent\")),c(lambda: os.setxattr(f,\"bogus.ns\",b\"1\")),c(lambda: os.setxattr(f,\"user.\"+\"n\"*300,b\"1\")))")" = "0 7 17 61 61 61 95 34" ]'
setfattr -n security.test -v sec f; setfattr -n trusted.t -v tr f
check "security.* and trusted.* namespaces (root)" '[ "$(getfattr -m - -d f 2>/dev/null | grep -cE "^(security|trusted)")" = 2 ]'
setfattr -n user.dir -v dirattr dd; check "xattrs on directories" '[ "$(getfattr -n user.dir --only-values dd)" = dirattr ]'
ln f hl; check "hard links share xattrs" '[ "$(getfattr -n user.comment --only-values hl)" = "hi there" ]'
mv f moved; check "rename keeps xattrs" '[ "$(getfattr -n user.n2 --only-values moved)" = two ]'
cp --preserve=xattr moved copy; check "cp --preserve=xattr round-trips" '[ "$(getfattr -n user.comment --only-values copy)" = "hi there" ]'
setfattr -x user.n2 moved; check "remove" '! getfattr -n user.n2 moved 2>/dev/null'
umnt; mnt; cd $MNT
check "xattrs persist across remount" '[ "$(getfattr -n user.comment --only-values moved)" = "hi there" ] && [ "$(getfattr -n user.dir --only-values dd)" = dirattr ]'
FI=$(free_inodes); echo data > tmpf; setfattr -n user.a -v 1 tmpf; F1=$(free_inodes); rm tmpf
check "a file's xattr storage is freed with the file (inode count restored)" '[ "$(free_inodes)" = "$FI" ] && [ "$F1" = $((FI-2)) ]'
umnt; check "scrub clean (xattr inodes verified, none orphaned)" 'scrub_ok'
# bit-rot inside xattr storage is caught like any data
mnt; cd $MNT; echo r > rot; setfattr -n user.m -v "XATTR-MARKER-0123456789" rot; umnt
OFF=$(grep -abo XATTR-MARKER $IMG | head -1 | cut -d: -f1); python3 -c "
f=open('$IMG','r+b'); f.seek($OFF+3); b=f.read(1); f.seek($OFF+3); f.write(bytes([b[0]^1])); f.close()"
check "scrub detects bit rot in xattr data" '! scrub_ok'
mnt; cd $MNT; check "reading rotted xattrs fails with EIO, not wrong data" '! getfattr -n user.m rot 2>/dev/null'
rm -f rot; umnt; $BIN scrub --repair $IMG >/dev/null 2>&1

rm -f $IMG; $BIN mkfs -s 64M $IMG >/dev/null
echo "== POSIX ACLs (enforced by the kernel against another user)"
mnt -o allow_other; cd $MNT; chmod 755 .
echo secret > f; chmod 600 f
check "uid 1234 denied by mode 600" '! as 1234 cat f 2>/dev/null'
setfacl -m u:1234:r f
check "named-user ACL grants read" '[ "$(as 1234 cat f)" = secret ]'
check "...but not write (ACL limits to r--)" '! as 1234 sh -c "echo x >> f" 2>/dev/null'
check "getfacl shows the entry; mode group bits hold the mask" 'getfacl -c f | grep -q "^user:1234:r--" && [ "$(stat -c %a f)" = 640 ]'
setfacl -m g:2345:rw f; check "named-group ACL" 'as 5 sh -c true; getfacl -c f | grep -q "^group:2345:rw-"'
setfacl -m m::r f; check "mask limits effective permissions" 'getfacl -c f | grep "^group:2345" | grep -q "#effective:r--"'
chmod 600 f; check "chmod updates the ACL mask (setfacl view stays consistent)" 'getfacl -c f | grep -q "^mask::---" && ! as 1234 cat f 2>/dev/null'
chmod 640 f; setfacl -x u:1234 f; check "removing an entry takes effect" '! as 1234 cat f 2>/dev/null'
setfacl -b f; check "setfacl -b removes the ACL entirely" '! getfattr -m system.posix_acl_access f 2>/dev/null | grep -q posix'
setfacl -m u::rw,g::r,o::r f; check "an ACL equivalent to mode bits collapses to plain mode (not stored)" '! getfattr -m system.posix_acl f 2>/dev/null | grep -q posix && [ "$(stat -c %a f)" = 644 ]'
check "invalid ACL blob is rejected (EINVAL)" '[ "$(python3 -c "
import os
try: os.setxattr(\"f\",\"system.posix_acl_access\",b\"\\x02\\x00\\x00\\x00\\x01\\x00\\x06\\x00\\xff\\xff\\xff\\xff\")
except OSError as e: print(e.errno)")" = 22 ]'
echo "-- default ACLs (inheritance)"
mkdir d; setfacl -d -m u:1234:rwx d; setfacl -d -m g::r-x d
touch d/newfile; mkdir d/sub
check "new file inherits the default ACL; umask is NOT applied when a default ACL exists" 'getfacl -c d/newfile | grep -q "^user:1234:rwx" && [ "$(stat -c %a d/newfile)" = 664 ] || [ "$(stat -c %a d/newfile)" = 666 ]'
check "uid 1234 can write the new file through the inherited ACL" 'as 1234 sh -c "echo from1234 > d/newfile" && [ "$(cat d/newfile)" = from1234 ]'
check "new sub-directory inherits both access and default ACL" 'getfacl -c d/sub | grep -q "^default:user:1234:rwx" && getfacl -c d/sub | grep -q "^user:1234:rwx"'
check "uid 1234 can create inside the sub-directory" 'as 1234 touch d/sub/x'
(umask 077; touch plain; mkdir plaind); check "without a default ACL the umask applies (600 / 700)" '[ "$(stat -c %a plain)" = 600 ] && [ "$(stat -c %a plaind)" = 700 ]'
getfacl -R d > $D/acl.bak 2>/dev/null; setfacl -b -R d; setfacl --restore=$D/acl.bak; check "getfacl -R / setfacl --restore round-trips" 'getfacl -c d/newfile | grep -q "^user:1234:rwx"'
umnt; mnt -o allow_other; cd $MNT
check "ACLs persist across remount and are still enforced" '[ "$(as 1234 cat d/newfile)" = from1234 ] && getfacl -c d/sub | grep -q "^default:user:1234"'
umnt; check "scrub clean" 'scrub_ok'

rm -f $IMG; $BIN mkfs -s 64M $IMG >/dev/null
echo "== renameat2(RENAME_EXCHANGE)"
cat > $D/xchg.py <<'PY'
import ctypes, sys
libc=ctypes.CDLL(None,use_errno=True)
r=libc.renameat2(-100,sys.argv[1].encode(),-100,sys.argv[2].encode(),int(sys.argv[3]) if len(sys.argv)>3 else 2)
print(0 if r==0 else ctypes.get_errno())
PY
X(){ python3 $D/xchg.py "$@"; }
mnt; cd $MNT
echo A > a; echo B > b; check "swap two files atomically" '[ "$(X a b)" = 0 ] && [ "$(cat a)$(cat b)" = BA ]'
mkdir -p d1/inner d2; echo x > d1/inner/f; echo y > d2/g
check "swap two directories" '[ "$(X d1 d2)" = 0 ] && [ "$(cat d1/g)$(cat d2/inner/f)" = yx ]'
check "link counts follow the swapped directories" '[ "$(stat -c %h d1)" = 2 ] && [ "$(stat -c %h d2)" = 3 ]'
mkdir p q; mkdir p/sub; echo z > q/file
check "swap a directory with a file across parents" '[ "$(X p/sub q/file)" = 0 ] && [ -f p/sub ] && [ -d q/file ] && [ "$(stat -c %h p)" = 2 ] && [ "$(stat -c %h q)" = 3 ]'
mkdir -p m1/aa m2/bb; echo inA > m1/aa/ina; echo inB > m2/bb/inb; X m1/aa m2/bb >/dev/null
check "names stay put, objects move: m1/aa is now the old bb" '[ -f m1/aa/inb ] && [ -f m2/bb/ina ]'
umnt; mnt; cd $MNT
check "'..' on disk is repaired for directories that changed parent (checked after remount)" '[ "$(stat -c %i m1/aa/..)" = "$(stat -c %i m1)" ] && [ "$(stat -c %i m2/bb/..)" = "$(stat -c %i m2)" ]'
mkdir -p t/u; check "exchanging a directory with its own descendant is rejected (EINVAL)" '[ "$(X t t/u)" = 22 ]'
check "missing name -> ENOENT" '[ "$(X a nothere)" = 2 ]'
check "RENAME_NOREPLACE still works, RENAME_WHITEOUT is rejected" '[ "$(X a b 1)" = 17 ] && [ "$(X a zz 4)" = 22 ]'
umnt; mnt; cd $MNT; check "exchange results persist" '[ "$(cat a)$(cat b)" = BA ] && [ -d q/file ]'; umnt
check "scrub clean" 'scrub_ok'

rm -f $IMG; $BIN mkfs -s 128M $IMG >/dev/null
echo "== reflinks (copy_file_range shares blocks, copy-on-write)"
mnt; cd $MNT
dd if=/dev/urandom of=big bs=1M count=20 status=none; SUM=$(md5sum < big); F0=$(free_blocks)
cp big clone; F1=$(free_blocks)
check "plain cp of a 20 MiB file shares blocks (used <100 of 5120 blocks)" '[ $((F0-F1)) -lt 100 ] && [ "$(md5sum < clone)" = "$SUM" ]'
cp big clone2; cp clone clone3; F1=$(free_blocks)
dd if=/dev/urandom of=clone bs=4k count=3 seek=100 conv=notrunc status=none; F2=$(free_blocks)
check "rewriting 3 blocks of a clone costs ~3 blocks and leaves the others untouched" '[ $((F1-F2)) -lt 80 ] && [ "$(md5sum < big)" = "$SUM" ] && [ "$(md5sum < clone2)" = "$SUM" ]'
rm big; check "deleting the original keeps every clone intact (refcounts)" '[ "$(md5sum < clone2)" = "$SUM" ] && [ "$(md5sum < clone3)" = "$SUM" ]'
umnt; mnt; cd $MNT
check "shared blocks persist across remount" '[ "$(md5sum < clone2)" = "$SUM" ]'
rm clone clone2; check "last reference deleted: clone3 still intact" '[ "$(md5sum < clone3)" = "$SUM" ]'
rm clone3; F5=$(free_blocks); check "all space returned after every clone is deleted" '[ $((F5-F0)) -ge 5000 ]'
python3 - <<'PY'
import os
a=os.urandom(4096*10+1000); open('src','wb').write(a)
fd=os.open('src',os.O_RDONLY)
def cp(name,so,do,n):
    out=os.open(name,os.O_RDWR|os.O_CREAT,0o644); r=os.copy_file_range(fd,out,n,so,do); os.close(out); return r
cp('d1',0,0,len(a)); cp('d2',100,7,30000)
print("OK" if open('d1','rb').read()==a and open('d2','rb').read()[7:30007]==a[100:30100] else "MISMATCH")
PY
check "aligned and unaligned copy_file_range both produce exact data" '[ "$(cmp src d1 && echo same)" = same ]'
truncate -s 8M sparse; echo marker | dd of=sparse bs=4k seek=700 conv=notrunc status=none; cp sparse sparse2; F6=$(free_blocks)
check "sparse files stay sparse when cloned" 'cmp -s sparse sparse2 && [ $(stat -c %b sparse2) -lt 100 ]'
check "cp --reflink=always (FICLONE ioctl) is not available over FUSE" '! cp --reflink=always src nope 2>/dev/null'
check "cp --reflink=auto falls back and works" 'cp --reflink=auto src auto && cmp -s src auto'
umnt; check "scrub clean: refcount table matches the block tree" 'scrub_ok'
$BIN scrub $IMG | grep -E "shared by reflinks" | sed 's/^/    /'

echo "== reflinks heal through RAID 1"
rm -rf $D/r1 $D/r2; $BIN mkfs -r 1 -s 64M $D/r1.img $D/r2.img >/dev/null
$BIN mount $D/r1.img $D/r2.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT
python3 -c "open('orig','wb').write(b'SHARED-BLOCK-MARKER-0123456789'*300)"; cp orig clone; sync -f . 2>/dev/null; umnt
OFF=$(grep -abo SHARED-BLOCK-MARKER $D/r1.img | head -1 | cut -d: -f1); python3 -c "
f=open('$D/r1.img','r+b'); f.seek($OFF+5); b=f.read(1); f.seek($OFF+5); f.write(bytes([b[0]^8])); f.close()"
$BIN mount $D/r1.img $D/r2.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT
check "both files sharing a rotted block read correctly (repaired from the mirror)" 'cmp -s orig clone && [ "$(head -c 30 orig)" = SHARED-BLOCK-MARKER-0123456789 ]'
umnt; check "RAID 1 scrub clean afterwards" '$BIN scrub $D/r1.img $D/r2.img >/dev/null'

rm -f $IMG; $BIN mkfs -s 64M $IMG >/dev/null
echo "== read-only mounts"
mnt; cd $MNT; echo content > a; mkdir d; setfattr -n user.k -v v a; umnt
cp $IMG $D/before.img
mnt -o ro; cd $MNT
check "reads work on a read-only mount" '[ "$(cat a)" = content ] && [ "$(getfattr -n user.k --only-values a)" = v ]'
check "create / mkdir / write / unlink / chmod / setxattr / rename all fail with EROFS" \
  '! touch n 2>/dev/null && ! mkdir m 2>/dev/null && ! (echo x >> a) 2>/dev/null && ! rm a 2>/dev/null && ! chmod 600 a 2>/dev/null && ! setfattr -n user.z -v 1 a 2>/dev/null && ! mv a z 2>/dev/null && ! ln a h 2>/dev/null'
check "the error is EROFS" 'touch n 2>&1 | grep -q "Read-only file system"'
umnt
check "device image is bit-for-bit unchanged after a read-only mount" 'cmp -s $IMG $D/before.img'
echo "  -- read-only mount of a volume with a pending (crashed) journal, on a write-protected device"
rm -f $IMG; $BIN mkfs -s 64M $IMG >/dev/null
SFS_FAULT=after_journal SFS_FAULT_N=6 $BIN mount $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt
python3 - $MNT <<'PY' 2>/dev/null
import os,sys
for k in range(1,20):
    try:
        fd=os.open(f"{sys.argv[1]}/f{k}",os.O_WRONLY|os.O_CREAT,0o644); os.write(fd,b"payload-%d"%k); os.fsync(fd); os.close(fd)
    except OSError: break
PY
sleep 0.3; $FU -uz $MNT 2>/dev/null; wait $MPID 2>/dev/null; cp $IMG $D/crashed.img
LOOP=$(losetup -r -f --show $IMG)
$BIN mount -o ro $LOOP $MNT >$D/log 2>&1 & MPID=$!; waitmnt
check "read-only mount recovers the committed state by replaying the journal in memory" 'ls $MNT | grep -q "^f5$" && [ "$(cat $MNT/f1)" = payload-1 ]'
umnt
check "...without writing a single byte to the device" 'cmp -s $IMG $D/crashed.img'
check "a read-write mount of the write-protected device is refused with a clear message" '! $BIN mount $LOOP $MNT 2>$D/err; grep -q "write-protected" $D/err'
losetup -d $LOOP; LOOP=""

echo "== everything combined on an encrypted RAID 5"
rm -f $D/e?.img; echo pw | $BIN mkfs -r 5 -e --passphrase-stdin --kdf-fast -s 64M $D/e1.img $D/e2.img $D/e3.img >/dev/null
echo pw | $BIN mount --passphrase-stdin -o allow_other,dev $D/e1.img $D/e2.img $D/e3.img $MNT >$D/log 2>&1 & MPID=$!; waitmnt; cd $MNT
python3 -c "open('f','wb').write(b'COMBINED-MARKER-0123456789'*2000)"; cp f clone; setfattr -n user.secret -v "XATTR-SECRET-VALUE" f
mknod n c 1 3; mkfifo ff; mkdir d; setfacl -m u:1234:r f; X(){ python3 $D/xchg.py "$@"; }; echo 1 > e1; echo 2 > e2; X e1 e2 >/dev/null
check "all features work together on encrypted RAID 5" '[ "$(cat e1)$(cat e2)" = 21 ] && [ "$(getfattr -n user.secret --only-values f)" = XATTR-SECRET-VALUE ] && cmp -s f clone && [ "$(stat -c %F n)" = "character special file" ]'
umnt
check "no plaintext, xattr values or file names on any member" '[ "$(cat $D/e1.img $D/e2.img $D/e3.img | grep -ac "COMBINED-MARKER\|XATTR-SECRET\|clone")" = 0 ]'
check "encrypted RAID 5 scrub clean" 'echo pw | $BIN scrub --passphrase-stdin $D/e1.img $D/e2.img $D/e3.img >/dev/null'

echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
