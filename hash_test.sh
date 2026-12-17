#!/usr/bin/env bash
# Selectable checksum hash (blake3 default, sha3-256, sha256) and parallel hashing. Needs root + loop devices.
BIN=${BIN:-$(dirname "$(readlink -f "$0")")/target/release/sfs}
D=/tmp/sfs-hash; MNT=$D/mnt; pass=0; fail=0; LOOPS=()
ok()  { pass=$((pass+1)); echo "    PASS  $1"; }
bad() { fail=$((fail+1)); echo "    FAIL  $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
cleanup() { cd /; fusermount3 -u $MNT 2>/dev/null; sleep 0.4; pkill -f "sfs mount" 2>/dev/null; for l in "${LOOPS[@]}"; do losetup -d $l 2>/dev/null; done; rm -rf $D; }
trap cleanup EXIT; rm -rf $D; mkdir -p $MNT; cd $D
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 1; }
newloop() { truncate -s ${2:-64M} $D/$1.img; local l; l=$(losetup -f --show $D/$1.img); LOOPS+=("$l"); eval "$1=$l"; }
umnt() { cd $D; fusermount3 -u $MNT; for i in $(seq 40); do pgrep -f "sfs mount" >/dev/null || return 0; sleep 0.1; done; }
flip() { python3 -I - "$1" "$2" <<'PY'
import sys
f=open(sys.argv[1],"r+b"); f.seek(int(sys.argv[2])); b=f.read(1); f.seek(int(sys.argv[2])); f.write(bytes([b[0]^1])); f.close()
PY
}
head -c 3000000 /dev/urandom > $D/ref   # 732 blocks: goes through the parallel paths (>= 8 blocks per request)

for alg in default blake3 sha3-256 sha256; do
  echo "== hash: $alg"
  rm -f $D/v.img; newloop v; if [ $alg = default ]; then $BIN mkfs -f -L hv $v >/dev/null 2>&1; want=blake3; else $BIN mkfs -f -L hv -H $alg $v >/dev/null 2>&1; want=$alg; fi
  check "status reports checksum: $want" '$BIN status hv | grep -q "^checksum: $want\$"'
  $BIN mount -d hv $MNT; cp $D/ref $MNT/big; for i in $(seq 1 40); do echo "file $i" > $MNT/s$i; done; mkdir $MNT/d; cp $D/ref $MNT/d/big2; umnt
  check "scrub is clean after a clean unmount" '$BIN scrub hv 2>&1 | grep -q "filesystem is clean"'
  $BIN mount -d hv $MNT
  check "3 MB file reads back identical (parallel read path)" 'cmp $MNT/big $D/ref && cmp $MNT/d/big2 $D/ref'
  check "unaligned overwrite spanning many blocks (partial head and tail)" 'dd if=/dev/zero of=$MNT/big bs=1 seek=1000 count=200000 conv=notrunc 2>/dev/null; cp $D/ref $D/ref2; dd if=/dev/zero of=$D/ref2 bs=1 seek=1000 count=200000 conv=notrunc 2>/dev/null; cmp $MNT/big $D/ref2'
  umnt
  check "scrub clean after those writes" '$BIN scrub hv 2>&1 | grep -q "filesystem is clean"'
  check "a flipped bit in file data is caught by scrub" 'o=$(grep -abo "file 7" $D/v.img | head -1 | cut -d: -f1); [ -n "$o" ] && flip $D/v.img $((o+2)) && $BIN scrub hv 2>&1 | grep -q "CHECKSUM MISMATCH"'
  losetup -d $v; LOOPS=(); rm -f $D/v.img
done

echo "== label compatibility"
newloop w; $BIN mkfs -f -H sha3-256 $w >/dev/null 2>&1
check "SHA3 volumes keep label version 2 (older 0.4.x builds still open them)" '[ "$(python3 -I -c "import struct;print(struct.unpack(\"<Q\",open(\"$w\",\"rb\").read(16)[8:16])[0])")" = 2 ]'
newloop x; $BIN mkfs -f $x >/dev/null 2>&1
check "BLAKE3 volumes use label version 3 (older builds refuse them instead of misreading)" '[ "$(python3 -I -c "import struct;print(struct.unpack(\"<Q\",open(\"$x\",\"rb\").read(16)[8:16])[0])")" = 3 ]'
check "labels are always SHA3-256, whatever the volume uses (hashlib)" 'python3 -I - <<PY
import hashlib,sys
b=open("$x","rb").read(4096)
sys.exit(0 if hashlib.sha3_256(b[:4064]).digest()==b[4064:4096] else 1)
PY'
check "unknown --hash is refused" '! $BIN mkfs -f -H md5 $x 2>/dev/null'
check "sfs list works with mixed algorithms" '$BIN list >/dev/null'

echo "== parallel verification heals from redundancy"
newloop m1; newloop m2
$BIN mkfs -f -L mir -r 1 $m1 $m2 >/dev/null 2>&1
$BIN mount -d mir $MNT; cp $D/ref $MNT/big; sync; umnt
# damage one byte in each of 40 consecutive data blocks of member 1 (the file was written contiguously)
python3 -I - "$m1" "$D/ref" <<'PY'
import sys
img=open(sys.argv[1],"r+b"); ref=open(sys.argv[2],"rb").read()
base=img.read().find(ref[8192:8192+64]); assert base>0
for k in range(0,40*4096,4096):
    img.seek(base+k+3); b=img.read(1); img.seek(base+k+3); img.write(bytes([b[0]^0xFF]))
img.close()
PY
check "scrub sees the damage and says it is recoverable" '! $BIN scrub mir >/dev/null 2>&1 && $BIN scrub mir 2>&1 | grep -q recoverable'
$BIN mount -d mir $MNT
check "reading the damaged mirror still returns the correct data" 'cmp $MNT/big $D/ref'
umnt
check "and the damaged copies were repaired from the good mirror" '$BIN scrub mir 2>&1 | grep -q "filesystem is clean"'
echo; echo "passed=$pass failed=$fail"; [ $fail = 0 ]
