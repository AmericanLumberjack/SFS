#!/usr/bin/env bash
# Encryption tests: confidentiality, authentication, key handling, crash recovery on an encrypted volume.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")" && pwd)/target/release/sfs}
D=/tmp/sfs-crypt; MNT=$D/mnt; IMG=$D/e.img
FU=$(command -v fusermount3 || command -v fusermount)
pass=0; fail=0
ok(){ echo "  PASS: $1"; pass=$((pass+1)); }; bad(){ echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
waitmnt(){ for i in $(seq 60); do mountpoint -q $MNT && return 0; sleep 0.1; done; return 1; }
mntpw(){ echo "$1" | $BIN mount --passphrase-stdin $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt; }
umnt(){ $FU -u $MNT 2>/dev/null; wait $MPID 2>/dev/null; }
fill(){ python3 -c "
import os
open('$MNT/top-secret-plans.txt','wb').write(os.urandom(409600))
open('$MNT/marker.bin','wb').write((b'IMPORTANT-DATA-0123456789abcdef'*400)[:12000])"; }
flipbit(){ python3 - "$1" "$2" <<'PY'
import sys
f=open(sys.argv[1],"r+b"); f.seek(int(sys.argv[2])); b=f.read(1); f.seek(int(sys.argv[2])); f.write(bytes([b[0]^0x10])); f.close()
PY
}
rm -rf $D; mkdir -p $MNT

echo "== confidentiality"
$BIN mkfs -s 64M $IMG >/dev/null; $BIN mount $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt; fill; umnt
check "control (unencrypted): plaintext and file names ARE visible in the image" '[ $(grep -c IMPORTANT-DATA $IMG) -ge 1 ] && [ $(grep -ac top-secret-plans $IMG) -ge 1 ]'
rm -f $IMG; echo "correct horse battery staple" | $BIN mkfs -e --passphrase-stdin --kdf-fast -s 64M $IMG | sed 's/^/    /'
mntpw "correct horse battery staple"; check "encrypted volume mounts with the passphrase" 'mountpoint -q $MNT'; fill
check "data readable through the mount" '[ "$(head -c 31 $MNT/marker.bin)" = "IMPORTANT-DATA-0123456789abcdef" ]'; umnt
check "image contains NO plaintext" '[ "$(grep -c IMPORTANT-DATA $IMG)" = 0 ]'
check "image contains NO file names (directories are encrypted too)" '[ "$(grep -ac top-secret-plans $IMG)" = 0 ]'
check "status reports AES-256-XTS" '$BIN status $IMG | grep -q AES-256-XTS'

echo "== key handling"
mntpw "wrong passphrase"; r=$?; check "wrong passphrase is rejected" '! mountpoint -q $MNT && grep -qi "wrong passphrase" $D/log'; wait $MPID 2>/dev/null
check "no secret supplied (non-interactive) is rejected" '! $BIN mount $IMG $MNT </dev/null 2>/dev/null'
check "scrub also needs the key" '! $BIN scrub $IMG </dev/null >/dev/null 2>&1 && echo "correct horse battery staple" | $BIN scrub --passphrase-stdin $IMG >/dev/null'
head -c 64 /dev/urandom > $D/key1; head -c 64 /dev/urandom > $D/key2
rm -f $IMG; $BIN mkfs -s 64M --keyfile $D/key1 --kdf-fast $IMG >/dev/null
$BIN mount --keyfile $D/key1 $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt; check "key file works" 'mountpoint -q $MNT'; echo kf > $MNT/f; umnt
check "wrong key file rejected" '! $BIN mount --keyfile $D/key2 $IMG $MNT 2>/dev/null'
$BIN passwd --kdf-fast --keyfile $D/key1 --new-keyfile $D/key2 $IMG >/dev/null
check "passwd: old key no longer works" '! $BIN mount --keyfile $D/key1 $IMG $MNT 2>/dev/null'
$BIN mount --keyfile $D/key2 $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt
check "passwd: new key works and data is intact (no re-encryption needed)" '[ "$(cat $MNT/f)" = kf ]'; umnt
printf 'oldpass\nnewpass\n' > $D/pp; rm -f $IMG; echo oldpass | $BIN mkfs -e --passphrase-stdin --kdf-fast -s 64M $IMG >/dev/null
$BIN passwd --passphrase-stdin --kdf-fast $IMG < $D/pp >/dev/null; mntpw newpass; check "passphrase change via stdin" 'mountpoint -q $MNT'; umnt

echo "== integrity (authentication) of encrypted data"
rm -f $IMG; echo pw | $BIN mkfs -e --passphrase-stdin --kdf-fast -s 64M $IMG >/dev/null
mntpw pw; fill; cp $MNT/top-secret-plans.txt $D/orig; umnt
flipbit $IMG $(( (1+1300)*4096 + 77 ))     # one bit inside the ciphertext of the 400 KB file
check "scrub detects tampered ciphertext" '! echo pw | $BIN scrub --passphrase-stdin $IMG >/dev/null'
echo pw | $BIN scrub --passphrase-stdin $IMG | grep -E "MISMATCH|damaged" | sed 's/^/    /'
mntpw pw; check "read of tampered block fails (EIO), never returns garbage" '! cat $MNT/top-secret-plans.txt >/dev/null 2>&1'
check "untouched file still readable" '[ "$(wc -c < $MNT/marker.bin)" = 12000 ]'; umnt
echo "  -- superblock key header tampering"
rm -f $IMG; echo pw | $BIN mkfs -e --passphrase-stdin --kdf-fast -s 64M $IMG >/dev/null
flipbit $IMG $((4096+200))                 # damage primary superblock (wrapped key area)
mntpw pw; check "damaged primary key header: backup copy is used" 'mountpoint -q $MNT'; umnt

echo "== crash recovery on an encrypted volume (fault injection)"
WRITER='
import os,sys
d=sys.argv[1]; last=0
for k in range(1,31):
    try:
        fd=os.open(f"{d}/f{k}",os.O_WRONLY|os.O_CREAT,0o644); os.write(fd,(f"payload-{k}-"*500).encode()); os.fsync(fd); os.close(fd)
    except OSError: break
    last=k; print(last,flush=True)'
for point in torn_journal after_journal mid_checkpoint; do
  rm -f $IMG; echo pw | $BIN mkfs -e --passphrase-stdin --kdf-fast -s 64M $IMG >/dev/null
  echo pw | SFS_FAULT=$point SFS_FAULT_N=8 $BIN mount --passphrase-stdin $IMG $MNT >$D/log 2>&1 & MPID=$!; waitmnt
  LAST=$(python3 -c "$WRITER" $MNT 2>/dev/null | tail -1); LAST=${LAST:-0}; sleep 0.3; $FU -u $MNT 2>/dev/null || $FU -uz $MNT 2>/dev/null; wait $MPID 2>/dev/null
  grep -q "FAULT INJECTION" $D/log || bad "$point: fault did not fire"
  check "[$point] encrypted volume consistent after crash" 'echo pw | $BIN scrub --passphrase-stdin $IMG 2>&1 | grep -q "filesystem is clean"'
  mntpw pw; good=1; for k in $(seq 1 $LAST); do [ "$(cat $MNT/f$k 2>/dev/null | wc -c)" = "$(python3 -c "print(len('payload-$k-'*500))")" ] || good=0; done
  check "[$point] all $LAST acknowledged files intact" '[ $good = 1 ]'; umnt
done

echo; echo "passed=$pass failed=$fail"; rm -rf $D; [ $fail = 0 ]
