#!/bin/bash
# Tests for the `rootfs` mount option and for relative mount points in daemon mode.
S=${SFS:-$(dirname "$0")/target/release/sfs}; S=$(readlink -f "$S")
T=$(mktemp -d); pass=0; fail=0
ok(){ if eval "$2"; then echo "  PASS: $1"; pass=$((pass+1)); else echo "  FAIL: $1"; fail=$((fail+1)); fi; }
cleanup(){ fusermount3 -u "$T/m" 2>/dev/null; sleep 0.5; rm -rf "$T"; }; trap cleanup EXIT
cd "$T"; mkdir m
$S mkfs -f -L rt -s 64M r.img >/dev/null
$S mount -d -o rootfs r.img m                      # relative image AND relative mount point
ok "daemon mount with a relative mount point"      "mountpoint -q m"
ok "daemon runs as @sfs (survives systemd shutdown)" "ps -eo args | grep -q '^@sfs mount'"
ok "device nodes allowed (dev)"                    "mknod m/null c 1 3 && [ -c m/null ]"
cp /bin/true m/t; chmod u+s m/t
ok "setuid bit usable (suid)"                      "[ -u m/t ]"
echo data > m/f; sleep 3
cp r.img crashed.img; kill -9 $(pgrep -f '^@sfs mount') 2>/dev/null; sleep 0.5; fusermount3 -uz m 2>/dev/null
ok "write committed within ~1-2 s (kill -9 keeps it)" "$S mount -d crashed.img m && [ \"\$(cat m/f)\" = data ]"
fusermount3 -u m; sleep 0.5
echo "passed=$pass failed=$fail"; [ $fail -eq 0 ]
