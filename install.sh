#!/usr/bin/env sh
# Install SFS and its helper names so that `mkfs.sfs`, `fsck.sfs` and `mount -t sfs` / fstab work.
set -e
PREFIX=${PREFIX:-/usr/local}
BIN=${BIN:-$(dirname "$0")/target/release/sfs}
[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 1; }
install -d "$PREFIX/sbin"
install -m 755 "$BIN" "$PREFIX/sbin/sfs"
for n in mkfs.sfs mount.sfs fsck.sfs; do ln -sf sfs "$PREFIX/sbin/$n"; done
# mount(8) looks for helpers in /sbin: make sure it can see mount.sfs
[ "$PREFIX" = /usr/local ] && ln -sf "$PREFIX/sbin/mount.sfs" /sbin/mount.sfs 2>/dev/null || true
echo "installed to $PREFIX/sbin: sfs mkfs.sfs mount.sfs fsck.sfs"
echo "needs: fuse3 (fusermount3) at runtime"
