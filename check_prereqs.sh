#!/usr/bin/env bash
# Checks that this machine can build and run SFS, and tells you what to install (Ubuntu/Debian, Fedora/RHEL, Arch).
# Usage: ./check_prereqs.sh            (build + run requirements; test tools are reported as optional)
set -u
red=$'\e[31m'; grn=$'\e[32m'; ylw=$'\e[33m'; off=$'\e[0m'
[ -t 1 ] || { red=; grn=; ylw=; off=; }
need=0
. /etc/os-release 2>/dev/null; ID_ALL="${ID:-} ${ID_LIKE:-}"
case "$ID_ALL" in
  *ubuntu*|*debian*) FAM=deb ;;
  *fedora*|*rhel*|*centos*) FAM=rpm ;;
  *arch*) FAM=arch ;;
  *) FAM=other ;;
esac
FAM=${SFS_DISTRO_FAMILY:-$FAM}   # override for testing: deb | rpm | arch
hint(){ # $1=deb pkgs  $2=rpm pkgs  $3=arch pkgs
  case $FAM in
    deb)  echo "      sudo apt install -y $1" ;;
    rpm)  echo "      sudo dnf install -y $2" ;;
    arch) echo "      sudo pacman -S --needed $3" ;;
    *)    echo "      install: $1  (Debian names)" ;;
  esac; }
ok(){ echo "  ${grn}ok${off}      $1"; }
miss(){ echo "  ${red}MISSING${off} $1"; need=1; }
warn(){ echo "  ${ylw}note${off}    $1"; }

echo "SFS prerequisites on: ${PRETTY_NAME:-unknown} / $(uname -m) / kernel $(uname -r)"
echo "-- required to build"
if command -v cargo >/dev/null && command -v rustc >/dev/null; then
  v=$(rustc --version | sed -E 's/rustc ([0-9]+)\.([0-9]+).*/\1 \2/'); set -- $v
  if [ "$1" -gt 1 ] || { [ "$1" = 1 ] && [ "$2" -ge 75 ]; }; then ok "Rust $(rustc --version | cut -d' ' -f2) (need >= 1.75)"
  else miss "Rust is too old: $(rustc --version) (need >= 1.75). Use rustup: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; fi
else miss "Rust toolchain (rustc, cargo)"; hint "rustc cargo   # or use rustup, see INSTALL.md" "rust cargo" "rust"; fi
if command -v cc >/dev/null || command -v gcc >/dev/null; then ok "C compiler/linker ($(command -v cc || command -v gcc))"
else miss "C compiler/linker (Rust needs one to link)"; hint "build-essential" "gcc" "base-devel"; fi
echo "-- required to run"
if command -v fusermount3 >/dev/null; then ok "fusermount3 ($(command -v fusermount3))"
elif command -v fusermount >/dev/null; then warn "only fusermount (FUSE 2) found; FUSE 3 is recommended"
else miss "fusermount3 (package fuse3)"; hint "fuse3" "fuse3" "fuse3"; fi
if [ -e /dev/fuse ]; then ok "/dev/fuse present"
else miss "/dev/fuse (kernel FUSE support). Try: sudo modprobe fuse   (custom kernels: CONFIG_FUSE_FS=y or =m)"; fi
kv=$(uname -r | sed -E 's/^([0-9]+)\.([0-9]+).*/\1 \2/'); set -- $kv
if [ "$1" -gt 5 ] || { [ "$1" = 5 ] && [ "$2" -ge 4 ]; }; then ok "kernel $(uname -r) (need >= 5.4 for FUSE protocol 7.31)"
else warn "kernel $(uname -r) is older than 5.4: untested, some features (ACL negotiation, copy_file_range) may be missing"; fi
if [ "$(id -u)" = 0 ]; then ok "running as root (needed for block devices and 'mount -t sfs')"
else warn "not root: image files in your home can be mounted by you, block devices and the test suite need sudo"; fi
echo "-- optional (only for ./run_all_tests.sh)"
for t in setfacl getfacl setfattr getfattr setpriv losetup python3 mkfs.ext4 xxd pgrep mountpoint; do
  if command -v $t >/dev/null; then ok "$t"; else warn "$t not found"; fi
done
if ! command -v setfacl >/dev/null || ! command -v setfattr >/dev/null || ! command -v xxd >/dev/null || ! command -v mkfs.ext4 >/dev/null || ! command -v pgrep >/dev/null; then
  hint "acl attr util-linux python3 e2fsprogs xxd procps" "acl attr util-linux python3 e2fsprogs vim-common procps-ng" "acl attr util-linux python e2fsprogs vim procps-ng"
fi
echo
if [ $need = 0 ]; then echo "${grn}Ready: cargo build --release --locked && sudo ./install.sh${off}"; else echo "${red}Fix the MISSING items above, then re-run this script.${off}"; fi
exit $need
