#!/usr/bin/env bash
# Runs the SFS test suites (needs root: loop devices, setpriv, mounts) and prints a summary.
#   sudo ./run_all_tests.sh                run everything (~10-15 minutes)
#   sudo ./run_all_tests.sh quick          the fast suites only (~3 minutes)
#   sudo ./run_all_tests.sh posix raid     only the named suites
set -u
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root: sudo ./run_all_tests.sh"; exit 2; }
[ -x target/release/sfs ] || { echo "build first: cargo build --release --locked"; exit 2; }
ALL="test crash_test crypt_test raid_test raid5_init_test posix_test cli_test bigfile_test scale_test discard_test enospc_test label_test rootfs_test hash_test raid6_test nested_test online_test wib_test grow_test snap_test regress_test"
SUITES=""
if [ $# = 0 ] || [ "$1" = all ]; then
  SUITES=$ALL
elif [ "$1" = quick ]; then
  SUITES="test crypt_test posix_test cli_test"
else
  for name in "$@"; do
    name=${name%.sh}
    case "$name" in test|*_test) ;; *) name=${name}_test ;; esac
    SUITES="$SUITES $name"
  done
fi
tp=0; tf=0; bad=""
for s in $SUITES; do
  [ -x ./$s.sh ] || { echo "no such suite: $s"; bad="$bad $s"; tf=$((tf+1)); continue; }
  printf '%-16s ' "$s"
  start=$(date +%s)
  timeout 1500 ./$s.sh > /tmp/sfs-suite-$s.log 2>&1; rc=$?
  line=$(grep -E '^passed=' /tmp/sfs-suite-$s.log | tail -1)
  p=$(echo "$line" | sed -E 's/.*passed=([0-9]+).*/\1/'); f=$(echo "$line" | sed -E 's/.*failed=([0-9]+).*/\1/')
  [ -n "$p" ] || { p=0; f=1; }
  tp=$((tp+p)); tf=$((tf+f))
  if [ $rc = 0 ] && [ "$f" = 0 ]; then echo "PASS  ($p checks, $(( $(date +%s)-start ))s)"; else echo "FAIL  ($p passed, $f failed, rc=$rc)  see /tmp/sfs-suite-$s.log"; bad="$bad $s"; fi
done
echo; echo "TOTAL: $tp checks passed, $tf failed"
[ -z "$bad" ] && echo "All suites passed." || { echo "Failed suites:$bad"; exit 1; }
