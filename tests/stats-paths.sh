#!/bin/bash
# -s samples guest paths: 10k stats of a file through a symlinked directory top the --paths list, and
# the second-file diff sees only what came between. Usage: stats-paths.sh BURROW_BINARY ROOTFS
set -eu
burrow=$1 root=$2 s=$(mktemp)
trap 'rm -f $s $s.a' EXIT
$burrow -r $root -b /dev -b /proc -s $s -- /bin/sh -c 'mkdir -p /tmp/real/d && : > /tmp/real/d/f && ln -sfn real /tmp/link'
cp $s $s.a
$burrow -r $root -b /dev -b /proc -s $s -- /bin/sh -c 'i=0; while [ $i -lt 10000 ]; do test -e /tmp/link/d/f; i=$((i+1)); done'
top=$(python3 "$(dirname "$0")/../tools/stats.py" $s.a $s --paths 3 | sed -n '/^exact, by count/,$p' | sed -n 3p)
echo "$top"
case $top in *"/tmp/link/d/f") ;; *) echo "FAIL: /tmp/link/d/f is not on top"; exit 1;; esac
python3 "$(dirname "$0")/../tools/stats.py" $s >/dev/null  # the plain output still works
