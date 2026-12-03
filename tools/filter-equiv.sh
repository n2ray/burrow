#!/bin/bash
# Check that src/trap.c's filter decides like the one at git ref $1 (default HEAD):
#   tools/filter-equiv.sh [REF]      (aarch64 Linux with clang, e.g. the Lima VM)
set -eu
cd "$(dirname "$0")/.."
t=$(mktemp -d)
sect() { sed -n '/^\/\* -- The filter/,/^\/\* -- Ids/p' | sed '$d'; } # the filter section only
git show "${1:-HEAD}:src/trap.c" | sect > $t/old.h
sect < src/trap.c > $t/new.h
for v in old new; do
    clang -O1 -w -Isrc -DCAP -DSECTION=\"$t/$v.h\" -Dinstall_filter=${v}_install -DCAPFN=${v}_filter -c tools/filter-equiv.c -o $t/$v.o
done
clang -O1 -w -o $t/eq tools/filter-equiv.c $t/old.o $t/new.o -Wl,--allow-multiple-definition
$t/eq robust # --robust: sendto without destination, and madvise, private non-fixed mmap and mprotect-without-PROT_EXEC stop trapping
$t/eq        # without: sendto without destination only
