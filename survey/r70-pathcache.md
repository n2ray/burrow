# Round 70 — the path cache: what it is worth, and where the 30-38 % went

Tree: `/Volumes/T2/Projects/burrow-wt-pathcache`, branch `perf/pathcache`, from
`origin/integ/xdesx` with `origin/perf/exec` (`eae6e77`, round 63) merged in first.
Lab: the Lima VM `burrow`, as a phone runs Burrow (`android-sim`: hard links refused,
`openat2` ENOSYS, so every path takes Burrow's walk). Raw data and scripts in
`/Volumes/T2/Projects/r70/`.

## 0. What changed

The path memo (per guest *directory*: one inode, one remembered name) is replaced by a
**whole-path cache**: a guest path the walk resolved is answered by

* **nothing at all**, while no path-mutating call has happened since — Burrow's own
  `rename/unlink/mkdir/mknod/symlink/link` calls count in one word shared by every
  process of the rootfs (a file beside it, `<rootfs>.burrow-paths`), so a change one
  guest process makes is seen by the other processes' caches at once; or
* **one stat** of the directory the path is in — `host_of()` of the path less the name,
  so a `chroot()`/`mount()` answers the guest path's own way — compared with the
  inode and ctime the walk found. That ctime is what makes "the last component was no
  symlink then" trustworthy: any entry added, removed or renamed in that directory
  moves it.

`BURROW_NO_PATH_CACHE=1` turns the cache off. A change made *outside* Burrow's sight
(a host process writing into the rootfs) is not in the counted word: it is caught by
the stat, and not before.

## 1. Before and after

### The 34 syscalls of the round-61 microbenchmark (`syscost`, min of 3, ns/call, rootfs)

| op | before | after | |
|---|---:|---:|---:|
| `statx` abs | 2320 | **1708** | −26 % |
| `newfstatat` abs | 2337 | **1706** | −27 % |
| `newfstatat` NOFOLLOW | 2460 | **1956** | −21 % |
| `newfstatat` relative to a dirfd | 3113 | **2535** | −19 % |
| `faccessat2` abs | 2222 | **1646** | −26 % |
| `getxattr` (no xattr) | 2384 | **1699** | −29 % |
| `listxattr` | 2183 | **1669** | −24 % |
| `utimensat` | 2368 | **1867** | −21 % |
| `chdir` | 2030 | **1621** | −20 % |
| `openat`, 6 components | 2965 | 2968 | ±0 |
| `readlinkat` of a symlink | 1013 | 1017 | ±0 |
| `spawn` (fork+exec+wait) | 68438 | 70262 | +1.8 µs |

The trap floor (`geteuid`, 1007 ns) and the kernel's own calls do not move. `openat`
gains nothing: it is the one path call whose handler already asks for the guest's own
name of the path (`resolved`), and the cache does not serve those. `spawn` pays 4
syscalls for the shared word, mapped when a process first resolves a path.

### The round-61 workloads (same inputs, same trap counts, work dir emptied per run)

| workload | traps | probes before → after | path work (probe ms) | handler ms |
|---|---:|---|---:|---|
| `ls -lR /usr` ×3 | 1 251 546 | 1 074 654 → **358 270** (−67 %) | 1062 → **726** (−32 %) | 2775 → **2471** (−11 %)¹ |
| `tar xf` linux-6.12.4 | 295 982 | 152 367 → **104 447** (−31 %) | 257 → **202** (−22 %) | 2427 → 2097, 2944 → 2837² |
| build (zlib+lua+sqlite, `make -j8`+cc) | 129 434 | 86 091 → **18 419** (−79 %) | ~291 → ~239 (−18 %) | noise² |
| `git status`/`log` (mesa) | 34 195 | 25 982 → 25 829 (−1 %) | 87.5 → 80.9 (−8 %) | noise² |

¹ paired A/B, four alternating rounds, min of each: handler 2775 → 2471 ms, wall 4080 →
3777 ms (−7.4 %). The wall is what a user sees; the handler is Burrow's own clock.
² the VM's handler and wall times for these move ±20-30 % run to run (round 61 measured
the same: ±1-2 s on a 16 s build): only their counters are reported.

Where the gain comes from, per call: `ls -lR` made 2.1 M probe syscalls, now 0.36 M
probes (one stat each) and 0.72 M answers with no syscall at all; the 0.28 M calls that
follow a path's last component pay one `lstat` of it the first time.

`git` gains nothing: it looks at each tracked path once, and nothing repeats. `tar`
gains a third of its probes because every file's `openat`, `utimensat` and `fchown`
come in bursts between the mutations that move the shared word. `build` gains most of
its probes because the dynamic loader looks at the same handful of paths 75 000 times.

## 2. Why not 30-38 %

The survey's share was `probe+walk / handler` for the whole path cost. Two things cap
what a *cache* can take out of it, and both are measured here:

* **A path call's floor is the trap, not the path work.** `statx abs` costs 1708 ns
  after the cache, of which 1007 is the trap and ~390 the kernel's own `statx`: 1400 ns
  of a 1700 ns call are not Burrow's path code at all. Even a cache that answered
  nothing would leave 2.24 µs/trap of `ls` at ~1.35 µs.
* **A cold path still needs one stat.** The memo already answered a path in one stat
  once its directory was known (`dir_cache`), so the 30-38 % was mostly *already*
  banked before this round: `ls` went from 1.07 M probes at 0.99 µs to 0.36 M at 1.20 µs
  plus 0.72 M free — a 32 % cut of the path work, not 100 %.

The remaining path work for `ls` is now 726 ms of a 2471 ms handler; of that, ~150 ms
is the `lstat` of a path's last component the first time it is followed. Removing that
would need the last component's type without a syscall, which is exactly the trust the
ctime check exists to avoid.

## 3. What the cache does *not* do

* It never answers a path whose resolution went through a symlink: those are the
  walk's answer (the resolved host path), not `host_of()` of the guest path, and the
  brief's rule is that a symlink's target is only trusted with the same validation as
  the path. Wine's `dosdevices/c:` paths therefore cost what they did.
* It does not cache `openat`/`execve` (they ask for the guest's own name of the path,
  `resolved`), `getsockname()`'s paths, nor anything under a binding left to the kernel
  (`/dev`, `/proc`, `/sys`): those are resolved as they were.
* It does not see a change made by a process outside Burrow (a host writer in the
  rootfs) until something moves the counted word or a cache entry is stat'ed again.

## 4. Tests, and the two bugs they found

`tests/pathcache.py` (40 checks, all three modes) calls `stat`/`lstat`/`access`/xattr —
the calls Burrow resolves a path for on its own — and makes each change from **another
process** between the calls that must see it:

* a directory on the way replaced by a symlink to another directory;
* a file replaced by a symlink whose text is a guest path (the host has no such path, so
  a stale answer shows as `ENOENT`);
* a symlink repointed, and made to dangle;
* a directory removed and made again under the same name;
* `chroot()`;
* a `mount --bind`;
* `/proc/self/root`, `/proc/self/fd/<dir>/<name>` (also after a rename);
* `/dev/null`, `/dev/zero`, `/dev/video0` (the session's camera nodes).

The file was checked against a build whose cache never validates: it fails there on the
symlink cases and passes here — the checks do detect a stale answer.

Two real bugs, both caught in the lab:

1. `tests/links.py` (hard links, i.e. link2symlink): the remembered directory came out
   with a trailing slash (`.../src//f78`). The kernel reads that as one slash, but a
   *name* is a string to link2symlink's store: a hard-linked tree whose first directory
   was removed left the other names dangling. Fixed in `4a79128`.
2. `chroot()`/`mount()`: an entry kept the host path of its directory, which those
   answer differently for the same guest path, so the old string still matched its
   inode and was served. Fixed in `60d1599` (the host path is `host_of()` every time).

`check.sh`: **fail=0 in android, linux and robust**, 445 ok each (the suite grew with
the other streams' tests). `diff-paths.sh` against `57eeea4`: **109 584 lines compared,
IDENTICAL** (the differential path test: stat, lstat, open, readlink over every path of
a rootfs and its variants).

## 5. Builds (per `burrow.lock`, clang 18.1.3 + LLD 18.1.3, VM `burrow`)

`bd48872` (the tree of this branch; the last commits touch `survey/` only), two fresh
clones, both built the same:

    fb71547d02283fee0aba1336b0a37d21946512f525c98ae85684cde923e93c3e

The branch is pushed as `perf/pathcache`.

`check.sh` on this tree: android/linux/robust, 445 ok, fail=0 each.

## 6. Open questions for the owner

* `BURROW_NO_PATH_CACHE=1` is inherited through the environment, so a session that
  starts its guests with `env -i` (as the lab's suite does) loses it. Is a file or a
  command-line switch wanted for field A/B?
* The shared word is a file beside the rootfs (`<rootfs>.burrow-paths`): a second
  session on the same rootfs shares it, which is what we want, but it is a new file
  the app's own cleanup may not know about.
* A host writer that creates a *symlink* inside the rootfs is not invalidating (see
  §3). Is that acceptable for 1.0, or should the app's own file writes be routed
  through a Burrow call that counts?
