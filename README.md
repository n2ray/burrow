<p align="center">
  <img src=".github/banner.png" alt="Burrow" width="640">
</p>

Burrow runs the programs of a Linux rootfs (Debian, Arch, ...) as an
unprivileged user, without root, user namespaces or ptrace. It was written for
[DroidNux](https://github.com/RickyTr99/droidnux), which runs a KDE Plasma
desktop on Android this way, and is usable wherever proot is: Android apps,
Termux, locked-down arm64 Linux machines.

Like proot, it shows the guest a rootfs as `/`, bindings of host directories
and a fake root user. Unlike proot, it does not stop the process for every
syscall: a seccomp filter traps them with `SIGSYS` and a handler emulates them
in the guest process itself, about 50 times faster.

## How it works

Burrow is one freestanding static binary (no libc), linked at a fixed address.

- **Launcher.** It installs a seccomp filter that traps the syscalls Burrow
  emulates (paths, ids, exec, a few socket and SysV IPC calls) with `SIGSYS`,
  unless they come from Burrow's own syscall gadget, then executes the guest
  command.
- **Loader.** Every guest `execve()` is emulated as an `execve()` of Burrow
  itself, with Burrow's state in an environment variable. Burrow maps the guest
  program and its ELF interpreter, fixes the auxiliary vector and jumps to it.
  Its image stays mapped: the `SIGSYS` handler lives there.
- **Handler.** It runs on the trapping thread, on a stack of its own. Guest
  paths are resolved in the rootfs (symlinks are guest paths, `..` stops at the
  root); when the kernel can resolve a path the same way, one
  `openat2(RESOLVE_NO_SYMLINKS)` does it.

## Performance

Measured on a Samsung Galaxy Tab S9+ (Snapdragon 8 Gen 2, Android 16, kernel
5.15), October 2026.

| Cost of one intercepted syscall                          | Time        |
|----------------------------------------------------------|-------------|
| proot: one ptrace stop (microbenchmark)                  | ~56 us      |
| proot: one stop in real programs (path resolution too)   | 40-64 us    |
| seccomp user notification, supervisor on the same core   | 9.5 us      |
| seccomp user notification, supervisor on another core    | ~104 us     |
| Burrow: one trap                                         | ~1.1 us     |

Of Burrow's 1.1 us, about 0.4 us is the kernel delivering `SIGSYS` and
returning; a path syscall adds one walk of the path that the kernel would not
do natively (about 1.5 us when the dentries are cached).

In DroidNux, which moved from proot to Burrow:

- Opening Dolphin took ~20,600 stops and 1.0-1.3 s of proot's CPU time, more
  than Dolphin's own 0.9 s. Under Burrow it traps ~9,000 syscalls.
- Starting Plasma traps ~90,000 syscalls: 2-3% of the CPU time of the start.
- Loading a web page in Firefox traps ~16,000 syscalls, ~0.15 s of CPU.

The proot figures come from DroidNux's earlier X11 version: the per-syscall
costs compare directly, the others give the order of magnitude.

## What is emulated

- Paths: every syscall that takes one, `/proc/<pid>/{exe,cwd,fd,maps,root}`
  with guest paths, Unix socket paths (`bind`, `connect`, `sendto`, `sendmsg`,
  `getsockname`, `getpeername`), `chroot`.
- Mounts, as bwrap's sandboxes use them: `unshare()` of a user or mount
  namespace lets a process mount and `chroot`; a bind mount becomes a binding of
  the process and its children (walked like the rootfs when its source is in
  it, so its symlinks are guest paths); `clone()` into new namespaces is a
  fork, `pivot_root()` a `chroot()` that keeps the old root at `put_old`, a
  tmpfs an empty directory, `/proc/self/mountinfo` lists the bindings; other
  mounts and namespaces pretend.
  The new mount API (`open_tree`...) is `ENOSYS`, and programs fall back.
- An executable stack, which `ld.so` asks for libraries that want one: Android
  refuses it, the request succeeds and the stack stays as it is.
- Ids: proot's fake_id0. The guest starts as root, `setuid()` and friends,
  supplementary groups and `SO_PEERCRED` work, and files owned by the real user
  show as the saved set-user-ID's: root's until a program drops its ids; so do
  the `Uid:` and `Gid:` lines of `/proc/<pid>/status` (`ps`, system monitors). Root
  gets read and write access to the real user's files whatever their mode.
- Hard links, where the host refuses them (Android), as symlinks in proot's
  link2symlink format (rootfses written by proot keep working). They behave as
  files: `readlink()` fails and `O_NOFOLLOW` opens them (ostree, Flatpak).
- Robust futexes: `set_robust_list()` and `get_robust_list()` are answered from the guest's own table
  (Android's app policy traps both, so the kernel never keeps a guest's list), in every mode. With
  `--robust`, a supervisor in Burrow's parent owns the shared mappings the guest made: when a thread
  dies holding a robust futex, that futex is marked `FUTEX_OWNER_DIED` and its waiters woken, as the
  kernel does at a thread's exit -- without ptrace. Without the switch -- a desktop session's default,
  which does not pay for traps on `mmap`/`munmap`/`mremap` -- a dead owner's mutex stays locked (the
  next locker waits forever, a hang, not a wrong answer). It covers the shared mappings Burrow created
  either way: a mutex in a `/dev/shm` file, or in a mapping Burrow did not make, is not recovered.
- `/dev/shm`: bound from a directory of the real filesystem (Android has no tmpfs for an app), it is
  given the size Linux gives a tmpfs -- half the RAM, and never more than 4 GiB (`--shm-cap` to
  change it): `statfs()` reports that, and a file sized past it is refused with `ENOSPC` the way a full
  tmpfs refuses it, so that one program cannot fill the phone through shared memory. Weighed: the calls
  that size shared memory -- `ftruncate`, `fallocate`, `truncate`, which is how POSIX shared memory
  grows (`shm_open` + `ftruncate` + `mmap`); what the directory holds (the sizes of its files) is
  summed as each asks. Not weighed: `write()` into a file there. Nothing on the write path traps, so a
  program that writes its way past the cap fills the disk as it could through its home directory.
- SysV shared memory, semaphores and message queues: the kernel's own where it provides them (a
  desktop, a plain Linux rootfs); where the app's policy refuses them, as on Android, they are
  files in the rootfs's `/tmp/.burrow-ipc` (`fakeroot-sysv` works), named by the id and `r<id>`
  once marked removed.  An id is a file, so a process outside the sandbox can attach it too, and the
  X server does: a guest client hands it a segment's id (MIT-SHM, `XShmAttach`, which every Chromium
  pool uses) and the server maps `<rootfs>/tmp/.burrow-ipc/<id>` as the same uid -- xdesk's X server
  is told where by `XDESK_BURROW_IPC` (lorie's `shm/shmem.c`), and without it a client that asks that
  way gets no shared memory and draws whole images instead.
- On Android: the files of `/proc` SELinux refuses to apps, made up
  (`/proc/version`, `/proc/stat`, `/proc/uptime`...); `/proc/self/fd/N` is
  left to the kernel, which reopens a pipe or a file but refuses a memfd
  (SELinux): a `dup()` would keep the target's access mode, and a caller that
  reopens a writable memfd read-only - Chromium's shared memory, which needs a
  descriptor that really is `O_RDONLY` - dies of the mismatch.  Chrome falls
  back to POSIX shm; Firefox's own probe of memfd support is refused with it,
  and its content processes then need `MOZ_SHM_NO_SEALS` (mozilla bug
  2065373); the guest's nameserver
  127.0.0.53 sent to a DNS proxy of the app (`-d`); `DRM_IOCTL_VERSION` on the
  KGSL device; netlink route sockets (`bind()` and `RTM_GETLINK`, which Android
  refuses: `ip`, `getifaddrs()`).
- The phone's cameras, as `/dev/video0` and up: the V4L2 ioctls of such a
  descriptor are answered by the session's camera service (`/tmp/xdesk-video.sock`),
  a `memfd` of that service's is the descriptor's ring, and the nodes are in
  `/dev`'s listing and are character devices 81:* to `stat()`. `/dev` is the
  phone's own, bound in, which no app may read (so a listing of it is the rootfs's
  own, empty `/dev`, with the nodes added), which answers alike for every
  spelling of itself (`/dev`, `/dev/`, `/dev/.`, under `open()`, `access()`,
  `stat()` and `getdents64()`) and which also holds the vendor's
  `video*` nodes, whose lookup SELinux refuses (`EACCES`, not `ENOENT`). Burrow
  knows no V4L2: the service does (which cameras, their formats, the frames).
- The host name: `uname()` gives the guest's `/etc/hostname`, read when Burrow
  starts, as a system sets it at boot (Android's is `localhost`).
- Go programs (goroutine stacks, async preemption) and programs with their own
  seccomp filters or `SIGSYS` handlers (Firefox, Chromium, Electron apps).

## Requirements

- arm64 (aarch64) only.
- Linux 5.10 or later (`openat2`, `faccessat2`); on Android, a device with such
  a kernel.

## Build

```sh
make                                   # clang and lld
make CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang
```

On Android the binary must be in a directory the app may execute from: its
native library directory, so DroidNux ships it as `libburrow.so`.

## Use

```sh
burrow -r ROOTFS [-b HOST[:GUEST]]... [-B HOST[:GUEST]]... [-k GUEST]... [-w GUEST_DIR] [-d DNS_PORT] [-s STATS_FILE] [-x X86_INTERPRETER] [--shm-cap BYTES] [--robust] [--] PROGRAM [ARG]...
```

- `-r ROOTFS`: the rootfs directory.
- `-b HOST[:GUEST]`: a binding (`-b /dev -b /proc -b /sys` for most programs).
  Below it the kernel resolves the path: an absolute symlink there points into the host (right for `/proc`'s magic links).
- `-B HOST[:GUEST]`: a binding Burrow walks like the rootfs, for the guest's own files (a home): its absolute
  symlinks are guest paths, and its faked hard links keep their chains in a hidden store at its root.
- `-k GUEST`: what is at this guest path stays there in every root a process `chroot()`s or pivots into
  (bwrap's sandboxes): a driver outside the sandbox's tree and the host directories it loads from.
- `-w GUEST_DIR`: the working directory (`/` by default).
- `-d DNS_PORT`: send DNS queries to 127.0.0.53 to `127.0.0.1:DNS_PORT`.
- `-s STATS_FILE` counts traps and handler time per syscall across guest processes.
  `tools/stats.py STATS_FILE` also reports how often a walk reused the parent check
  for its final symlink (included in path walks), and separates shared memory
  growth scans from free space queries. The peak number of entries visited and
  longest scan are independent maxima for the whole file, omitted in snapshot diffs.
- `-x X86_INTERPRETER`: run x86 and x86-64 programs with this guest program,
  as binfmt_misc with flags `POC` would (FEX: `-x /usr/bin/FEX`).
- `--shm-cap BYTES`: what `/dev/shm` (when it is bound) may hold; half the RAM, at most 4 GiB, by default.
- `--robust`: recover a dead thread's robust futexes in the guest's shared mappings (an exit supervisor
  in Burrow's parent, `mmap`/`munmap`/`mremap` trap for its ledger). Off by default: it costs those traps
  in every session, and only libc's own use, libtdb and Wine's PulseAudio driver were found to need it.

Burrow stays the parent of the guest's process tree: when the program exits,
or Burrow gets `SIGTERM`, it kills what is left and exits with the program's
status.

```sh
burrow -r ~/debian -b /dev -b /proc -b /sys -w /root -- /usr/bin/env -i HOME=/root \
    PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -l
```

## Not a sandbox

Burrow is not a security boundary, no more than proot. The syscall gadget is at
a fixed address and a guest program can call it, or map the rootfs's host
paths, to reach the host as the real user. Use it to run programs you would run
as that user anyway.

## Limits

- `sethostname()` is the host's (`EPERM`): the name changes with `/etc/hostname`
  and a new start.
- `SEM_UNDO` is not kept: a process killed holding a semaphore leaves it taken.
- `O_TMPFILE` is refused (`EOPNOTSUPP`) and `openat2()` with resolve flags is
  `ENOSYS`: programs fall back.
- Chromium's own sandbox does not work (`--no-sandbox`); Electron apps do.
- Mounts are bindings of the process: read-only mounts are not enforced, and a tmpfs a guest mounts
  has no size (`/dev/shm`'s binding is the exception, see above). `/proc/<pid>/mounts` and
  `/proc/<pid>/mountinfo` are made from the bindings; a mount a guest makes itself is in neither.
- `/dev/shm`'s cap is enforced where a file is sized (`ftruncate`, `fallocate`, `truncate`), not on
  `write()`: a program that writes into it can fill the disk, as it could through its home directory.
- A dead thread's robust mutex is recovered only in a session started with `--robust` (the supervisor
  and its traps are off by default): without it the next locker waits forever.

## Tests

```sh
make check ROOTFS=/path/to/rootfs      # perl and python3 in the rootfs
```

The tests run inside a guest (`tests/run.sh`): paths, ids, exec, sockets,
chroot, SysV IPC, and a Go program when `tests/go/burrowtest` is built
(`GOOS=linux GOARCH=arm64 go build -o burrowtest main.go` in `tests/go`). The
CI runs them on GitHub's arm64 runners with a Debian rootfs. Two of them need a
switch at launch: `shm.py` a `/dev/shm` binding with `--shm-cap` and
`BURROW_TEST_SHM_CAP` (the same number), `robust.py`'s recovery cases `--robust`
and `BURROW_TEST_ROBUST=1` -- without it they say they did not run.

On arm64 Linux, run `bash tools/check-ubuntu.sh` after `make` for the
Ubuntu 26.04 check used by CI. It verifies the Ubuntu Base archive against
a pinned SHA-256. An optional first argument supplies the archive locally.
The test runs the distribution's unmodified uutils applets and checks
APT's dependency state. A test filter makes `linkat` return `EPERM` and
`openat2` return `ENOSYS` so the hard-link fallback also runs on Linux.
The test exercises the names used during package replacement. It does
not download package updates or require an Android device.

## License

GPL-3.0, see [LICENSE](LICENSE).
