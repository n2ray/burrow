/* /dev/shm, the app's directory bound there so that the guest's programs share memory with each other
 * (Chromium's, glibc's shm_open()): Android has no tmpfs for an app to bind, so the directory is a
 * directory of the data volume, and statfs() of it says that the phone's whole storage is free.
 *
 * This gives it the size Linux gives /dev/shm with a phone in mind -- half the RAM, and never more than
 * 4 GiB -- and refuses growth past it with ENOSPC, as a tmpfs at its limit does: one program must not be
 * able to fill the phone through shared memory. What the directory holds (the sizes of its files, as a
 * tmpfs counts what it keeps) is summed when statfs() asks, and when a growth is weighed.
 *
 * Weighed are the calls that size shared memory: ftruncate(), fallocate() and truncate() -- POSIX shared
 * memory grows as shm_open() + ftruncate() + mmap(), and a mmap() cannot pass the size ftruncate() set.
 * write() into a file under /dev/shm is not weighed, and that is the price of the write path: nothing on
 * it traps, so a program that write()s gigabytes there fills the disk exactly as it could through its
 * home directory. Only a program that sizes its shared memory goes past the cap, and that is ENOSPC. */
#include "burrow.h"

#define CEILING (4ull << 30) /* the largest cap, whatever the RAM */

/* struct statfs as arm64 lays it out (include/uapi/asm-generic/statfs.h): every field a long, the fs id two
 * ints, and no padding but the alignment's. */
struct kstatfs {
    long type, bsize;
    uint64_t blocks, bfree, bavail, files, ffree;
    int32_t fsid[2];
    long namelen, frsize, flags, spare[4];
};

static char dir[512];  /* the binding's host directory, as the binding spells it */
static char real[512]; /* and as the kernel does (/data/data and /data/user/0 are both real on Android) */
static long dir_length, real_length;
static uint64_t cap; /* bytes it may hold: 0 when there is no /dev/shm binding */
static int looked;

/* Half the phone's RAM, as Linux sizes a tmpfs, and never more than the ceiling. */
static uint64_t cap_from_ram(void) {
    char buf[4096];
    long fd = sys(NR_openat, AT_FDCWD, "/proc/meminfo", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return CEILING;
    long n = sys(NR_read, fd, buf, sizeof(buf) - 1, 0);
    sys(NR_close, fd, 0, 0, 0);
    if (n <= 0) return CEILING;
    buf[n] = 0;
    const char* p = buf;
    while (*p && !starts_with(p, "MemTotal:")) p++;
    if (!*p) return CEILING;
    p += 9;
    while (*p == ' ') p++;
    unsigned long kb = parse_unsigned(&p);
    uint64_t half = (uint64_t) kb * 512; /* kB to bytes, halved */
    return half && half < CEILING ? half : CEILING;
}

/* Whether @host is a path in the directory: by the spelling the binding was given (where a guest path led
 * us) or the one the kernel gives back (/proc/self/fd), which on Android may be the other of /data/data and
 * /data/user/0. */
static int under(const char* host) {
    if (!dir_length || !host || host[0] != '/') return 0;
    long lengths[2] = {dir_length, real_length};
    const char* prefixes[2] = {dir, real};
    for (int i = 0; i < 2; i++) {
        long n = lengths[i];
        if (n && memcmp(host, prefixes[i], (size_t) n) == 0 && (host[n] == 0 || host[n] == '/')) return 1;
    }
    return 0;
}

/* The binding, once per process: its directory, and the size it may hold. Called from launch() (so that
 * the cap is in the state every guest starts with) and on first use elsewhere. */
int shm_setup(void) {
    if (looked) return cap != 0;
    looked = 1;
    for (int i = 0; i < cfg.bind_count && !dir[0]; i++)
        if (same(cfg.binds[i].guest, "/dev/shm") && copy(dir, sizeof(dir), cfg.binds[i].host) >= 0)
            dir_length = length_of(dir);
    if (!dir[0]) return 0;
    long fd = sys(NR_openat, AT_FDCWD, dir, O_PATH | O_CLOEXEC, 0);
    if (fd >= 0) {
        long n = fd_path(fd, real, sizeof(real));
        sys(NR_close, fd, 0, 0, 0);
        if (n > 0) real_length = length_of(real);
    }
    cap = cfg.shm_cap ? cfg.shm_cap : (cfg.shm_cap = cap_from_ram());
    return cap != 0;
}

/* What the directory holds: the sizes of its files, as a tmpfs counts the pages of what it keeps. A file's
 * allocated blocks are not it -- a ftruncate() to 4 GiB on a host filesystem leaves none until written, and
 * it is the size that a program then maps and touches. */
static uint64_t held(uint64_t limit) {
    uint64_t total = 0, seen = 0, start = stats_start();
    long at = sys(NR_openat, AT_FDCWD, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (at < 0) return 0;
    char entries[2048];
    long n;
    while ((n = sys(NR_getdents64, at, entries, sizeof(entries), 0)) > 0)
        for (long i = 0; i < n; i += *(uint16_t*) (entries + i + 16)) {
            const char* name = entries + i + 19;
            struct kstat st;
            if (name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0))) continue;
            seen++;
            if (sys(NR_newfstatat, at, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.size > 0) {
                total += ((uint64_t) st.size + 4095) & ~4095ull;
                /* Once a growth cannot fit, or free space is zero, later
                 * entries cannot affect this answer. Never cache the sum. */
                if (total > limit) goto done;
            }
        }
done:
    sys(NR_close, at, 0, 0, 0);
    if (start) stats_shm(limit < cap, start, seen);
    return total;
}

/* Whether @fd is a file in the directory: the path the kernel gives it (/proc/self/fd). Only a call that
 * sizes shared memory pays for the look; nothing on the write path asks. */
static int is_shm(long fd) {
    char host[PATH_MAX];
    return fd_path(fd, host, sizeof(host)) > 0 && under(host);
}

/* Weighs @grow more bytes: 0 if the cap leaves room, -ENOSPC if not. */
static long take(int64_t grow) {
    if (grow <= 0) return 0;
    if ((uint64_t) grow > cap) return -ENOSPC;
    uint64_t limit = cap - (uint64_t) grow;
    return held(limit) <= limit ? 0 : -ENOSPC;
}

/* statfs()/fstatfs() of a path in the directory: the cap, less what the directory holds. 1 when @host is
 * one of its paths, and @buf has been answered from the cap instead of the volume. */
int shm_statfs(const char* host, void* buf) {
    shm_setup();
    if (!cap || !under(host)) return 0;
    struct kstatfs* f = buf;
    uint64_t frsize = f->frsize > 0 ? (uint64_t) f->frsize : f->bsize > 0 ? (uint64_t) f->bsize : 4096;
    uint64_t used = held(cap);
    if (used > cap) used = cap;
    f->blocks = cap / frsize;
    f->bfree = f->bavail = (cap - used) / frsize;
    return 1;
}

/* ftruncate() and fallocate(): the end they ask for is weighed. FALLOC_FL_KEEP_SIZE keeps the size, which
 * is what the sum counts. */
long shm_resize(long nr, const uint64_t* x) {
    if (!cap && !shm_setup()) return sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
    long fd = (long) x[0];
    if (!is_shm(fd)) return sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
    if (nr == NR_fallocate && ((long) x[1] & 0x01 /* FALLOC_FL_KEEP_SIZE */)) return sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
    struct kstat st;
    if (sys(NR_fstat, fd, &st, 0, 0) < 0) return sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
    int64_t end = nr == NR_ftruncate ? (int64_t) x[1] : (int64_t) x[2] + (int64_t) x[3];
    if (take(end - (int64_t) st.size) < 0) return -ENOSPC;
    return sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
}

/* truncate() of a host path: the same, by name. */
long shm_truncate(const char* host, int64_t length) {
    struct kstat st;
    if (!cap && !shm_setup()) return sys(NR_truncate, host, length, 0, 0);
    if (!under(host) || sys(NR_newfstatat, AT_FDCWD, host, &st, 0) < 0)
        return sys(NR_truncate, host, length, 0, 0);
    if (take(length - (int64_t) st.size) < 0) return -ENOSPC;
    return sys(NR_truncate, host, length, 0, 0);
}
