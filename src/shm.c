/* /dev/shm, the app's directory bound there so that the guest's programs share memory with each other
 * (Chromium's, glibc's shm_open()): Android has no tmpfs for an app to bind, so the directory is a
 * directory of the data volume, and statfs() of it says that the phone's whole storage is free.
 *
 * This gives it the size Linux gives /dev/shm with a phone in mind -- half the RAM, and never more than
 * 4 GiB -- and refuses growth past it with ENOSPC, as a tmpfs at its limit does: one program must not be
 * able to fill the phone through shared memory. What the directory holds (the blocks of its files, as
 * tmpfs counts pages) is summed when statfs() asks for the free space and whenever a growth would be
 * refused; between sums, each write to one of its files adds what it wrote. The sum lives in the gate
 * page, which the supervisor holds (managed-maps.c), so that every guest of the session weighs its writes
 * against what the others already hold.
 *
 * Not weighed: growth through a descriptor Burrow did not open (an SCM_RIGHTS one, a dup() of one of
 * these -- it is not marked here), and io_uring. The next sum counts those files, and they still cannot
 * hold more than the cap. */
#include "burrow.h"

#define CEILING (4ull << 30)             /* the largest cap, whatever the RAM */
#define FRESH_NS (1000ull * 1000 * 1000) /* how stale the sum may be, in nanoseconds */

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
static uint64_t cap; /* bytes it may hold: 0 when there is no /dev/shm binding, or no gate page */
static int looked;

/* The descriptors of /dev/shm files this process has open, one bit each: they are the writes worth a look.
 * open() sets or clears the bit of the descriptor it returns (trap.c), so the write path is a lookup. */
#define FDS 1024
static unsigned char open_in_shm[FDS / 8];
static int marked(long fd) { return fd >= 0 && fd < FDS && ((open_in_shm[fd >> 3] >> (fd & 7)) & 1); }

void shm_note_open(long fd, int in_shm) {
    if (fd < 0 || fd >= FDS) return;
    if (in_shm) open_in_shm[fd >> 3] |= (unsigned char) (1u << (fd & 7));
    else open_in_shm[fd >> 3] &= (unsigned char) ~(1u << (fd & 7));
}

int shm_guest(const char* guest) { return starts_with(guest, "/dev/shm") && (guest[8] == 0 || guest[8] == '/'); }

static uint64_t now(void) {
    struct {
        long seconds, nanoseconds;
    } t = {0, 0};
    sys(113 /* clock_gettime */, 1 /* CLOCK_MONOTONIC */, &t, 0, 0);
    return (uint64_t) t.seconds * 1000000000ull + (uint64_t) t.nanoseconds;
}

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

/* The binding, once per process: its directory, and the size the guest is told it may hold. Called from
 * launch() (so that the cap is in the state every guest starts with) and on first use elsewhere. */
int shm_setup(void) {
    if (looked) return cap != 0;
    looked = 1;
    for (int i = 0; i < cfg.bind_count && !dir[0]; i++)
        if (same(cfg.binds[i].guest, "/dev/shm") && copy(dir, sizeof(dir), cfg.binds[i].host) >= 0)
            dir_length = length_of(dir);
    if (!dir[0] || !managed_space()) return 0;
    long fd = sys(NR_openat, AT_FDCWD, dir, O_PATH | O_CLOEXEC, 0);
    if (fd >= 0) {
        long n = fd_path(fd, real, sizeof(real));
        sys(NR_close, fd, 0, 0, 0);
        if (n > 0) real_length = length_of(real);
    }
    cap = cfg.shm_cap ? cfg.shm_cap : (cfg.shm_cap = cap_from_ram());
    return cap != 0;
}

static struct shared_space* space(void) { return cap ? managed_space() : 0; }

/* Sums the directory into the shared page: the blocks of its files, as tmpfs counts pages. */
static void sum(void) {
    struct shared_space* s = space();
    if (!s) return;
    uint64_t total = 0;
    long at = sys(NR_openat, AT_FDCWD, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (at >= 0) {
        char entries[2048];
        long n;
        while ((n = sys(NR_getdents64, at, entries, sizeof(entries), 0)) > 0)
            for (long i = 0; i < n; i += *(uint16_t*) (entries + i + 16)) {
                const char* name = entries + i + 19;
                struct kstat st;
                if (name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0))) continue;
                if (sys(NR_newfstatat, at, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.blocks > 0)
                    total += (uint64_t) st.blocks * 512;
            }
        sys(NR_close, at, 0, 0, 0);
    }
    __atomic_store_n(&s->used, total, __ATOMIC_RELEASE);
    __atomic_store_n(&s->scanned, now(), __ATOMIC_RELEASE);
}

static int stale(struct shared_space* s) {
    uint64_t before = __atomic_load_n(&s->scanned, __ATOMIC_ACQUIRE);
    return !before || now() - before > FRESH_NS;
}

/* Weighs @grow more bytes: 0 if the cap leaves room (and they are counted), -ENOSPC if not. A refusal sums
 * the directory first, so that what a program deleted counts as free again: that is the only sum on this
 * path, and it keeps the clock off it. */
static long take(int64_t grow) {
    struct shared_space* s = space();
    if (grow <= 0 || !s) return 0;
    if (!__atomic_load_n(&s->scanned, __ATOMIC_ACQUIRE)) sum();
    for (int attempt = 0; attempt < 2; attempt++) {
        uint64_t used = __atomic_load_n(&s->used, __ATOMIC_ACQUIRE);
        if (used + (uint64_t) grow <= cap) {
            __atomic_add_fetch(&s->used, (uint64_t) grow, __ATOMIC_RELAXED);
            return 0;
        }
        if (attempt) break;
        sum();
    }
    return -ENOSPC;
}

static void give(int64_t grow) {
    struct shared_space* s = space();
    if (grow <= 0 || !s) return;
    uint64_t used = __atomic_load_n(&s->used, __ATOMIC_ACQUIRE);
    while (used >= (uint64_t) grow &&
           !__atomic_compare_exchange_n(&s->used, &used, used - (uint64_t) grow, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
    }
}

/* Whether @fd is a file in the directory: the bit open() left, checked against the path the kernel gives,
 * and cleared when a dup() put another file on that number since. Only a write that the cap would refuse
 * pays for the check: an over-count from a stale bit is what a sum corrects anyway. */
static int is_shm(long fd) {
    char host[PATH_MAX];
    if (!marked(fd)) return 0;
    if (fd_path(fd, host, sizeof(host)) > 0 && under(host)) return 1;
    shm_note_open(fd, 0);
    return 0;
}

/* statfs()/fstatfs() of a path in the directory: the cap, less what the directory holds. 1 when @host is
 * one of its paths, and @buf has been answered from the cap instead of the volume. */
int shm_statfs(const char* host, void* buf) {
    struct shared_space* s;
    shm_setup();
    if (!under(host) || !(s = space())) return 0;
    if (stale(s)) sum();
    struct kstatfs* f = buf;
    uint64_t frsize = f->frsize > 0 ? (uint64_t) f->frsize : f->bsize > 0 ? (uint64_t) f->bsize : 4096;
    uint64_t used = __atomic_load_n(&s->used, __ATOMIC_ACQUIRE);
    if (used > cap) used = cap;
    f->blocks = cap / frsize;
    f->bfree = f->bavail = (cap - used) / frsize;
    return 1;
}

/* The bytes a call writes: write(), pwrite64(), writev(), pwritev(), pwritev2(), sendfile(), splice(),
 * copy_file_range(). 0 for a scatter list too long to read (and then the call is not weighed). */
static int quantity(long nr, const uint64_t* x, int64_t* count, int64_t* from) {
    if (nr == NR_sendfile) {
        *count = (int64_t) x[3];
        *from = -1;
        return 1;
    }
    if (nr == NR_splice || nr == NR_copy_file_range) {
        *count = (int64_t) x[4];
        *from = -1;
        return 1;
    }
    if (nr == NR_writev || nr == NR_pwritev || nr == NR_pwritev2) {
        const struct {
            const void* base;
            size_t length;
        }* iov = (const void*) x[1];
        long n = (long) x[2];
        if (!iov || n <= 0 || n > 1024) return 0;
        *count = 0;
        for (long i = 0; i < n; i++) *count += (int64_t) iov[i].length;
        *from = nr == NR_writev ? -1 : (int64_t) x[3];
        return 1;
    }
    *count = (int64_t) x[2];
    *from = nr == NR_write ? -1 : (int64_t) x[3];
    return 1;
}

/* The bytes that land past the file's end: @count written at @from (-1: the descriptor's own offset). -1
 * when the kernel does not say. */
static int64_t growth(long fd, int64_t from, int64_t count) {
    struct kstat st;
    if (sys(NR_fstat, fd, &st, 0, 0) < 0) return -1;
    if (from < 0 && (from = sys(NR_lseek, fd, 0, 1 /* SEEK_CUR */, 0)) < 0) return -1;
    int64_t grow = from + count - (int64_t) st.size;
    return grow > 0 ? grow : 0;
}

/* The write family. The bytes of a call are counted as they come -- a write to a file in the directory is
 * almost always new -- and the call is weighed exactly only where that count would cross the cap, so that
 * overwriting a full /dev/shm stays possible. What was counted and not written goes back. */
long shm_write(long nr, const uint64_t* x) {
    long fd = (long) x[0];
    int64_t count, from;
    if (!cap && !shm_setup()) return sys6(nr, x[0], x[1], x[2], x[3], x[4], x[5]);
    if (!quantity(nr, x, &count, &from) || count <= 0 || !marked(fd))
        return sys6(nr, x[0], x[1], x[2], x[3], x[4], x[5]);
    if (take(count) < 0) {
        if (!is_shm(fd)) return sys6(nr, x[0], x[1], x[2], x[3], x[4], x[5]); /* another file on that number */
        int64_t grow = growth(fd, from, count);
        if (grow <= 0 || take(grow) < 0) return -ENOSPC;
        count = grow;
    }
    long r = sys6(nr, x[0], x[1], x[2], x[3], x[4], x[5]);
    give(r >= 0 && r < count ? count - r : r < 0 ? count : 0);
    return r;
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
    int64_t grow = end - (int64_t) st.size;
    if (grow <= 0) return sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
    if (take(grow) < 0) return -ENOSPC;
    long r = sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
    if (r < 0) give(grow);
    return r;
}

/* truncate() of a host path: the same, by name. */
long shm_truncate(const char* host, int64_t length) {
    struct kstat st;
    if (!cap && !shm_setup()) return sys(NR_truncate, host, length, 0, 0);
    if (!under(host) || sys(NR_newfstatat, AT_FDCWD, host, &st, 0) < 0)
        return sys(NR_truncate, host, length, 0, 0);
    int64_t grow = length - (int64_t) st.size;
    if (grow <= 0) return sys(NR_truncate, host, length, 0, 0);
    if (take(grow) < 0) return -ENOSPC;
    long r = sys(NR_truncate, host, length, 0, 0);
    if (r < 0) give(grow);
    return r;
}
