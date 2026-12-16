/*
 * Guest paths to host paths and back.
 *
 * A guest path is resolved as the kernel would resolve it if the rootfs were
 * "/": one component at a time, symlink contents read as guest paths, ".."
 * stopping at the root. A binding maps a guest directory (or file) to a host
 * one; once the path enters a binding with no other binding below it, the
 * kernel resolves the rest on the host side (/proc's magic links need that).
 * Most paths have no symlink at all: one openat2(RESOLVE_NO_SYMLINKS) proves
 * it, and the walk is skipped.
 */

#include "burrow.h"

/* -- The bindings, looked up ---------------------------------------------------- */

/* cfg.binds stays in the order the bindings were made: mount(), chroot() and
 * pivot_root() walk it, and of two bindings of one directory the later wins.
 * These arrays hold the numbers of its bindings sorted by guest path and by
 * host path, and a lookup is then one binary search plus the few bindings next
 * to it, where it was a scan of all of them (4.4 ns a binding a path call --
 * bwrap's sandboxes and the Steam Runtime bind a few hundred). Rebuilt when the
 * bindings change: a mount() at a sandbox's start, while they are being made. */
static uint16_t by_guest[MAX_BINDS], by_host[MAX_BINDS];
static int index_stale = 1;

/* Compares the paths @a (@an bytes) and @b (@bn bytes) as strcmp() does. */
static int path_cmp(const char* a, long an, const char* b, long bn) {
    long n = an < bn ? an : bn;
    int c = memcmp(a, b, n);
    return c != 0 ? c : an < bn ? -1 : an > bn;
}

/* @at becomes the numbers 0..bind_count-1 sorted by guest (@host: host) path:
 * insertion sort, the array nearly sorted, as a mount() adds one. */
static void sort_binds(uint16_t* at, int host) {
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        const char* k = host ? b->host : b->guest;
        long kn = host ? b->host_length : b->guest_length;
        int j = i;
        for (; j > 0; j--) {
            const struct bind* o = &cfg.binds[at[j - 1]];
            if (path_cmp(host ? o->host : o->guest, host ? o->host_length : o->guest_length, k, kn) <= 0) break;
            at[j] = at[j - 1];
        }
        at[j] = (uint16_t) i;
    }
}

static void bind_index(void) {
    if (!index_stale) return;
    sort_binds(by_guest, 0);
    sort_binds(by_host, 1);
    index_stale = 0;
}

/* The binding whose guest (@host: host) path is the longest prefix of @p (@n
 * bytes), up to a "/", into *@length; 0 if none. Those bindings all sort at or
 * below @p, the longest nearest it: one binary search to the last one not above
 * @p, then back. A binding further back shares less of @p than the one before
 * it: once a binding shares only the leading "/" with @p, no binding left is
 * named inside it (a binding of "/" names only "/" itself). */
static const struct bind* binding_prefix(const char* p, long n, int host, long* length) {
    bind_index();
    const uint16_t* at = host ? by_host : by_guest;
    int lo = 0, hi = cfg.bind_count;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        const struct bind* b = &cfg.binds[at[mid]];
        if (path_cmp(host ? b->host : b->guest, host ? b->host_length : b->guest_length, p, n) <= 0) lo = mid + 1;
        else hi = mid;
    }
    for (lo--; lo >= 0; lo--) {
        const struct bind* b = &cfg.binds[at[lo]];
        const char* k = host ? b->host : b->guest;
        long m = host ? b->host_length : b->guest_length, c = 0;
        while (c < m && c < n && k[c] == p[c]) c++;
        if (c == m && (m == n || p[m] == '/')) return *length = m, b;
        if (c < 2) break;
    }
    return 0;
}

/* The binding holding the resolved guest path @p (@n bytes), if any. */
static const struct bind* binding_of(const char* p, long n) {
    long length;
    return binding_prefix(p, n, 0, &length);
}

/* Whether symlinks at the resolved guest path @p are guest paths: the rootfs
 * or a walked binding, not a binding left to the kernel. */
int guest_walked(const char* p) {
    const struct bind* b = binding_of(p, length_of(p));
    return b == 0 || b->walked;
}

/* Whether a binding lies strictly below the guest directory @p (@n bytes): the
 * first binding not above @p names a directory in it, or none does. */
static int binds_below(const char* p, long n) {
    bind_index();
    int lo = 0, hi = cfg.bind_count;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        const struct bind* b = &cfg.binds[by_guest[mid]];
        long m = b->guest_length, k = m < n ? m : n;
        int c = memcmp(b->guest, p, k); /* against @p with a "/" added: its own children */
        if (c == 0) c = m <= n ? -1 : (unsigned char) b->guest[n] - (unsigned char) '/';
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo == cfg.bind_count) return 0;
    const struct bind* b = &cfg.binds[by_guest[lo]];
    return b->guest_length > n && memcmp(b->guest, p, n) == 0 && b->guest[n] == '/';
}

/* Joins @a (@an bytes) and the string @b into @to. */
static long join(char* to, const char* a, long an, const char* b) {
    long bn = length_of(b);
    if (an + bn >= PATH_MAX) return -ENAMETOOLONG;
    memmove(to, a, an);
    memmove(to + an, b, bn + 1);
    return an + bn;
}

/* The host path of the resolved guest path @p (@n bytes), as the kernel would
 * find it without symlinks. */
static long host_of(const char* p, long n, char* host) {
    const struct bind* b = binding_of(p, n);
    if (b != 0) return join(host, b->host, b->host_length, p + b->guest_length);
    return join(host, cfg.root, cfg.root_length, n == 1 ? "" : p);
}

/* Whether the host path @s starts with the directory @prefix (@n bytes). */
static int under(const char* s, const char* prefix, long n) {
    return n > 0 && memcmp(s, prefix, n) == 0 && (s[n] == 0 || s[n] == '/');
}

/* The other spelling of the host path @p (@n bytes) that is under the rootfs's
 * other name (cfg.root, cfg.root_alias), into @out: its length, 0 if it has
 * none. A binding of a directory of the rootfs is named by either spelling
 * (/data/data and /data/user/0 are one directory), and the kernel may give
 * either. */
static long second_spelling(const char* p, long n, char* out) {
    const char* from[2] = {cfg.root, cfg.root_alias};
    const char* to[2] = {cfg.root_alias, cfg.root};
    long length[2] = {cfg.root_length, cfg.root_alias_length};
    if (cfg.root_alias_length == 0) return 0;
    for (int i = 0; i < 2; i++) {
        long f = length[i], t = length[1 - i];
        if (f > 0 && f <= n && under(p, from[i], f) && t + n - f < PATH_MAX) {
            memcpy(out, to[i], t);
            memcpy(out + t, p + f, n - f);
            return t + n - f;
        }
    }
    return 0;
}

/* The guest path of @host: its directory there in @guest, the rest of it in
 * @rest, null when the guest cannot see it. The longest of its ancestors that
 * the rootfs or a binding names -- under either spelling of the rootfs -- and
 * of two bindings of one directory, the later: bwrap binds /oldroot/home at
 * /newroot/home and checks that what it opens there says so. */
static const char* guest_part(const char* host, long n, const char** guest) {
    long best = 0, length;
    const struct bind* found = 0, *other = 0;
    *guest = "";
    if (cfg.root_length > 0 && cfg.root_length <= n && under(host, cfg.root, cfg.root_length)) best = cfg.root_length;
    if (cfg.root_alias_length > best && cfg.root_alias_length <= n && under(host, cfg.root_alias, cfg.root_alias_length))
        best = cfg.root_alias_length;
    const struct bind* b = binding_prefix(host, n, 1, &length);
    if (b != 0 && length > best) best = length, found = b;
    /* The other spelling of the whole path: a binding of the same directory named by
     * it is one of the path's prefixes there, the same distance along. */
    char spell[PATH_MAX];
    long spelled = second_spelling(host, n, spell);
    if (spelled > 0) {
        other = binding_prefix(spell, spelled, 1, &length);
        length -= spelled - n;
        /* One spelling never takes the place of the other at the same length: the one named by
         * the path itself does. */
        if (other != 0 && length > best) best = length, found = other;
    }
    if (best == 0) return 0;
    if (found != 0) *guest = found->guest;
    return host + best;
}

int guest_sees(const char* host) {
    const char* guest;
    return guest_part(host, length_of(host), &guest) != 0;
}

/* One directory bound at two places has two guest paths, and the host path of
 * an open file does not tell which it was opened by. The process that makes
 * such mounts is told the one it last used: bwrap 0.13 opens /oldroot/home
 * and /newroot/home, the same directory, and checks what each fd says.
 *
 * Written by one thread while any reads (getsockname() of a bound socket), so an
 * entry's seq is odd while it is written and a reader that sees it change
 * ignores what it read, as the path caches do: this is the one shared state here
 * whose torn read would be a wrong answer, not a slow one. */
#define NOTES 16
struct note {
    uint32_t seq, length; /* seq: odd while written; length: of the host path */
    char host[512], guest[512];
};
static struct note notes[NOTES];
static unsigned noted;

void note_path(const char* host, const char* guest) {
    long h = length_of(host), g = length_of(guest);
    if (h >= (long) sizeof(notes->host) || g >= (long) sizeof(notes->guest)) return;
    unsigned count = __atomic_load_n(&noted, __ATOMIC_RELAXED);
    unsigned at = count % NOTES;
    for (unsigned i = 0; i < NOTES && i < count; i++)
        if (same(notes[i].host, host)) at = i;
    struct note* e = &notes[at];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    /* Another thread writing it: its note stays, this one is dropped (a mount
     * of one directory is no news that /proc/self/fd's of it must be told twice). */
    if ((s & 1) || !__atomic_compare_exchange_n(&e->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    e->length = (uint32_t) h;
    memcpy(e->guest, guest, g + 1);
    memcpy(e->host, host, h + 1);
    __atomic_store_n(&e->seq, s + 2, __ATOMIC_RELEASE);
    if (at == count % NOTES) __atomic_store_n(&noted, count + 1, __ATOMIC_RELEASE);
}

/* A dirfd needs both the visibility test and the translation. Do the
 * reverse binding lookup once, using the length returned by the kernel.
 * A note never makes a descriptor outside a new root visible again. */
static long translate_host(const char* host, long h, char* out, long size, int visible_only) {
    const char* guest;
    const char* rest = guest_part(host, h, &guest);
    if (!rest && visible_only) return -ENOENT;
    unsigned count = __atomic_load_n(&noted, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < NOTES && i < count; i++) {
        struct note* e = &notes[i];
        for (long r = 0;;) {
            uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
            if (s & 1 || e->length != (uint32_t) h || memcmp(e->host, host, h) != 0) break;
            r = copy(out, size, e->guest);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) == s) return r;
        }
    }
    if (rest == 0) return copy(out, size, host);
    long g = length_of(guest), r = h - (rest - host);
    if (g == 0 && r == 0) return copy(out, size, "/");
    if (g + r >= size) return -ENAMETOOLONG;
    memmove(out, guest, g); /* guest is never out */
    memmove(out + g, rest, r + 1);
    return g + r;
}

long host_to_guest(const char* host, char* out, long size) {
    return translate_host(host, length_of(host), out, size, 0);
}

/* Symlink content naming a host path in the rootfs (link2symlink's links)
 * becomes the guest path, in place. */
static long unhost(char* t, long n) {
    const char* roots[] = {cfg.root, cfg.root_alias};
    long lengths[] = {cfg.root_length, cfg.root_alias_length};
    for (int i = 0; i < 2; i++) {
        long l = lengths[i];
        if (l > 0 && n >= l && memcmp(t, roots[i], l) == 0 && (n == l || t[l] == '/')) {
            if (n == l) {
                t[0] = '/';
                t[1] = 0;
                return 1;
            }
            memmove(t, t + l, n - l + 1);
            return n - l;
        }
    }
    return n;
}

/* Drops the empty and "." components of the absolute path @p, in place:
 * they mean the same whatever the symlinks. A "." at the end leaves a slash,
 * which keeps its meaning (a directory). */
static int only_slashes(const char* s) {
    while (*s == '/') s++;
    return *s == 0;
}

static void tidy(char* p) {
    long to = 1;
    for (long at = 1; p[at];) {
        if (p[at] == '/') {
            at++;
            continue;
        }
        int dot = p[at] == '.' && (p[at + 1] == '/' || p[at + 1] == 0);
        if (!dot) {
            if (to > 1) p[to++] = '/';
            while (p[at] && p[at] != '/') p[to++] = p[at++];
        } else {
            at++;
        }
        if (only_slashes(p + at) && (p[at] == '/' || dot) && to > 1) p[to++] = '/';
        if (only_slashes(p + at)) break;
    }
    p[to] = 0;
}

long guest_absolute(long dirfd, const char* path, char* out) {
    if (path[0] == '/') {
        long r = copy(out, PATH_MAX, path);
        if (r >= 0) tidy(out);
        return r < 0 ? r : 0;
    }
    char host[PATH_MAX];
    long r, n;
    if (dirfd == AT_FDCWD) {
        r = sys(NR_getcwd, host, PATH_MAX, 0, 0);
        if (r < 0) return r;
        n = translate_host(host, r - 1, out, PATH_MAX, 0); /* getcwd counts the NUL */
    } else {
        char link[32] = "/proc/self/fd/";
        if ((int) dirfd < 0) return -EBADF;
        format_unsigned(link + 14, (unsigned long) (int) dirfd);
        r = sys(NR_readlinkat, AT_FDCWD, link, host, PATH_MAX - 1);
        if (r < 0) return -EBADF;
        host[r] = 0;
        if (host[0] != '/') return -ENOTDIR; /* a pipe, a socket... */
        /* A directory the guest's root does not show, opened before a chroot() or
         * pivot_root() (bwrap keeps /proc that way and opens "self" in it from a
         * root without one): no guest path names it, the kernel goes on resolving
         * from the descriptor. Untidied, ".." is the kernel's there. See to_host(). */
        n = translate_host(host, r, out, PATH_MAX, 1);
        if (n == -ENOENT) {
            long l = length_of(link), p = length_of(path);
            if (l + 1 + p >= PATH_MAX) return -ENAMETOOLONG;
            memcpy(out, link, l);
            out[l] = '/';
            memcpy(out + l + 1, path, p + 1);
            return 0;
        }
    }
    if (n < 0) return n;
    if (n > 1) out[n++] = '/';
    r = join(out, out, n, path);
    if (r >= 0) tidy(out);
    return r < 0 ? r : 0;
}

/* Whether the absolute guest path @p has no empty, "." or ".." component (a
 * trailing slash apart): the kernel resolves it as we would, symlinks apart. */
static int plain(const char* p) {
    if (p[0] != '/') return 0;
    for (long i = 1; p[i];) {
        long start = i;
        while (p[i] != 0 && p[i] != '/') i++;
        long n = i - start;
        if (n == 0 || (n == 1 && p[start] == '.') || (n == 2 && p[start] == '.' && p[start + 1] == '.')) return 0;
        if (p[i] == '/') i++;
    }
    return 1;
}

/* Android 14 and 15 (some devices at least) trap openat2 in apps: the SIGSYS
 * handler makes it ENOSYS, and every path then takes the walk. */
static int no_openat2;

/* Without openat2, RESOLVE_NO_SYMLINKS is done here: the directories of a
 * path, each found no symlink once, are remembered with their inode; a later
 * path in one costs a stat of it (that the inode is still the one) and the
 * open itself, not a stat of every component. A directory renamed or replaced
 * has another inode, and is checked again. The host prefixes the walk trusts
 * (the rootfs, a binding's host side) are not checked: the walk never does.
 *
 * Direct-mapped, shared by the threads: an entry's seq is odd while it is
 * written, and a reader that sees it change ignores what it read. */
#define DIR_CACHE 256
#define DIR_CACHE_PATH 216
struct dir_entry {
    uint32_t seq, length;
    uint64_t dev, ino;
    char path[DIR_CACHE_PATH];
};
static struct dir_entry dir_cache[DIR_CACHE];

static uint32_t hash_path(const char* p, long n) {
    uint32_t h = 2166136261u;
    for (long i = 0; i < n; i++) h = (h ^ (unsigned char) p[i]) * 16777619u;
    return h;
}

/* Whether the directory @p (@n bytes) was found no symlink, as inode @dev/@ino. */
static int dir_cached(const char* p, long n, uint64_t* dev, uint64_t* ino) {
    if (n >= DIR_CACHE_PATH) return 0;
    struct dir_entry* e = &dir_cache[hash_path(p, n) % DIR_CACHE];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
    if (s & 1) return 0;
    int hit = e->length == (uint32_t) n && memcmp(e->path, p, n) == 0;
    *dev = e->dev;
    *ino = e->ino;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return hit && __atomic_load_n(&e->seq, __ATOMIC_RELAXED) == s;
}

static void dir_remember(const char* p, long n, const struct kstat* st) {
    if (n >= DIR_CACHE_PATH) return;
    struct dir_entry* e = &dir_cache[hash_path(p, n) % DIR_CACHE];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    /* Another thread (or a signal handler under this one) writing it: skip. */
    if ((s & 1) || !__atomic_compare_exchange_n(&e->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    e->length = (uint32_t) n;
    memcpy(e->path, p, n);
    e->dev = st->dev;
    e->ino = st->ino;
    __atomic_store_n(&e->seq, s + 2, __ATOMIC_RELEASE);
}

/* Whether the host directory @p (@n bytes) is one the walk takes on trust. */
static int trusted_dir(const char* p, long n) {
    if (n <= cfg.root_length && memcmp(cfg.root, p, n) == 0 && (n == cfg.root_length || cfg.root[n] == '/')) return 1;
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        if (n <= b->host_length && memcmp(b->host, p, n) == 0 && (n == b->host_length || b->host[n] == '/'))
            return 1;
    }
    return 0;
}

/* 0 if the absolute host path @p (@n bytes, written to while checked) is a
 * directory with no symlink on the way; -ELOOP if one is, else the error a
 * lookup gives (ENOENT, ENOTDIR, EACCES). */
static long dir_no_symlinks(char* p, long n) {
    while (n > 1 && p[n - 1] == '/') n--;
    if (n <= 1 || trusted_dir(p, n)) return 0;
    char kept = p[n];
    p[n] = 0;
    struct kstat st;
    uint64_t dev, ino;
    long r = sys(NR_newfstatat, AT_FDCWD, p, &st, AT_SYMLINK_NOFOLLOW);
    if (r == 0 && (st.mode & S_IFMT) == S_IFDIR && dir_cached(p, n, &dev, &ino) && dev == st.dev && ino == st.ino) {
        p[n] = kept;
        return 0;
    }
    p[n] = kept;
    /* Not known (or changed): its directory first, so that the error is the first component's, as the kernel's. */
    long slash = n - 1;
    while (slash > 0 && p[slash] != '/') slash--;
    long up = dir_no_symlinks(p, slash == 0 ? 1 : slash);
    if (up < 0) return up;
    if (r < 0) return r;
    if ((st.mode & S_IFMT) == S_IFLNK) return -ELOOP;
    if ((st.mode & S_IFMT) != S_IFDIR) return -ENOTDIR;
    dir_remember(p, n, &st);
    return 0;
}

/* Only a FIFO can wait for its other end, with guest signals let in.
 * Reuse the probe for descriptor link counts. An exclusive create cannot
 * open an existing FIFO, so do its one probe after a successful creation. */
long open_checked(long nr, const char* host, long flags, long a, long b) {
    if (flags & (04000 /* O_NONBLOCK */ | O_PATH | O_DIRECTORY)) return sys(nr, AT_FDCWD, host, a, b);
    int create = (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL);
    long fd = create ? sys(nr, AT_FDCWD, host, a, b) : -1;
    if (create && fd < 0) return fd;
    uint64_t stamp = path_stamp();
    struct kstat st;
    if (sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        l2s_plain(host, &st, stamp);
        if (!create && ((st.mode & S_IFMT) != S_IFLNK || sys(NR_newfstatat, AT_FDCWD, host, &st, 0) == 0) &&
            (st.mode & S_IFMT) == 0010000 /* S_IFIFO */)
            return waiting(nr, AT_FDCWD, (long) host, a, b, 0, 0);
    }
    return create ? fd : sys(nr, AT_FDCWD, host, a, b);
}

/* RESOLVE_NO_SYMLINKS for the host path @host where the kernel has no openat2,
 * its last component apart: its directory checked as above, and a symlink at
 * the end refused if a trailing slash would follow it. */
static long up_to_last(const char* host) {
    char dir[PATH_MAX];
    long n = copy(dir, PATH_MAX, host);
    if (n < 0) return n;
    long end = n, depth = 0;
    for (long i = 0; i < n; i++) depth += dir[i] == '/';
    if (depth > 64) return -ELOOP; /* dir_no_symlinks() recurses: the walk takes such paths */
    while (end > 1 && dir[end - 1] == '/') end--; /* "a/b/" is b, in a */
    long slash = end - 1;
    while (slash > 0 && dir[slash] != '/') slash--;
    long r = dir_no_symlinks(dir, slash == 0 ? 1 : slash);
    if (r < 0 || end == n) return r;
    /* A trailing slash follows a symlink at the end whatever O_NOFOLLOW says. */
    struct kstat st;
    dir[end] = 0;
    r = sys(NR_newfstatat, AT_FDCWD, dir, &st, AT_SYMLINK_NOFOLLOW);
    return r == 0 && (st.mode & S_IFMT) == S_IFLNK ? -ELOOP : 0;
}

/* openat2(@host, @how) with RESOLVE_NO_SYMLINKS (the only resolve asked here)
 * where the kernel has no openat2: up_to_last(), then the open itself
 * refusing a symlink at the end. */
static long open_no_symlinks(const char* host, struct open_how* how) {
    long r = up_to_last(host);
    if (r < 0) return r;
    long flags = (long) how->flags;
    long fd = open_checked(NR_openat, host, flags, flags | O_NOFOLLOW, (long) how->mode);
    /* O_DIRECTORY | O_NOFOLLOW says ENOTDIR of a symlink at the end, where
     * openat2 says ELOOP and the caller walks it: `ls /bin` was "Not a
     * directory". */
    if (fd == -ENOTDIR && (flags & O_DIRECTORY) && !(flags & O_NOFOLLOW)) {
        struct kstat st;
        if (sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW) == 0 && (st.mode & S_IFMT) == S_IFLNK) return -ELOOP;
    }
    /* O_PATH | O_NOFOLLOW opens a symlink itself: RESOLVE_NO_SYMLINKS refuses it unless O_NOFOLLOW was asked. */
    if (fd >= 0 && (flags & O_PATH) && !(flags & O_NOFOLLOW)) {
        struct kstat st;
        if (sys(NR_newfstatat, fd, "", &st, AT_EMPTY_PATH) < 0 || (st.mode & S_IFMT) == S_IFLNK) {
            sys(NR_close, fd, 0, 0, 0);
            return -ELOOP;
        }
    }
    return fd;
}

/* A final symlink after up_to_last() succeeded. Only this lookup can reuse
 * the proof of its directory. The walk still reads the link itself. */
#define LEAF_LINK 1

/* Whether the host path @host has no symlink, but at the end unless @follow:
 * 0, LEAF_LINK, -ELOOP, or the error a lookup gives. */
static long no_symlinks_path(const char* host, int follow) {
    long r = up_to_last(host);
    if (r < 0 || !follow) return r;
    struct kstat st;
    r = sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW);
    if (r < 0) return r;
    return (st.mode & S_IFMT) == S_IFLNK ? LEAF_LINK : 0;
}

/* openat2() of @host, done as above where the kernel or Android lacks it. */
static long open_how_host(const char* host, struct open_how* how) {
    if (no_openat2) return open_no_symlinks(host, how);
    long r = open_checked(NR_openat2, host, (long) how->flags, (long) how, sizeof(*how));
    if (r != -ENOSYS) return r;
    no_openat2 = 1;
    return open_no_symlinks(host, how);
}

/* Whether the host path @host exists without any symlink (the last component
 * is not followed unless @follow). */
static long no_symlinks(const char* host, int follow, long extra) {
    if (no_openat2) {
        /* No fd to open and close: the caller's own call looks at the last component. */
        if (!(extra & O_DIRECTORY)) return no_symlinks_path(host, follow);
        char dir[PATH_MAX];
        long n = copy(dir, PATH_MAX, host);
        return n < 0 ? n : dir_no_symlinks(dir, n);
    }
    struct open_how how = {O_PATH | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW) | extra, 0, RESOLVE_NO_SYMLINKS};
    long fd = open_how_host(host, &how);
    if (fd >= 0) sys(NR_close, fd, 0, 0, 0);
    return fd < 0 ? fd : 0;
}

/* Without openat2 a path through a symlink (Wine's dosdevices/c:, /lib) took the
 * scan of its directories twice and the walk, every time. Remembered here, per
 * directory of the path: its first symlink (the guest prefix @link bytes long,
 * its guest target) and what that symlink's own text makes of the prefix,
 * @res (lexically: no symlink is trusted in it, see via_link()). Direct-mapped
 * and read as dir_cache is. */
#define LINK_CACHE 64
struct link_entry {
    uint32_t seq, length, link, res_length, target_length;
    char path[DIR_CACHE_PATH], res[DIR_CACHE_PATH], target[DIR_CACHE_PATH];
};
static struct link_entry link_cache[LINK_CACHE];

/* The length of the directory of the plain guest path @p (@n bytes), 0 if there is none to remember. */
static long link_dir(const char* p, long n) {
    if (n < 2 || p[n - 1] == '/' || !plain(p)) return 0;
    long s = n - 1;
    while (p[s] != '/') s--;
    return s < DIR_CACHE_PATH ? s : 0;
}

/* @out: the guest path @guest with its first symlink replaced by its remembered
 * resolution, if its text still matches (one readlink, since a recreated
 * symlink can have the same inode and ctime). The walk resolves the
 * symlink to that and goes on: the caller probes @out, which proves that nothing
 * in it is a symlink (a chain of them, one repointed, shows there); else it walks. */
static int via_link(const char* guest, char* out) {
    long n = length_of(guest), d = link_dir(guest, n);
    if (d == 0) return 0;
    struct link_entry* e = &link_cache[hash_path(guest, d) % LINK_CACHE];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
    if (s & 1) return 0;
    long link = e->link, res = e->res_length;
    long t = e->target_length;
    if (e->length != (uint32_t) d || link > d || res >= DIR_CACHE_PATH || t > DIR_CACHE_PATH ||
        res + n - link >= PATH_MAX || memcmp(e->path, guest, d) != 0) return 0;
    char expected[DIR_CACHE_PATH];
    memcpy(expected, e->target, t);
    memcpy(out, e->res, res);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) != s) return 0;
    char prefix[DIR_CACHE_PATH + 1], host[PATH_MAX], target[PATH_MAX];
    memcpy(prefix, guest, link);
    prefix[link] = 0;
    if (host_of(prefix, link, host) < 0) return 0;
    long size = sys(NR_readlinkat, AT_FDCWD, host, target, PATH_MAX - 1);
    if (size <= 0) return 0;
    target[size] = 0;
    if (unhost(target, size) != t || memcmp(target, expected, t) != 0) return 0;
    memcpy(out + res, guest + link, n - link + 1);
    return 1;
}

/* Remembers for the directory of the plain guest path @path that its first
 * symlink, @link bytes of it, has @target as its text and resolves to @res. */
static void link_remember(const char* path, long link, const char* target, long t, const char* res, long res_length) {
    long d = link_dir(path, length_of(path));
    if (d == 0 || link > d || res_length >= DIR_CACHE_PATH || t > DIR_CACHE_PATH) return;
    if (res_length == 1) res_length = 0; /* the root: "" and the tail's slash */
    struct link_entry* e = &link_cache[hash_path(path, d) % LINK_CACHE];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    if ((s & 1) || !__atomic_compare_exchange_n(&e->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    e->length = (uint32_t) d;
    e->link = (uint32_t) link;
    e->res_length = (uint32_t) res_length;
    e->target_length = (uint32_t) t;
    memcpy(e->target, target, t);
    memcpy(e->path, path, d);
    memcpy(e->res, res, res_length);
    __atomic_store_n(&e->seq, s + 2, __ATOMIC_RELEASE);
}

/* A guest path, resolved whole: the host path of the directory it is in and the
 * name of its last component, with that directory's identity, how far the
 * walk followed that component (0: not at all, so it may be a symlink; 1: it was
 * no symlink then), and the generation of the guest's paths the walk proved it in.
 *
 * One word of a file beside the rootfs counts every path-mutating call of every
 * Burrow process of that rootfs (paths_changed()), so a path looked at again after
 * nothing changed costs no syscall at all. After a change, the directory it names
 * is checked by device and inode. Even when it matches, recheck the final
 * component before following it: replacement can share a timestamp with
 * creation. Changes outside Burrow do not advance the shared word.
 * BURROW_NO_PATH_CACHE=1 turns the whole-path cache off.
 *
 * A binding changed (mount(), chroot()) answers another host path for the same
 * guest path: bindings_changed() is one more of those changes. Callers that want
 * the guest's own name of a path (getsockname(), and openat() in a session that
 * mounts of its own) ask @resolved, and are not served.
 *
 * Direct-mapped, shared by the threads: an entry's seq is odd while it is
 * written, and a reader that sees it change ignores what it read. */
#define PATH_CACHE 512
struct path_entry {
    uint32_t seq, length, level, generation;
    uint64_t dev, ino;
    char path[DIR_CACHE_PATH];
};
static struct path_entry path_cache[PATH_CACHE];
static uint32_t own_generation = 1; /* an entry never written has 0 */
static uint64_t* changes;           /* the shared word, 0: no cache but the stat's */
static int no_path_cache;           /* BURROW_NO_PATH_CACHE=1, for A/B */

/* BURROW_NO_PATH_CACHE=1: the path cache off (the walk is what it is measured against). */
void path_cache_switch(char** envp) {
    for (long e = 0; envp != 0 && envp[e] != 0; e++)
        if (starts_with(envp[e], "BURROW_NO_PATH_CACHE=")) no_path_cache = envp[e][21] != '0';
}

/* The word every path-mutating call of this rootfs counts in: a file beside the
 * rootfs, so that the guest's own processes cannot reach it, and so named that a
 * chroot()ed session still counts in the same one (cfg.ipc is the first root's). */
static void path_cache_init(void) {
    char path[PATH_MAX];
    long n = length_of(cfg.ipc) - 16; /* "/tmp/.burrow-ipc", as main.c put it there */
    if (no_path_cache || changes != 0 || n <= 1 || n + 16 >= (long) sizeof(path)) return;
    memcpy(path, cfg.ipc, n);
    memcpy(path + n, ".burrow-paths", 14);
    long fd = sys(NR_openat, AT_FDCWD, path, 2 /* O_RDWR */ | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return; /* a rootfs beside nothing writable: every path is stat'ed */
    /* Each exec joins this mapping. Truncating a file already the right
     * size still takes the inode lock and dirties its timestamps. */
    struct kstat st;
    if ((sys(NR_fstat, fd, &st, 0, 0) != 0 || st.size != 8) && sys(46 /* ftruncate */, fd, 8, 0, 0) < 0) {
        sys(NR_close, fd, 0, 0, 0);
        return;
    }
    long p = sys6(NR_mmap, 0, 8, PROT_READ | PROT_WRITE, 1 /* MAP_SHARED */, fd, 0);
    sys(NR_close, fd, 0, 0, 0);
    if (p < 0 && p > -4096) return;
    changes = (uint64_t*) p;
}

/* Mapped when a path is first looked up: a program that resolves none (and every exec's own start-up)
 * pays nothing for it. */
static void path_cache_ready(void) {
    static int tried;
    if (changes != 0 || no_path_cache || tried) return;
    tried = 1;
    path_cache_init();
}

/* Whether @nr may rename, unlink, create or re-point a name: what a remembered path
 * is worth may end. openat(O_CREAT) makes a name, but no remembered path changes
 * its meaning: a name that was no symlink stays none. */
int path_mutates(long nr) {
    switch (nr) {
    case NR_mkdirat: case NR_mknodat: case NR_unlinkat: case NR_symlinkat:
    case NR_linkat: case NR_renameat: case NR_renameat2: return 1;
    default: return 0;
    }
}

/* One of those calls is about to happen, or has: every path remembered may answer
 * another way now. Both, so that a path another process proves meanwhile is not
 * taken for current either. */
void paths_changed(void) {
    if (changes != 0) __atomic_add_fetch(changes, 1, __ATOMIC_RELEASE);
    else __atomic_add_fetch(&own_generation, 1, __ATOMIC_RELEASE);
}

void bindings_changed(void) {
    index_stale = 1;
    bind_index();
    paths_changed();
}

/* The generation, taken before the walk: an entry it proves is written with it, so that a change
 * made meanwhile by another process or thread leaves it not current. */
static uint32_t generation_now(void) {
    return changes != 0 ? (uint32_t) __atomic_load_n(changes, __ATOMIC_ACQUIRE)
                        : __atomic_load_n(&own_generation, __ATOMIC_ACQUIRE);
}

/* A count changed by a rename can have the very same ctime. The generation
 * has to be shared even where openat2 handled the path without the cache. */
uint64_t path_stamp(void) {
    path_cache_ready();
    return changes ? __atomic_load_n(changes, __ATOMIC_ACQUIRE) + 1 : 0;
}

/* Writes @generation and @level into @e if it is still the entry @s. */
static void path_restamp(struct path_entry* e, uint32_t s, uint32_t generation, int level) {
    uint32_t was = s;
    if (!__atomic_compare_exchange_n(&e->seq, &was, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    e->generation = generation;
    e->level = (uint32_t) level;
    __atomic_store_n(&e->seq, s + 2, __ATOMIC_RELEASE);
}

/* The guest path @guest as the cache has it, into @host: 1 if its directory is
 * still the one the walk proved, and (with @follow) its last component was no
 * symlink then. 0 on a miss, -ELOOP if the last component needs a walk.
 * Its directory is host_of() of it, less the name: derived every
 * time, so that a root or a binding that changed (chroot(), mount()) answers the
 * guest path's own way, and it is that directory (its device and inode) the entry
 * speaks of, not a string of the old root's. */
static int path_cached(const char* guest, int follow, uint32_t generation, char* host) {
    long n = length_of(guest);
    if (n < 3 || n >= DIR_CACHE_PATH) return 0;
    struct path_entry* e = &path_cache[hash_path(guest, n) % PATH_CACHE];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
    if (s & 1) return 0;
    int hit = e->length == (uint32_t) n && memcmp(e->path, guest, n) == 0;
    uint64_t dev = e->dev, ino = e->ino;
    int level = (int) e->level;
    int current = hit && e->generation == generation && changes != 0;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (!hit || __atomic_load_n(&e->seq, __ATOMIC_RELAXED) != s) return 0;
    long d = n - 1;
    while (guest[d] != '/') d--;
    long h = host_of(guest, n, host);
    if (h < 0 || h <= d + 1) return 0;
    long pl = h - (n - d); /* its directory: host_of() joins the guest path's own slash */
    if (pl <= 1) return 0;
    if (!current) {
        /* A path-mutating call since its walk: the directory it names still answers for this
         * path if it is the one the walk found then. */
        struct kstat st;
        char kept = host[pl];
        host[pl] = 0;
        long r = sys(NR_newfstatat, AT_FDCWD, host, &st, 0);
        host[pl] = kept;
        if (r != 0 || st.dev != dev || st.ino != ino) return 0;
        level = 0; /* A directory's ctime can be unchanged across an atomic replacement. */
        if (!follow && changes) path_restamp(e, s, generation, 0);
    }
    if (level < follow) {
        /* The last component: one lstat tells a symlink (which the walk must follow as a guest
         * path) from the rest. */
        struct kstat st;
        if (sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW) != 0) return 0;
        int link = (st.mode & S_IFMT) == S_IFLNK;
        if (changes && (!current || !link)) path_restamp(e, s, generation, !link);
        if (link) return -ELOOP;
    }
    return 1;
}

/* Remembers @guest, which the walk resolved to host_of() of it, its directory
 * stat'ed (its device and inode) and @follow proved no symlink at the last component. */
static void path_remember(const char* guest, int follow, uint32_t generation) {
    long n = length_of(guest);
    if (n < 3 || n >= DIR_CACHE_PATH || guest[n - 1] == '/' || !plain(guest)) return;
    long d = n - 1;
    while (guest[d] != '/') d--;
    /* One binding: the path and the directory it is in have the same host side. */
    const struct bind* b = binding_of(guest, n);
    if (!(b == 0 || b->walked) || binding_of(guest, d) != b) return;
    char host[PATH_MAX];
    long h = host_of(guest, n, host);
    if (h < 0) return;
    long pl = h - (n - d); /* its directory: host_of() joins the guest path's own slash */
    if (pl <= 1 || pl >= DIR_CACHE_PATH) return;
    uint64_t dev, ino;
    struct kstat st;
    if (!dir_cached(host, pl, &dev, &ino)) { /* the walk's stat of it, unless it trusted it */
        host[pl] = 0;
        long r = sys(NR_newfstatat, AT_FDCWD, host, &st, 0);
        host[pl] = '/';
        if (r != 0 || (st.mode & S_IFMT) != S_IFDIR) return;
        dev = st.dev, ino = st.ino;
    }
    struct path_entry* e = &path_cache[hash_path(guest, n) % PATH_CACHE];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    if ((s & 1) || !__atomic_compare_exchange_n(&e->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    e->length = (uint32_t) n;
    e->level = (uint32_t) follow;
    e->generation = generation;
    e->dev = dev;
    e->ino = ino;
    memcpy(e->path, guest, n);
    __atomic_store_n(&e->seq, s + 2, __ATOMIC_RELEASE);
}

/* to_host() of the absolute guest path @guest when the kernel resolves it
 * as we would: a plain path, no binding left to the kernel, no symlink.
 * LEAF_LINK if only the last component needs walking, -ELOOP otherwise. */
static long probe(const char* guest, int follow, char* host, char* resolved) {
    long n = length_of(guest);
    const struct bind* b = plain(guest) ? binding_of(guest, n) : 0;
    if (!plain(guest) || (b != 0 && !b->walked)) return -ELOOP;
    long h = host_of(guest, n, host);
    if (h < 0) return h;
    long r = no_symlinks(host, follow, 0);
    if (r == LEAF_LINK) return b == 0 || b->guest_length < n ? LEAF_LINK : -ELOOP;
    if (r == -ENOENT) {
        /* Missing: fine if its directory has no symlink (a file to create). */
        long slash = h - 1; /* past a trailing slash */
        while (host[slash] != '/' || slash == h - 1) slash--;
        if (slash <= cfg.root_length) {
            r = 0;
        } else {
            char kept = host[slash];
            host[slash] = 0;
            r = no_symlinks(host, 1, O_DIRECTORY);
            host[slash] = kept;
        }
    }
    /* ENOENT, ENOTDIR: met before any symlink, so the walk would too. */
    if (r == 0) memcpy(resolved, guest, n + 1);
    return r == 0 || r == -ENOENT || r == -ENOTDIR || r == -EACCES ? r : -ELOOP;
}

/* The directory the last skip_prefix() bisection found (@clean_length bytes of clean_dir). */
static char clean_dir[512];
static long clean_length;

/* Whether the directory of the first @s bytes of the plain guest path @c has no
 * symlink on the way, and no binding left to the kernel (@dir and @host: scratch). */
static int clean_prefix(const char* c, long s, char* dir, char* host) {
    memcpy(dir, c, s);
    dir[s] = 0;
    const struct bind* b = binding_of(dir, s);
    return (b == 0 || b->walked) && host_of(dir, s, host) >= 0 && no_symlinks(host, 1, O_DIRECTORY) == 0;
}

/* When the plain absolute guest path @c (@n bytes) has a directory with no
 * symlink on the way (one openat2 proves it), the walk can start there: @out
 * (@m bytes) becomes that directory and @rest its last component, instead of a
 * stat of every component before it. Nothing is changed when not. */
static void skip_prefix(const char* c, long n, char* rest, long* rest_length, char* out, long* m, long* at, int leaf) {
    const struct bind* b = plain(c) ? binding_of(c, n) : 0;
    if (!plain(c) || (b != 0 && !b->walked)) return;
    long end = n;
    while (end > 1 && c[end - 1] == '/') end--;
    long slash = end - 1;
    while (slash > 0 && c[slash] != '/') slash--;
    if (slash == 0) return; /* the root's child: nothing before it */
    char dir[PATH_MAX], host[PATH_MAX];
    memcpy(dir, c, slash);
    dir[slash] = 0;
    if (!leaf && (host_of(dir, slash, host) < 0 || no_symlinks(host, 1, O_DIRECTORY) != 0)) {
        /* A symlink in it (dosdevices/c: in a Wine prefix): start at the longest directory
         * before it with none, so that the walk does not stat every component from the
         * root. The last one found first (a caller asks for the same path again and again),
         * else by bisection (a prefix of a clean directory is clean). */
        unsigned short cut[PATH_MAX / 2 + 1];
        long k = 0, lo = 0, hi;
        for (long i = 1; i < slash; i++)
            if (c[i] == '/') cut[++k] = i;
        cut[++k] = slash;
        long kept = clean_length; /* a thread may write it meanwhile: c is compared, so a torn name does no harm */
        if (kept > 0 && kept < slash && c[kept] == '/' && memcmp(c, clean_dir, kept) == 0 && clean_prefix(c, kept, dir, host)) {
            slash = kept;
        } else {
            for (hi = k; hi - lo > 1;) {
                long mid = (lo + hi) / 2;
                if (clean_prefix(c, cut[mid], dir, host)) lo = mid;
                else hi = mid;
            }
            if (lo == 0) return;
            slash = cut[lo];
            if (slash < (long) sizeof(clean_dir)) memcpy(clean_dir, c, slash), clean_length = slash;
        }
        memcpy(dir, c, slash);
        dir[slash] = 0;
    }
    memcpy(out, dir, slash + 1);
    *m = slash;
    *rest_length = n - slash - 1;
    memmove(rest, c + slash + 1, *rest_length + 1);
    *at = 0;
}

/* A parent component may leave a binding or reach a sibling binding. */
static int has_parent(const char* rest) {
    for (long i = 0; rest[i]; i++)
        if (rest[i] == '.' && rest[i + 1] == '.' && (i == 0 || rest[i - 1] == '/') &&
            (rest[i + 2] == 0 || rest[i + 2] == '/'))
            return 1;
    return 0;
}

/* The slow path: resolves @path one component at a time. */
static long walk(const char* path, int follow, char* host, char* out, int leaf) {
    char rest[PATH_MAX], target[PATH_MAX];
    long rest_length = copy(rest, PATH_MAX, path);
    if (rest_length < 0) return rest_length;
    int slash = rest_length > 1 && rest[rest_length - 1] == '/'; /* the last component must be a directory */
    if (slash) follow = 1;
    long n = 1, at = 0, links = 0;
    struct kstat st;
    out[0] = '/';
    out[1] = 0;
    skip_prefix(path, length_of(path), rest, &rest_length, out, &n, &at, leaf);
    for (;;) {
        while (rest[at] == '/') at++;
        if (rest[at] == 0) break;
        long start = at;
        while (rest[at] != 0 && rest[at] != '/') at++;
        long length = at - start;
        const char* c = rest + start;
        if (length == 1 && c[0] == '.') continue;
        if (length == 2 && c[0] == '.' && c[1] == '.') {
            while (n > 1 && out[n - 1] != '/') n--;
            if (n > 1) n--;
            out[n] = 0;
            continue;
        }
        if (n + 1 + length >= PATH_MAX) return -ENAMETOOLONG;
        long previous = n;
        if (n > 1) out[n++] = '/';
        memcpy(out + n, c, length);
        n += length;
        out[n] = 0;
        long after = at;
        while (rest[after] == '/') after++;
        int last = rest[after] == 0;

        const struct bind* b = binding_of(out, n);
        if (b != 0 && !b->walked && !binds_below(out, n) && !has_parent(rest + at)) {
            /* The host resolves the rest: /proc's magic links, /dev's... */
            long h = join(host, b->host, b->host_length, out + b->guest_length);
            if (h < 0) return h;
            h = join(host, host, h, rest + at);
            if (h < 0) return h;
            return join(out, out, n, rest + at) < 0 ? -ENAMETOOLONG : 0;
        }
        if (last && !follow) break;

        long r = host_of(out, n, host);
        if (r < 0) return r;
        long t = -EINVAL; /* the target of a symlink, else EINVAL */
        if (last) {
            /* One call tells a symlink from the rest (and a missing file, to be created). */
            t = sys(NR_readlinkat, AT_FDCWD, host, target, PATH_MAX - 1);
            if (t == -ENOENT || t == -EINVAL) break;
        } else {
            r = sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW);
            if (r == -ENOENT && binds_below(out, n)) continue; /* on the way to a kept path (-k) this root has no directory for */
            if (r < 0) return r;
            if ((st.mode & S_IFMT) == S_IFLNK) t = sys(NR_readlinkat, AT_FDCWD, host, target, PATH_MAX - 1);
            else if ((st.mode & S_IFMT) != S_IFDIR) return -ENOTDIR;
        }
        if (t != -EINVAL) {
            if (t < 0) return t;
            if (++links > 40) return -ELOOP;
            long lk = n; /* the symlink's own length in path, if it is the first */
            int lexical = links == 1 && memcmp(path, out, lk) == 0;
            target[t] = 0;
            /* The last hard link is itself the resolved guest name. Only
             * the host path should name its backing file. In particular,
             * uutils compares /proc/self/exe with the requested applet. */
            if (last && !slash && l2s_resolve_target(target, t, host)) return 0;
            long u = unhost(target, t);
            if (u == t && l2s_target(target)) {
                /* A faked hard link made under another root (a walked binding
                 * after chroot): its file is a host path, and no directory. */
                return join(host, target, t, rest + at) < 0 || join(out, out, n, rest + at) < 0 ? -ENAMETOOLONG : 0;
            }
            t = u;
            long tail = rest_length - at;
            if (t + tail >= PATH_MAX) return -ENAMETOOLONG;
            memcpy(target + t, rest + at, tail + 1);
            rest_length = t + tail;
            memcpy(rest, target, rest_length + 1);
            at = 0;
            n = target[0] == '/' ? 1 : previous;
            if (rest[0] != '/') {
                /* Leading ".."s of a relative target pop the directory it is in (out is no symlink: resolved). */
                long a = 0, m = n;
                int up = 0;
                for (;;) {
                    long s = a;
                    while (rest[s] == '/') s++;
                    int dots = rest[s] == '.' ? 1 + (rest[s + 1] == '.') : 0;
                    if (dots == 0 || (rest[s + dots] != 0 && rest[s + dots] != '/')) break;
                    if (dots == 2) {
                        up = 1;
                        while (m > 1 && out[m - 1] != '/') m--;
                        if (m > 1) m--;
                    }
                    a = s + dots;
                }
                if (up && !only_slashes(rest + a)) n = m, at = a;
            }
            out[n] = 0;
            /* The first symlink of a plain path, in a directory of it: remembered with what its text makes of it. */
            if (lexical && !last && no_openat2 && tail == length_of(path) - lk) {
                char cand[PATH_MAX];
                long w = rest_length - tail - at;
                if (w >= 0 && n + 1 + w < PATH_MAX) {
                    memcpy(cand, out, n);
                    cand[n] = '/';
                    memcpy(cand + n + 1, rest + at, w);
                    cand[n + 1 + w] = 0;
                    tidy(cand);
                    long cn = length_of(cand);
                    while (cn > 1 && cand[cn - 1] == '/') cand[--cn] = 0;
                    if (plain(cand)) link_remember(path, lk, rest, t, cand, cn);
                }
            }
            /* What is left most often has no symlink (/lib -> usr/lib): try it whole. */
            long w = rest[0] == '/' ? 0 : n;
            memcpy(target, out, w);
            if (w > 1) target[w++] = '/';
            if (w + rest_length - at < PATH_MAX) {
                memcpy(target + w, rest + at, rest_length - at + 1);
                tidy(target);
                long whole = probe(target, follow, host, out);
                if (whole != -ELOOP && whole != LEAF_LINK) return whole;
                skip_prefix(target, length_of(target), rest, &rest_length, out, &n, &at, whole == LEAF_LINK);
            }
            continue;
        }
    }
    long h = host_of(out, n, host);
    if (h < 0) return h;
    if (slash && n > 1) {
        if (h + 1 >= PATH_MAX) return -ENAMETOOLONG;
        host[h] = '/';
        host[h + 1] = 0;
    }
    return 0;
}

int proc_self_file(const char* p, const char* leaf) {
    if (!starts_with(p, "/proc/")) return 0;
    p += 6;
    if (starts_with(p, "thread-self/")) return same(p + 11, leaf);
    if (starts_with(p, "self/")) {
        p += 4;
    } else {
        if (*p < '1' || *p > '9') return 0;
        unsigned long pid = parse_unsigned(&p);
        if (!same(p, leaf) && !starts_with(p, "/task/")) return 0;
        if (pid != (unsigned long) sys(NR_getpid, 0, 0, 0, 0) &&
            pid != (unsigned long) sys(NR_gettid, 0, 0, 0, 0)) return 0;
    }
    if (same(p, leaf)) return 1;
    if (!starts_with(p, "/task/")) return 0;
    p += 6;
    if (*p < '1' || *p > '9') return 0;
    unsigned long tid = parse_unsigned(&p);
    return same(p, leaf) && (tid == (unsigned long) sys(NR_gettid, 0, 0, 0, 0) ||
                             tid == (unsigned long) sys(NR_getpid, 0, 0, 0, 0));
}

/* The rest of @p after /proc/<pid>/root (self and thread-self too), "" if
 * none; 0 if @p is no such path. */
static const char* proc_root_rest(const char* p) {
    if (!starts_with(p, "/proc/")) return 0;
    const char* q = p + 6;
    if (starts_with(q, "self/")) {
        q += 5;
    } else if (starts_with(q, "thread-self/")) {
        q += 12;
    } else {
        const char* digits = q;
        while (*q >= '0' && *q <= '9') q++;
        if (q == digits || *q++ != '/') return 0;
    }
    if (!starts_with(q, "root") || (q[4] != 0 && q[4] != '/')) return 0;
    return q + 4;
}

/* Fields 4 (parent) and 22 (start time) of /proc/<@pid>/stat, "self" for 0. */
static int pid_stat(unsigned long pid, unsigned long* parent, unsigned long* start) {
    char path[40] = "/proc/self";
    memcpy(pid ? format_unsigned(path + 6, pid) : path + 10, "/stat", 6);
    static const int fields[] = {4, 22}; /* the parent, the start time */
    unsigned long values[2];
    if (!stat_fields(path, 2, fields, values)) return 0;
    *parent = values[0], *start = values[1];
    return 1;
}

/* The record of a chroot()ed process, <first root>/tmp/.burrow-roots/<pid>-<start
 * time>, a symlink to its root (host path): the start time tells a reused pid. */
static long root_record(char* out, unsigned long pid, unsigned long start) {
    long n = length_of(cfg.ipc) - 3; /* "/tmp/.burrow-ipc" -> "/tmp/.burrow-" */
    if (n < 0 || n + 6 + 48 > PATH_MAX) return -ENAMETOOLONG;
    memcpy(out, cfg.ipc, n);
    memcpy(out + n, "roots", 6);
    if (pid == 0) return 0;
    char* e = out + n + 5;
    *e++ = '/';
    e = format_unsigned(e, pid);
    *e++ = '-';
    format_unsigned(e, start);
    return 0;
}

void record_root(void) {
    unsigned long parent, start;
    char path[PATH_MAX];
    if (!pid_stat(0, &parent, &start) || root_record(path, 0, 0) < 0) return;
    sys(NR_mkdirat, AT_FDCWD, path, 0700, 0);
    root_record(path, (unsigned long) sys(NR_getpid, 0, 0, 0, 0), start);
    sys(NR_unlinkat, AT_FDCWD, path, 0, 0);
    sys(NR_symlinkat, cfg.root, AT_FDCWD, path, 0);
}

/* The guest path, in this process's root, of the root of process @pid (or of
 * its nearest ancestor that called chroot()) into @out; 0 if none is known or
 * this root cannot name it. A root is a directory of a binding as often as one
 * of the rootfs (every session binds /dev, the desktop's own bind /tmp): the
 * binding names it then.
 * shortcut: bindings of that root are not seen below it; enough for the files
 * chroot()'s caller put there (.flatpak-info). */
static int other_root(unsigned long pid, char* out) {
    char path[PATH_MAX], root[PATH_MAX];
    for (int depth = 0; depth < 32 && pid > 1; depth++) {
        unsigned long parent = 0, start = 0;
        if (!pid_stat(pid, &parent, &start) || root_record(path, pid, start) < 0) return 0;
        long n = sys(NR_readlinkat, AT_FDCWD, path, root, sizeof(root) - 1);
        if (n > 0) {
            root[n] = 0;
            if (n > cfg.root_length && under(root, cfg.root, cfg.root_length))
                return copy(out, PATH_MAX, root + cfg.root_length) >= 0;
            return translate_host(root, n, out, PATH_MAX, 1) >= 0;
        }
        pid = parent;
    }
    return 0;
}

/* /proc/<pid>/fd/<n>/<rest> (self and thread-self too), a path through a
 * directory fd: the kernel would follow the magic link to the fd's host
 * directory and never see a binding inside it (a bound file, say: its
 * placeholder in the rootfs would be opened instead). Gives in @out the guest
 * path it means, returns 1; 0 when @p is no such path; 2 when the guest cannot
 * name the directory: the kernel resolves @p itself then, as a host path. The
 * link alone, with no <rest>, stays a magic link. */
static long proc_fd_guest(const char* p, char* out) {
    if (!starts_with(p, "/proc/")) return 0;
    const char* q = p + 6;
    if (starts_with(q, "self/")) {
        q += 5;
    } else if (starts_with(q, "thread-self/")) {
        q += 12;
    } else {
        const char* digits = q;
        while (*q >= '0' && *q <= '9') q++;
        if (q == digits || *q++ != '/') return 0;
    }
    if (!starts_with(q, "fd/")) return 0;
    q += 3;
    const char* digits = q;
    while (*q >= '0' && *q <= '9') q++;
    if (q == digits || *q != '/' || only_slashes(q)) return 0;

    char link[64], dir[PATH_MAX];
    long n = q - p;
    if (n >= (long) sizeof(link)) return 0;
    memcpy(link, p, n);
    link[n] = 0;
    long r = sys(NR_readlinkat, AT_FDCWD, link, dir, PATH_MAX - 1);
    if (r < 0) return r;
    dir[r] = 0;
    if (dir[0] != '/') return -ENOTDIR; /* a pipe, a socket... */
    long g = translate_host(dir, r, out, PATH_MAX, 1);
    if (g == -ENOENT) return 2;
    if (g < 0) return g;
    r = join(out, out, g, q);
    if (r < 0) return r;
    tidy(out);
    return 1;
}

/* The guest directory @q (plain) as the walk resolves it, in @out, if the host
 * has it a directory with no symlink on the way: through the link cache (primed
 * by one walk of @q when it has no entry yet), else as it is. 0 if not proven. */
static int proven_dir(const char* q, char* out) {
    char host[PATH_MAX], scratch[PATH_MAX];
    for (int again = 0; again < 2; again++) {
        int via = via_link(q, out);
        const char* r = via ? out : q;
        long n = length_of(r);
        const struct bind* b = plain(r) ? binding_of(r, n) : 0;
        /* as probe(): a walked binding is the host's; its own root is no directory proven (dir_no_symlinks() trusts it) */
        if (plain(r) && (b == 0 || (b->walked && b->guest_length < n)) && host_of(r, n, host) >= 0) {
            long depth = 0;
            for (const char* c = host; *c; c++) depth += *c == '/';
            if (depth > 64) return 0; /* dir_no_symlinks() recurses: the walk takes such paths */
            if (dir_no_symlinks(host, length_of(host)) == 0) {
                if (!via) memcpy(out, q, n + 1);
                return 1;
            }
        }
        if (again == 0 && !via) walk(q, 1, host, scratch, 0); /* remembers the first symlink of q */
    }
    return 0;
}

/* Without openat2 a guest path with ".." took the slow walk. "a/b/.." is "a"
 * when "a/b" is proven a real directory (no symlink in it, no binding): @out
 * is @guest with each ".." so tidied, a plain path to probe. 0 if there is no
 * ".." or one is not proven: the walk decides then (symlinks, ENOTDIR,
 * ENOENT, bindings, the root). */
static int unwind(const char* guest, char* out) {
    if (!no_openat2 || copy(out, PATH_MAX, guest) < 0) return 0;
    for (int n = 0; n < 8; n++) {
        long s = 1, e;
        for (;;) {
            while (out[s] == '/') s++;
            if (out[s] == 0) return n > 0;
            for (e = s; out[e] != 0 && out[e] != '/'; e++) {}
            if (e - s == 2 && out[s] == '.' && out[s + 1] == '.') break;
            s = e;
        }
        if (s < 2) return 0; /* the root's ".." */
        char q[PATH_MAX], r[PATH_MAX], tail[PATH_MAX];
        memcpy(q, out, s - 1);
        q[s - 1] = 0;
        if (!proven_dir(q, r)) return 0;
        long p = length_of(r), t = length_of(out + e);
        while (p > 1 && r[p - 1] != '/') p--;
        p--; /* r without its last component */
        if (p + t + 1 >= PATH_MAX) return 0;
        memcpy(tail, out + e, t + 1);
        memcpy(out, r, p);
        memcpy(out + p, tail, t + 1);
        if (p + t == 0) out[0] = '/', out[1] = 0;
    }
    return 0;
}

long to_host(const char* guest, int follow, char* host, char* resolved) {
    char scratch[PATH_MAX];
    int served = resolved == 0 && no_openat2 && !no_path_cache; /* by the cache */
    if (resolved == 0) resolved = scratch;
    /* A guest process's root is the rootfs, not Android's "/", or the directory
     * it chroot()ed into (xdg-desktop-portal and flatpak-portal open it to tell
     * sandboxed apps by their /.flatpak-info). The link itself stays one:
     * readlink() gives "/". shortcut: Android's own processes get the rootfs too. */
    const char* rest = proc_root_rest(guest);
    if (rest != 0 && (rest[0] != 0 || follow)) {
        char from_root[PATH_MAX];
        const char* q = guest + 6;
        long n = 0;
        if (*q >= '0' && *q <= '9' && other_root(parse_unsigned(&q), from_root)) n = length_of(from_root);
        if (n + length_of(rest) + 2 > PATH_MAX) return -ENAMETOOLONG;
        memcpy(from_root + n, rest[0] ? rest : "/", length_of(rest[0] ? rest : "/") + 1);
        return to_host(from_root, follow, host, resolved);
    }
    if (follow && proc_self_file(guest, "/exe")) {
        long r = copy(host, PATH_MAX, cfg.host_exe);
        if (r >= 0) r = copy(resolved, PATH_MAX, cfg.exe);
        return r < 0 ? r : 0;
    }
    char from_fd[PATH_MAX];
    long via_fd = proc_fd_guest(guest, from_fd);
    if (via_fd < 0) return via_fd;
    if (via_fd == 2) { /* also in a root that has no /proc of its own */
        long r = copy(host, PATH_MAX, guest);
        if (r >= 0) r = copy(resolved, PATH_MAX, guest);
        return r < 0 ? r : 0;
    }
    if (via_fd > 0) return to_host(from_fd, follow, host, resolved);
    uint64_t start = stats_start();
    char via[PATH_MAX], tidied[PATH_MAX];
    const char* g = unwind(guest, tidied) ? tidied : guest;
    if (served) path_cache_ready();
    uint32_t generation = generation_now();
    int cached = served ? path_cached(g, follow, generation, host) : 0;
    if (cached > 0) {
        stats_step(STATS_CACHE, start);
        return 0;
    }
    const char* p = !cached && no_openat2 && via_link(g, via) ? via : g;
    long r = cached ? -ELOOP : probe(p, follow, host, resolved);
    if (r != -ELOOP && r != LEAF_LINK) {
        /* A path whose way through here was a symlink is the walk's answer, not host_of() of the
         * guest path: only a path proven whole is remembered. */
        if (r == 0 && served && p == g) path_remember(g, follow, generation);
        stats_step(STATS_PROBE, start);
        return r;
    }
    int leaf = r == LEAF_LINK && p == guest;
    r = walk(guest, follow, host, resolved, leaf);
    stats_step(leaf ? STATS_LEAF : STATS_WALK, start);
    return r;
}

/* Whether the kernel resolves the absolute guest path @guest as we would:
 * no binding, no "." or "..", and symlinks refused (RESOLVE_NO_SYMLINKS). */
static int direct(const char* guest) {
    return plain(guest) && !starts_with(guest, "/proc/") && binding_of(guest, length_of(guest)) == 0;
}

long host_fd(long dirfd, const char* path, int follow, char* host, long* fd) {
    char guest[PATH_MAX], resolved[PATH_MAX];
    *fd = -1;
    if (path == 0) return -EFAULT;
    if (path[0] == 0) return -ENOENT;
    long r = guest_absolute(dirfd, path, guest);
    if (r < 0) return r;
    if (!direct(guest)) return to_host(guest, follow, host, 0);
    uint64_t start = stats_start();
    r = host_of(guest, length_of(guest), host);
    if (r < 0) return r;
    if (no_openat2) {
        char via[PATH_MAX];
        uint32_t generation = 0;
        int cached = 0;
        if (!no_path_cache) {
            path_cache_ready();
            generation = generation_now();
            cached = path_cached(guest, follow, generation, host);
            if (cached > 0) {
                stats_step(STATS_CACHE, start);
                return 0;
            }
        }
        /* A symlink on the way (link2symlink's, Wine's c:): @host becomes its target, or stays the
         * guest path's own when that is too long. Such a path is not remembered: only one proven
         * whole is. */
        int linked = !cached && via_link(guest, via) && direct(via) && host_of(via, length_of(via), host) >= 0;
        r = cached ? -ELOOP : no_symlinks_path(host, follow);
        if (r == 0 && !linked && !no_path_cache) path_remember(guest, follow, generation);
        if (r != -ELOOP && r != LEAF_LINK) {
            stats_step(STATS_PROBE, start);
            return r;
        }
        int leaf = r == LEAF_LINK && !linked;
        r = walk(guest, follow, host, resolved, leaf);
        stats_step(leaf ? STATS_LEAF : STATS_WALK, start);
        return r;
    }
    struct open_how how = {O_PATH | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW), 0, RESOLVE_NO_SYMLINKS};
    r = open_how_host(host, &how);
    if (r != -ELOOP) {
        /* ENOENT, ENOTDIR, EACCES: met before any symlink, so the walk would too. */
        if (r >= 0) *fd = r;
        stats_step(STATS_PROBE, start);
        return r < 0 ? r : 0;
    }
    r = walk(guest, follow, host, resolved, 0);
    stats_step(STATS_WALK, start);
    return r;
}

long open_direct(const char* guest, long flags, long mode) {
    /* Without openat2 this is no one call -- a stat of every directory, and then the open, as
     * to_host() makes them -- and it is the one path call the path cache never served. */
    if (no_openat2) return -ELOOP;
    char host[PATH_MAX];
    if (!direct(guest)) return -ELOOP;
    uint64_t start = stats_start();
    long r = host_of(guest, length_of(guest), host);
    if (r < 0) return r;
    struct open_how how = {(uint64_t) flags, flags & O_CREAT ? (uint64_t) mode & 07777 : 0, RESOLVE_NO_SYMLINKS};
    r = open_how_host(host, &how);
    stats_step(STATS_OPEN, start);
    return r;
}

long host_path(long dirfd, const char* path, int follow, char* host) {
    char guest[PATH_MAX];
    if (path == 0) return -EFAULT;
    if (path[0] == 0) return -ENOENT;
    long r = guest_absolute(dirfd, path, guest);
    return r < 0 ? r : to_host(guest, follow, host, 0);
}
