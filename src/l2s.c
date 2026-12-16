/*
 * Hard links, which Android's SELinux policy refuses to apps, as symlinks in
 * proot's link2symlink format, so rootfses proot has written keep working:
 *
 *   name                      -> <dir>/.l2s.name0001         (one per link)
 *   <dir>/.l2s.name0001       -> <dir>/.l2s.name0001.0003    (the intermediate)
 *   <dir>/.l2s.name0001.0003                                 (the file; 3 links)
 *
 * Link contents are host paths. A link shows as the file itself to stat(),
 * with the count as its number of links.
 *
 * New chains keep their intermediate and file in a store, /.l2s of the tree
 * the file is in, named after the inode, so a link never adds or renames
 * entries in the directory linked from: copies with hard links (cp -al,
 * rsync -H, pressure-vessel) walk it as they link, and removing a tree
 * removes what its listing shows (a chain beside the file is listed with it:
 * rm -r of a directory linked into another one removed the intermediates as
 * files, leaving the others' names dangling and files the directory could
 * not be removed for). The trees are the rootfs and each directory bound for
 * the guest to keep its own files in (-B, the home): a store of its own, so
 * that a backup, a move or a new rootfs takes the links along (git's objects
 * in a bound home: every one is linked into place). Elsewhere (a binding
 * left to the kernel, another filesystem) the chain stays beside the file,
 * as proot made it.
 *
 * A file is mostly linked to be put in place or copied: written, linked,
 * the first name removed (git's objects), or linked into a copy that goes
 * again (pressure-vessel's). So a chain down to one link becomes the plain
 * file again, at the name left. A chain in a store remembers its first two
 * names to find it by:
 *
 *   <store>/.l2s.<ino>0001.names -> "<old>\n<new>"   (a symlink as a note)
 */

#include "burrow.h"

#define PREFIX ".l2s."
#define STORE ".l2s" /* in the rootfs's root, hidden from its listing */

static long read_link(const char* host, char* out) {
    long n = sys(NR_readlinkat, AT_FDCWD, host, out, PATH_MAX - 1);
    if (n >= 0) out[n] = 0;
    return n;
}

/* The store of the tree the host path @host is in, with a slash at its end, into @store; its length, 0 if none. */
static long store_of(const char* host, char* store) {
    const char* tree = 0;
    long best = 0;
    int walked = 1;
    if (memcmp(host, cfg.root, cfg.root_length) == 0 && host[cfg.root_length] == '/') tree = cfg.root, best = cfg.root_length;
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        if (b->host_length <= best || memcmp(host, b->host, b->host_length) != 0 || host[b->host_length] != '/') continue;
        tree = b->host, best = b->host_length, walked = b->walked;
    }
    long n = best + (long) sizeof("/" STORE "/") - 1;
    if (tree == 0 || !walked || n >= PATH_MAX) return 0;
    memcpy(store, tree, best);
    memcpy(store + best, "/" STORE "/", sizeof("/" STORE "/"));
    return n;
}

static const char* base_name(const char* p, long n) {
    while (n && p[n - 1] != '/') n--;
    return p + n;
}

static int target_name(const char* t, long n) {
    return t[0] == '/' && starts_with(base_name(t, n), PREFIX);
}

int l2s_target(const char* t) {
    return t[0] == '/' && target_name(t, length_of(t));
}

/* readlinkat already supplied the length. Only inspect the last component. */
long l2s_resolve_target(const char* intermediate, long size, char* final) {
    if (size <= 0 || !target_name(intermediate, size)) return 0;
    long n = read_link(intermediate, final);
    if (n <= 5 || final[n - 5] != '.' || !target_name(final, n)) return 0;
    for (long i = n - 4; i < n; i++)
        if (final[i] < '0' || final[i] > '9') return 0;
    return n;
}

/* The intermediate and file of the faked hard link @host, if it is one. */
static long resolve_link(const char* host, char* intermediate, char* final) {
    return l2s_resolve_target(intermediate, read_link(host, intermediate), final);
}

static long count_of(const char* final, long n) {
    const char* digits = final + n - 4;
    return (long) parse_unsigned(&digits);
}

static void put_count(char* out, long n, long count) {
    for (int i = 1; i <= 4; i++, count /= 10) out[n - i] = (char) ('0' + count % 10);
    out[n] = 0;
}

int l2s_file(const char* host, char* final) {
    char intermediate[PATH_MAX];
    return resolve_link(host, intermediate, final) != 0;
}

/* Whether @dirfd is a directory with a store in it: the rootfs's root, or that of a binding with one (store_of()). */
static int is_root(long dirfd) {
    struct kstat dir, root;
    if (sys(NR_fstat, dirfd, (long) &dir, 0, 0) != 0) return 0;
    if (sys(NR_newfstatat, AT_FDCWD, (long) cfg.root, (long) &root, 0) == 0 && dir.dev == root.dev && dir.ino == root.ino)
        return 1;
    for (int i = 0; i < cfg.bind_count; i++)
        if (cfg.binds[i].walked && sys(NR_newfstatat, AT_FDCWD, (long) cfg.binds[i].host, (long) &root, 0) == 0 &&
            dir.dev == root.dev && dir.ino == root.ino)
            return 1;
    return 0;
}

/* The entries of faked hard links among the @size bytes getdents64() read
 * from @dirfd into @buf, typed as the files they are: programs trust d_type
 * (pressure-vessel reads every DT_LNK one, crashing on its NULL target). As
 * readlink() tells them apart: a link to an intermediate, not to a file.
 * Drops the store from the listing of its tree's root; returns the bytes left. */
long l2s_dirents(long dirfd, char* buf, long size) {
    char target[PATH_MAX];
    for (long at = 0, next; at < size; at = next) {
        long reclen = *(uint16_t*) (buf + at + 16);
        next = at + reclen;
        if (same(buf + at + 19, STORE) && is_root(dirfd)) {
            memmove(buf + at, buf + next, size - next);
            size -= reclen;
            next = at;
            continue;
        }
        char* type = buf + at + 18;
        if (*type != 10 /* DT_LNK */) continue;
        long n = sys(NR_readlinkat, dirfd, (long) (buf + at + 19), (long) target, PATH_MAX - 1);
        if (n <= 5) continue;
        target[n] = 0;
        if (target[n - 5] != '.' && target_name(target, n)) {
            struct kstat st;
            if (sys(NR_newfstatat, AT_FDCWD, target, &st, 0) == 0 && (st.mode & S_IFMT) == S_IFREG) {
                *type = 8 /* DT_REG */;
                memcpy(buf + at, &st.ino, sizeof(st.ino));
            }
        }
    }
    return size;
}

/* The chain whose intermediate or file @host is, which readdir shows: a copy
 * of the directory with hard links (pressure-vessel's) links them as files,
 * and making one a link of its own would break the chain. */
static long resolve_member(const char* host, long n, const char* target, long m, char* intermediate, char* final) {
    struct kstat st;
    if (n + 1 > PATH_MAX || !starts_with(base_name(host, n), PREFIX)) return 0;
    if (m > 5 && target[m - 5] == '.' && target_name(target, m)) {
        /* The intermediate: use the target already read by l2s_link. */
        if (sys(NR_newfstatat, AT_FDCWD, target, &st, AT_SYMLINK_NOFOLLOW) != 0 || (st.mode & S_IFMT) != S_IFREG)
            return 0;
        memcpy(intermediate, host, n + 1);
        memcpy(final, target, m + 1);
        return m;
    }
    if (n <= 5 || host[n - 5] != '.') return 0; /* the file: its intermediate is its name without the count */
    memcpy(intermediate, host, n - 5);
    intermediate[n - 5] = 0;
    if (read_link(intermediate, final) != n || memcmp(final, host, n) != 0) return 0;
    return n;
}

int l2s_stat(const char* host, struct kstat* st) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    long n = resolve_link(host, intermediate, final);
    if (!n) return 0;
    if (sys(NR_newfstatat, AT_FDCWD, final, st, AT_SYMLINK_NOFOLLOW) < 0) return 0;
    st->nlink = (uint32_t) count_of(final, n);
    return 1;
}

int l2s_statx(const char* host, long flags, long mask, struct kstatx* stx) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    long n = resolve_link(host, intermediate, final);
    if (!n) return 0;
    if (sys6(NR_statx, AT_FDCWD, (long) final, flags | AT_SYMLINK_NOFOLLOW, mask, (long) stx, 0) < 0) return 0;
    stx->nlink = (uint32_t) count_of(final, n);
    return 1;
}

/* Following a symlink to a hard link, or looking up its open descriptor,
 * lands on the file of the chain. Check its intermediate too: a name that
 * happens to end in ".0002" is no evidence of a second link. */
uint32_t l2s_followed_count(const char* host) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    long length = length_of(host);
    long n = resolve_member(host, length, 0, 0, intermediate, final);
    /* A walked binding outside the root can leave the intermediate to the kernel. */
    if (!n) n = l2s_resolve_target(host, length, final);
    return n ? (uint32_t) count_of(final, n) : 1;
}

/* A descriptor opened before link() follows the inode into and out of the
 * store, including when another process did the linking. Read its current
 * path on a cache miss. Never key by fd: close/dup need no trapping. A slot
 * remembers the ordinary files in a group of 32 consecutive inodes and one
 * chain's count. Allow for gaps and collisions when walking thousands of
 * files (16 KiB, allocated on first touch). A racing writer is a miss. */
static uint32_t cached_count(long fd, uint64_t dev, uint64_t ino, uint64_t stamp) {
    static struct entry {
        uint32_t seq, dev, plain, count;
        uint64_t ino, stamp;
    } table[512];
    struct entry* e = &table[(ino >> 5) % (sizeof(table) / sizeof(*table))];
    uint32_t bit = 1u << (ino & 31);
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
    uint64_t kept = __atomic_load_n(&e->ino, __ATOMIC_RELAXED);
    int hit = stamp && !(s & 1) && (kept >> 5) == (ino >> 5) &&
              __atomic_load_n(&e->stamp, __ATOMIC_RELAXED) == stamp && __atomic_load_n(&e->dev, __ATOMIC_RELAXED) == dev;
    uint32_t plain = hit ? __atomic_load_n(&e->plain, __ATOMIC_RELAXED) : 0;
    if (hit && ((plain & bit) || kept == ino)) {
        uint32_t count = plain & bit ? 1 : __atomic_load_n(&e->count, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (count && __atomic_load_n(&e->seq, __ATOMIC_RELAXED) == s) return count;
    }
    uint32_t count = 1;
    if (fd >= 0) {
        char host[PATH_MAX];
        long n = fd_path(fd, host, PATH_MAX);
        if (n <= 0) return 1;
        if (target_name(host, n)) count = l2s_followed_count(host);
    }
    if (stamp && !(s & 1) && __atomic_compare_exchange_n(&e->seq, &s, s + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (!hit || count != 1) {
            __atomic_store_n(&e->stamp, stamp, __ATOMIC_RELAXED);
            __atomic_store_n(&e->dev, (uint32_t) dev, __ATOMIC_RELAXED);
            __atomic_store_n(&e->ino, ino, __ATOMIC_RELAXED);
            __atomic_store_n(&e->count, count, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&e->plain, count == 1 ? plain | bit : plain & ~bit, __ATOMIC_RELAXED);
        __atomic_store_n(&e->seq, s + 2, __ATOMIC_RELEASE);
    }
    return count;
}

uint32_t l2s_fd_count(long fd, uint64_t dev, uint64_t ino) {
    return cached_count(fd, dev, ino, dev <= 0xffffffffu ? path_stamp() : 0);
}

/* The FIFO probe saw a regular file without following its last component.
 * A chain's file always has the reserved prefix. Remember the inode we
 * actually inspected, even if open races with a replacement or a dup2. */
void l2s_plain(const char* host, const struct kstat* st, uint64_t stamp) {
    if (stamp && st->dev <= 0xffffffffu && st->nlink == 1 && (st->mode & S_IFMT) == S_IFREG && !l2s_target(host))
        cached_count(-1, st->dev, st->ino, stamp);
}

/* The note of the chain with @intermediate in a store, into @note; 0 if the name is too long. */
static int note_of(const char* intermediate, long n, char* note) {
    if (n + (long) sizeof(".names") > PATH_MAX) return 0;
    memcpy(note, intermediate, n);
    memcpy(note + n, ".names", sizeof(".names"));
    return 1;
}

/* @host about to go, the file @final of its chain at two links: the one link
 * left gets the file and the chain is gone (1; 0 if there is none to give it
 * to). Done before the count drops, which would be a rename, an unlink and a
 * symlink for a chain gone at once. A chain kept beside its file: the file takes
 * the place of that other link. A file is only ever
 * linked into place this way (git's objects: written, linked, the first name
 * removed), so it would otherwise stay a chain for good, with its .l2s.
 * entries in the directory. The link left is looked for beside the chain,
 * where the first name was (a clone's gc drops the clone's names, the
 * original's stay); not in the store's, whose links may be anywhere. */
static int collapse(const char* host, const char* intermediate, const char* final) {
    long size = length_of(intermediate);
    long dir_length = base_name(intermediate, size) - intermediate;
    long tail = (long) sizeof("/" STORE "/") - 1;
    if (dir_length <= 1) return 0;
    if (dir_length >= tail && memcmp(intermediate + dir_length - tail, "/" STORE "/", tail) == 0) {
        /* In a store: the link left is one of the first two names, if they are still its. */
        char note[PATH_MAX], names[PATH_MAX], target[PATH_MAX];
        if (!note_of(intermediate, size, note) || read_link(note, names) <= 0) return 0;
        for (char* name = names; name != 0 && *name;) {
            char* end = name;
            while (*end && *end != '\n') end++;
            char* next = *end ? end + 1 : 0;
            *end = 0;
            if (!same(name, host) && read_link(name, target) == size && memcmp(target, intermediate, size) == 0) {
                if (sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, name) != 0) return 0;
                sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
                sys(NR_unlinkat, AT_FDCWD, note, 0, 0);
                return 1;
            }
            name = next;
        }
        return 0;
    }
    char dir[PATH_MAX], other[PATH_MAX], target[PATH_MAX], buf[4096];
    memcpy(dir, intermediate, dir_length - 1);
    dir[dir_length - 1] = 0;
    long fd = sys(NR_openat, AT_FDCWD, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    const char* going = base_name(host, length_of(host));
    if (going - host != dir_length || memcmp(host, intermediate, dir_length) != 0) going = 0;
    int found = 0;
    for (long bytes; found < 2 && (bytes = sys(NR_getdents64, fd, buf, sizeof(buf), 0)) > 0;) {
        for (long at = 0; at < bytes; at += *(uint16_t*) (buf + at + 16)) {
            const char* name = buf + at + 19;
            char type = buf[at + 18];
            if (type != 10 /* DT_LNK */ && type != 0 /* DT_UNKNOWN */) continue;
            /* The two symlinks we just resolved cannot be the surviving peer. */
            if (same(name, intermediate + dir_length) || (going && same(name, going))) continue;
            long n = sys(NR_readlinkat, fd, name, target, PATH_MAX - 1);
            if (n != size || memcmp(target, intermediate, size) != 0) continue;
            long len = length_of(name);
            if (dir_length + len >= PATH_MAX) continue;
            memcpy(target, intermediate, dir_length);
            memcpy(target + dir_length, name, len + 1);
            if (++found == 1) memcpy(other, target, dir_length + len + 1);
        }
    }
    sys(NR_close, fd, 0, 0, 0);
    if (found != 1 || sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, other) != 0) return 0;
    sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
    return 1;
}

/* Drop the displaced name from a chain. rename looks it up before the
 * syscall, when the old destination still has a directory entry. */
static long drop_link(const char* host, const char* intermediate, const char* final, long n) {
    path_stamp(); /* join the readers' shared generation before the change */
    char next[PATH_MAX];
    long count = count_of(final, n) - 1;
    long r;
    if (count > 0) {
        if (count == 1 && collapse(host, intermediate, final)) return 0;
        memcpy(next, final, n - 4);
        put_count(next, n, count);
        if ((r = sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, next)) < 0) return r;
        sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
        if ((r = sys(NR_symlinkat, next, AT_FDCWD, intermediate, 0)) < 0) return r;
        return 0;
    }
    char note[PATH_MAX];
    if (note_of(intermediate, length_of(intermediate), note)) sys(NR_unlinkat, AT_FDCWD, note, 0, 0);
    sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
    return sys(NR_unlinkat, AT_FDCWD, final, 0, 0);
}

long l2s_unlink(const char* host, long flags) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    long n = flags ? 0 : resolve_link(host, intermediate, final);
    /* As with rename, count only the names the kernel actually removed. */
    long r = sys(NR_unlinkat, AT_FDCWD, host, flags, 0);
    return r == 0 && n ? drop_link(host, intermediate, final, n) : r;
}

long l2s_rename(const char* from, const char* to, long flags) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    /* NOREPLACE cannot displace an existing entry; EXCHANGE keeps both. */
    long n = flags & 3 /* RENAME_NOREPLACE | RENAME_EXCHANGE */ ? 0 : resolve_link(to, intermediate, final);
    if (n && flags == 0) {
        /* Two names for one guest inode: ordinary rename is a no-op. */
        char source[PATH_MAX];
        if (read_link(from, source) > 0 && same(source, intermediate)) return 0;
    }
    long r = rename_as_root(from, to, flags);
    if (r == 0 && n) return drop_link(to, intermediate, final, n);
    return r;
}

/* Moves @old to the file of a new chain named after @name in the directory
 * of the first @dir_length bytes of @dir. */
static long new_chain(const char* old, const char* dir, long dir_length, const char* name, char* intermediate,
                      char* final) {
    long len = length_of(name);
    long n = dir_length + (long) sizeof(PREFIX) - 1 + len;
    if (n + 10 >= PATH_MAX) return -ENAMETOOLONG;
    memcpy(intermediate, dir, dir_length);
    memcpy(intermediate + dir_length, PREFIX, sizeof(PREFIX) - 1);
    memcpy(intermediate + dir_length + sizeof(PREFIX) - 1, name, len);
    /* The first free suffix: the intermediate is made, not probed for, so a taken one (EEXIST,
     * a dangling one too) is told by the one syscall. */
    long r;
    for (long suffix = 1;; suffix++) {
        if (suffix == 1000) return -EPERM;
        put_count(intermediate, n + 4, suffix);
        memcpy(final, intermediate, n + 4);
        memcpy(final + n + 4, ".0002", 6);
        if ((r = sys(NR_symlinkat, (long) final, AT_FDCWD, (long) intermediate, 0)) != -EEXIST) break;
    }
    if (r < 0) return r;
    if ((r = sys(NR_renameat, AT_FDCWD, (long) old, AT_FDCWD, (long) final)) < 0)
        sys(NR_unlinkat, AT_FDCWD, (long) intermediate, 0, 0);
    return r;
}

/* Devices whose filesystem refused a hard link with EPERM (SELinux refuses apps
 * all of them), so that the next link on one is faked without asking the kernel
 * (a refusal is a trip through the security module and its audit: ~10 us).
 * Learned only from a refusal the fake then got through (a directory or an
 * immutable file is refused alone); every 32nd link asks anyway, and a link
 * the kernel grants forgets all. A pair of directories on one device only: the
 * kernel says EXDEV before it says EPERM. */
#define REFUSED 4
static uint64_t refused_dev[REFUSED];
static uint32_t refused_next, refused_skips;

static int is_refused(uint64_t dev) {
    for (int i = 0; i < REFUSED; i++)
        if (refused_dev[i] == dev) return 1;
    return 0;
}

/* A refusal can precede lookup (e.g. seccomp). Do not build and then undo
 * a chain for an existing name, a missing parent or a different device. */
static long check_destination(const char* new, uint64_t dev) {
    char dir[PATH_MAX];
    struct kstat to;
    long n = length_of(new);
    if (n >= PATH_MAX) return -ENAMETOOLONG;
    long r = sys(NR_newfstatat, AT_FDCWD, new, &to, AT_SYMLINK_NOFOLLOW);
    if (r != -ENOENT) return r == 0 ? -EEXIST : r;
    long base = base_name(new, n) - new;
    long parent = base > 1 ? base - 1 : 1;
    memcpy(dir, new, parent);
    dir[parent] = 0;
    r = sys(NR_newfstatat, AT_FDCWD, dir, &to, 0);
    if (r < 0) return r;
    return to.dev == dev ? 0 : -EXDEV;
}

int l2s_refused(const char* old, const char* new, struct kstat* st) {
    /* A periodic kernel probe still has both checked paths available if it
     * fails. With no check (including where links work), dev is the sentinel. */
    if (refused_dev[0] && sys(NR_newfstatat, AT_FDCWD, old, st, AT_SYMLINK_NOFOLLOW) == 0 &&
        st->dev && is_refused(st->dev) && check_destination(new, st->dev) == 0)
        return ++refused_skips % 32 != 0;
    st->dev = 0;
    return 0;
}

/* The old name stayed on this device: either it was already a symlink,
 * or renameat moved its inode within the filesystem and we replaced it
 * in the same directory. No need to stat its replacement to learn this. */
static void remember_refusal(uint64_t dev) {
    if (dev == 0 || is_refused(dev)) return;
    for (int i = 0; i < REFUSED; i++)
        if (refused_dev[i] == 0) {
            refused_dev[i] = dev;
            return;
        }
    refused_dev[refused_next++ % REFUSED] = dev;
}

void l2s_granted(void) {
    for (int i = 0; i < REFUSED; i++) refused_dev[i] = 0;
}

long l2s_link(const char* old, const char* new, const struct kstat* known, int learn) {
    path_stamp();
    char intermediate[PATH_MAX], final[PATH_MAX], next[PATH_MAX];
    struct kstat own;
    int stored = 0;
    long r = known ? 0 : sys(NR_newfstatat, AT_FDCWD, old, &own, AT_SYMLINK_NOFOLLOW);
    if (r < 0) return r;
    const struct kstat* st = known ? known : &own;
    if ((st->mode & S_IFMT) == S_IFDIR) return -EPERM;
    if (!known && (r = check_destination(new, st->dev)) < 0) return r;
    long o = length_of(old);
    int symlink = (st->mode & S_IFMT) == S_IFLNK;
    long m = symlink ? read_link(old, next) : 0;
    if (m < 0) return -EIO;
    long size = l2s_resolve_target(next, m, final);
    if (size) memcpy(intermediate, next, m + 1);
    else size = resolve_member(old, o, next, m, intermediate, final);
    if (size) {
        if (count_of(final, size) >= 9999) return -31 /* EMLINK: four digits on disk */;
        memcpy(next, final, size - 4);
        put_count(next, size, count_of(final, size) + 1);
        if ((r = sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, next)) < 0) return r;
        sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
        if ((r = sys(NR_symlinkat, next, AT_FDCWD, intermediate, 0)) < 0) return r;
    } else if (symlink) {
        /* A link to a symlink is a symlink with its target: moved into the store, a relative one would break. */
        r = sys(NR_symlinkat, next, AT_FDCWD, new, 0);
        if (learn && r == 0) remember_refusal(st->dev);
        return r;
    } else {
        char store[PATH_MAX], ino[24];
        long n = store_of(old, store);
        format_unsigned(ino, st->ino);
        r = -EXDEV; /* no store: beside it, below */
        if (n > 0) {
            r = new_chain(old, store, n, ino, intermediate, final);
            if (r == -ENOENT) {
                long made = sys(NR_mkdirat, AT_FDCWD, store, 0700, 0);
                if (made == 0 || made == -EEXIST) r = new_chain(old, store, n, ino, intermediate, final);
            }
            stored = r >= 0;
        }
        if (r == -EXDEV || r == -ENOENT || r == -EACCES || r == -ENOTDIR) {
            const char* name = base_name(old, o);
            r = new_chain(old, old, name - old, name, intermediate, final);
        }
        if (r < 0) return r;
        if ((r = sys(NR_symlinkat, intermediate, AT_FDCWD, old, 0)) < 0) {
            sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
            sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, old);
            return r;
        }
    }
    r = sys(NR_symlinkat, intermediate, AT_FDCWD, new, 0);
    if (r < 0) {
        if (size) drop_link(old, intermediate, next, size);
        else if (sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, old) == 0)
            sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
    } else if (stored) {
        /* The two names, for collapse(). Without the note the chain stays one, which works as well. */
        char note[PATH_MAX], names[PATH_MAX];
        long w = length_of(new);
        if (o + 1 + w < PATH_MAX && note_of(intermediate, length_of(intermediate), note)) {
            memcpy(names, old, o);
            names[o] = '\n';
            memcpy(names + o + 1, new, w + 1);
            sys(NR_symlinkat, names, AT_FDCWD, note, 0);
        }
    }
    if (learn && r == 0) remember_refusal(st->dev);
    return r;
}
