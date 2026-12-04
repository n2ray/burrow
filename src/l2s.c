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

static const char* base_name(const char* p) {
    const char* b = p;
    for (; *p; p++)
        if (*p == '/') b = p + 1;
    return b;
}

int l2s_target(const char* t) {
    return t[0] == '/' && starts_with(base_name(t), PREFIX);
}

/* The intermediate and file of the faked hard link @host, if it is one. */
static int resolve_link(const char* host, char* intermediate, char* final) {
    if (read_link(host, intermediate) <= 0 || !l2s_target(intermediate)) return 0;
    long n = read_link(intermediate, final);
    return n > 5 && final[n - 5] == '.';
}

static long count_of(const char* final) {
    const char* digits = final + length_of(final) - 4;
    return (long) parse_unsigned(&digits);
}

/* @final with its count set to @count, into @out. */
static void with_count(const char* final, long count, char* out) {
    long n = length_of(final);
    memcpy(out, final, n + 1);
    for (int i = 1; i <= 4; i++, count /= 10) out[n - i] = (char) ('0' + count % 10);
}

int l2s_file(const char* host, char* final) {
    char intermediate[PATH_MAX];
    return resolve_link(host, intermediate, final);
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
        if (l2s_target(target) && target[n - 5] != '.') *type = 8 /* DT_REG */;
    }
    return size;
}

/* The chain whose intermediate or file @host is, which readdir shows: a copy
 * of the directory with hard links (pressure-vessel's) links them as files,
 * and making one a link of its own would break the chain. */
static int resolve_member(const char* host, char* intermediate, char* final) {
    long n = length_of(host);
    struct kstat st;
    if (!starts_with(base_name(host), PREFIX) || n + 1 > PATH_MAX) return 0;
    long m = read_link(host, final);
    if (m > 5 && l2s_target(final) && final[m - 5] == '.') { /* the intermediate */
        memcpy(intermediate, host, n + 1);
        return sys(NR_newfstatat, AT_FDCWD, final, &st, AT_SYMLINK_NOFOLLOW) == 0 && (st.mode & S_IFMT) == S_IFREG;
    }
    if (n <= 5 || host[n - 5] != '.') return 0; /* the file: its intermediate is its name without the count */
    memcpy(intermediate, host, n - 5);
    intermediate[n - 5] = 0;
    if (read_link(intermediate, final) != n || !same(final, host)) return 0;
    return 1;
}

int l2s_stat(const char* host, struct kstat* st) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    if (!resolve_link(host, intermediate, final)) return 0;
    if (sys(NR_newfstatat, AT_FDCWD, final, st, AT_SYMLINK_NOFOLLOW) < 0) return 0;
    st->nlink = (uint32_t) count_of(final);
    return 1;
}

int l2s_statx(const char* host, long flags, long mask, struct kstatx* stx) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    if (!resolve_link(host, intermediate, final)) return 0;
    if (sys6(NR_statx, AT_FDCWD, (long) final, flags | AT_SYMLINK_NOFOLLOW, mask, (long) stx, 0) < 0) return 0;
    stx->nlink = (uint32_t) count_of(final);
    return 1;
}

/* The note of the chain with @intermediate in a store, into @note; 0 if the name is too long. */
static int note_of(const char* intermediate, char* note) {
    long n = length_of(intermediate);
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
    long dir_length = base_name(intermediate) - intermediate;
    long tail = (long) sizeof("/" STORE "/") - 1;
    if (dir_length <= 1) return 0;
    if (dir_length >= tail && memcmp(intermediate + dir_length - tail, "/" STORE "/", tail) == 0) {
        /* In a store: the link left is one of the first two names, if they are still its. */
        char note[PATH_MAX], names[PATH_MAX], target[PATH_MAX];
        if (!note_of(intermediate, note) || read_link(note, names) <= 0) return 0;
        for (char* name = names; name != 0 && *name;) {
            char* end = name;
            while (*end && *end != '\n') end++;
            char* next = *end ? end + 1 : 0;
            *end = 0;
            if (!same(name, host) && read_link(name, target) > 0 && same(target, intermediate)) {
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
    int found = 0;
    for (long size; found < 2 && (size = sys(NR_getdents64, fd, buf, sizeof(buf), 0)) > 0;) {
        for (long at = 0; at < size; at += *(uint16_t*) (buf + at + 16)) {
            const char* name = buf + at + 19;
            char type = buf[at + 18];
            if (type != 10 /* DT_LNK */ && type != 0 /* DT_UNKNOWN */) continue;
            long n = sys(NR_readlinkat, fd, name, target, PATH_MAX - 1);
            if (n <= 0) continue;
            target[n] = 0;
            if (!same(target, intermediate) || dir_length + length_of(name) >= PATH_MAX) continue;
            memcpy(target, intermediate, dir_length);
            memcpy(target + dir_length, name, length_of(name) + 1);
            if (same(target, host)) continue; /* the name going */
            if (++found == 1) memcpy(other, target, length_of(target) + 1);
        }
    }
    sys(NR_close, fd, 0, 0, 0);
    if (found != 1 || sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, other) != 0) return 0;
    sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
    return 1;
}

/* Drop the displaced name from a chain. rename looks it up before the
 * syscall, when the old destination still has a directory entry. */
static long drop_link(const char* host, const char* intermediate, const char* final) {
    char next[PATH_MAX];
    long count = count_of(final) - 1;
    long r;
    if (count > 0) {
        if (count == 1 && collapse(host, intermediate, final)) return 0;
        with_count(final, count, next);
        if ((r = sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, next)) < 0) return r;
        sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
        if ((r = sys(NR_symlinkat, next, AT_FDCWD, intermediate, 0)) < 0) return r;
        return 0;
    }
    char note[PATH_MAX];
    if (note_of(intermediate, note)) sys(NR_unlinkat, AT_FDCWD, note, 0, 0); /* none beside a file */
    sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
    return sys(NR_unlinkat, AT_FDCWD, final, 0, 0);
}

long l2s_unlinked(const char* host) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    if (!resolve_link(host, intermediate, final)) return 0; /* readlink fails on anything but a symlink */
    return drop_link(host, intermediate, final);
}

long l2s_rename(const char* from, const char* to, long flags) {
    char intermediate[PATH_MAX], final[PATH_MAX];
    /* NOREPLACE cannot displace an existing entry; EXCHANGE keeps both. */
    int replaces = !(flags & 3 /* RENAME_NOREPLACE | RENAME_EXCHANGE */) && resolve_link(to, intermediate, final);
    if (replaces && flags == 0) {
        /* Two names for one guest inode: ordinary rename is a no-op. */
        char source[PATH_MAX];
        if (read_link(from, source) > 0 && same(source, intermediate)) return 0;
    }
    long r = rename_as_root(from, to, flags);
    if (r == 0 && replaces) return drop_link(to, intermediate, final);
    return r;
}

/* Moves @old to the file of a new chain named after @name in the directory
 * of the first @dir_length bytes of @dir. */
static long new_chain(const char* old, const char* dir, long dir_length, const char* name, char* intermediate,
                      char* final) {
    long n = dir_length + (long) sizeof(PREFIX) - 1 + length_of(name);
    if (n + 10 >= PATH_MAX) return -ENAMETOOLONG;
    memcpy(intermediate, dir, dir_length);
    memcpy(intermediate + dir_length, PREFIX, sizeof(PREFIX) - 1);
    memcpy(intermediate + dir_length + sizeof(PREFIX) - 1, name, length_of(name));
    /* The first free suffix: the intermediate is made, not probed for, so a taken one (EEXIST,
     * a dangling one too) is told by the one syscall. */
    long r;
    for (long suffix = 1;; suffix++) {
        if (suffix == 1000) return -EPERM;
        memcpy(intermediate + n, "0000", 5);
        with_count(intermediate, suffix, intermediate);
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

int l2s_refused(const char* old, const char* new, struct kstat* st) {
    if (refused_dev[0] == 0) return 0; /* nothing learned: no extra syscall where links work */
    char dir[PATH_MAX];
    long n = length_of(new);
    if (n >= PATH_MAX || sys(NR_newfstatat, AT_FDCWD, old, st, AT_SYMLINK_NOFOLLOW) != 0 || !is_refused(st->dev)) return 0;
    struct kstat to;
    /* A name taken is EEXIST from the kernel, before it looks at permissions. */
    if (sys(NR_newfstatat, AT_FDCWD, new, &to, AT_SYMLINK_NOFOLLOW) != -ENOENT) return 0;
    memcpy(dir, new, n + 1);
    while (n > 1 && dir[n - 1] != '/') n--;
    dir[n > 1 ? n - 1 : 1] = 0;
    return sys(NR_newfstatat, AT_FDCWD, dir, &to, 0) == 0 && to.dev == st->dev && ++refused_skips % 32 != 0;
}

void l2s_refusal(const char* old) {
    struct kstat st;
    if (sys(NR_newfstatat, AT_FDCWD, old, &st, AT_SYMLINK_NOFOLLOW) != 0 || st.dev == 0 || is_refused(st.dev)) return;
    for (int i = 0; i < REFUSED; i++)
        if (refused_dev[i] == 0) {
            refused_dev[i] = st.dev;
            return;
        }
    refused_dev[refused_next++ % REFUSED] = st.dev;
}

void l2s_granted(void) {
    for (int i = 0; i < REFUSED; i++) refused_dev[i] = 0;
}

long l2s_link(const char* old, const char* new, const struct kstat* known) {
    char intermediate[PATH_MAX], final[PATH_MAX], next[PATH_MAX];
    struct kstat own;
    int stored = 0;
    long r = known ? 0 : sys(NR_newfstatat, AT_FDCWD, old, &own, AT_SYMLINK_NOFOLLOW);
    if (r < 0) return r;
    const struct kstat* st = known ? known : &own;
    if ((st->mode & S_IFMT) == S_IFDIR) return -EPERM;
    if (((st->mode & S_IFMT) == S_IFLNK && resolve_link(old, intermediate, final)) ||
        resolve_member(old, intermediate, final)) {
        with_count(final, count_of(final) + 1, next);
        if ((r = sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, next)) < 0) return r;
        sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
        if ((r = sys(NR_symlinkat, next, AT_FDCWD, intermediate, 0)) < 0) return r;
    } else if ((st->mode & S_IFMT) == S_IFLNK) {
        /* A link to a symlink is a symlink with its target: moved into the store, a relative one would break. */
        if (read_link(old, next) < 0) return -EIO;
        return sys(NR_symlinkat, next, AT_FDCWD, new, 0);
    } else {
        char store[PATH_MAX], ino[24];
        long n = store_of(old, store);
        format_unsigned(ino, st->ino);
        r = -EXDEV; /* no store: beside it, below */
        if (n > 0) {
            r = new_chain(old, store, n, ino, intermediate, final);
            if (r == -ENOENT && sys(NR_mkdirat, AT_FDCWD, store, 0700, 0) == 0)
                r = new_chain(old, store, n, ino, intermediate, final);
            stored = r >= 0;
        }
        if (r == -EXDEV || r == -ENOENT || r == -EACCES || r == -ENOTDIR)
            r = new_chain(old, old, base_name(old) - old, base_name(old), intermediate, final);
        if (r < 0) return r;
        if ((r = sys(NR_symlinkat, intermediate, AT_FDCWD, old, 0)) < 0) {
            sys(NR_unlinkat, AT_FDCWD, intermediate, 0, 0);
            sys(NR_renameat, AT_FDCWD, final, AT_FDCWD, old);
            return r;
        }
    }
    r = sys(NR_symlinkat, intermediate, AT_FDCWD, new, 0);
    if (r < 0) l2s_unlinked(old);
    else if (stored) {
        /* The two names, for collapse(). Without the note the chain stays one, which works as well. */
        char note[PATH_MAX], names[PATH_MAX];
        long o = length_of(old), w = length_of(new);
        if (o + 1 + w < PATH_MAX && note_of(intermediate, note)) {
            memcpy(names, old, o);
            names[o] = '\n';
            memcpy(names + o + 1, new, w + 1);
            sys(NR_symlinkat, names, AT_FDCWD, note, 0);
        }
    }
    return r;
}
