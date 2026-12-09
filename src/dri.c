/* KGSL's guest identity. Backing directories and PCI metadata come from the
 * launcher (tools/prepare-dri.sh); no host-side stat result is changed. */
#include "burrow.h"

void dri_init(void) {
    char host[PATH_MAX];
    struct kstat st;
    if (host_path(AT_FDCWD, "/dev/kgsl-3d0", 1, host) == 0 &&
        sys(NR_newfstatat, AT_FDCWD, host, &st, 0) == 0 && (st.mode & S_IFMT) == S_IFCHR)
        cfg.kgsl_rdev = st.rdev + 1;
}

int kgsl_device(uint32_t mode, uint64_t rdev) {
    return cfg.kgsl_rdev && (mode & S_IFMT) == S_IFCHR && rdev == cfg.kgsl_rdev - 1;
}

void dri_statx(struct kstatx* st) {
    uint64_t major = st->rdev_major, minor = st->rdev_minor;
    uint64_t dev = (minor & 0xff) | ((major & 0xfff) << 8) |
                   ((minor & ~0xffull) << 12) | ((major & ~0xfffull) << 32);
    if (kgsl_device(st->mode, dev)) st->rdev_major = 226, st->rdev_minor = 128;
}
