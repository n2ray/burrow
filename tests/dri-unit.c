#include "../src/burrow.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct config cfg;
static long path_error, stat_error;
static struct kstat host_stat;

long host_path(long fd, const char* path, int follow, char* host) {
    assert(fd == AT_FDCWD && follow == 1 && strcmp(path, "/dev/kgsl-3d0") == 0);
    strcpy(host, "/host/kgsl");
    return path_error;
}

static long kernel(long nr, long fd, const char* path, struct kstat* out, long flags) {
    assert(nr == NR_newfstatat && fd == AT_FDCWD && flags == 0 && strcmp(path, "/host/kgsl") == 0);
    *out = host_stat;
    return stat_error;
}

#undef sys
#define sys kernel
#include "../src/dri.c"

int main(void) {
    host_stat.mode = S_IFCHR | 0660;
    host_stat.rdev = (236u << 8) | 7u;
    dri_init();
    assert(cfg.kgsl_rdev == host_stat.rdev + 1);
    assert(kgsl_device(host_stat.mode, host_stat.rdev));
    assert(!kgsl_device(S_IFREG, host_stat.rdev));
    assert(!kgsl_device(S_IFCHR, host_stat.rdev + 1));
    struct kstatx st = {.mode = S_IFCHR, .rdev_major = 236, .rdev_minor = 7,
                        .dev_major = 1, .dev_minor = 2};
    dri_statx(&st);
    assert(st.rdev_major == 226 && st.rdev_minor == 128 && st.dev_major == 1 && st.dev_minor == 2);
    assert(host_stat.rdev == ((236u << 8) | 7u));
    cfg.kgsl_rdev = 0;
    stat_error = -EACCES;
    dri_init();
    assert(cfg.kgsl_rdev == 0);
    stat_error = 0;
    path_error = -ENOENT;
    dri_init();
    assert(cfg.kgsl_rdev == 0);
    path_error = 0;
    host_stat.mode = S_IFREG;
    dri_init();
    assert(cfg.kgsl_rdev == 0);
    st.rdev_major = 236;
    st.rdev_minor = 7;
    dri_statx(&st);
    assert(st.rdev_major == 236 && st.rdev_minor == 7);
    puts("ok   KGSL capture, character-device matching, statx rewrite and host identity");
}
