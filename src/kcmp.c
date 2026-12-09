/* Inode equality is not open-file-description equality: two opens differ. */
#include "burrow.h"

long do_kcmp(const uint64_t* x) {
    long self = sys(NR_getpid, 0, 0, 0, 0);
    if ((int) x[2] == 0 /* KCMP_FILE */ && (int) x[0] == self && (int) x[1] == self) {
        /* kcmp takes unsigned long indices; fcntl narrows its arguments. */
        if (x[3] > 0x7ffffffful || x[4] > 0x7ffffffful) return -EBADF;
        long r = sys(NR_fcntl, x[3], 1027 /* F_DUPFD_QUERY */, x[4], 0);
        if (r >= 0) return r ? 0 : 1;
        /* Old kernels return EINVAL; Android may filter the command. Other
         * errors (notably EBADF) describe the supplied descriptors. */
        if (r != -EINVAL && r != -ENOSYS && r != -EPERM && r != -EACCES) return r;
    }
    return sys6(NR_kcmp, x[0], x[1], x[2], x[3], x[4], 0);
}
