/* A narrow procfs fallback for Steam's packaged lsof request. Real lsof still
 * walks process descriptors and matches their socket inodes to this table. */
#include "burrow.h"
#include "steam-owner.h"

static char *hex_field(char *out, unsigned value, int width) {
    const char digits[] = "0123456789ABCDEF";
    for (int i = width - 1; i >= 0; i--) {
        out[i] = digits[value & 15];
        value >>= 4;
    }
    return out + width;
}

static char *append_text(char *out, const char *value) {
    while (*value) *out++ = *value++;
    return out;
}

int steam_socket_rows(char *out, size_t capacity) {
    struct steam_tcp_endpoint pair[2];
    /* Header and two fixed records, including the maximum decimal inode
     * and uid. Never return a partial result to the caller. */
    if (capacity < 512 || !steam_verified_pair(pair)) return -1;
    char *p = append_text(out, "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n");
    for (unsigned i = 0; i < 2; i++) {
        const struct steam_tcp_endpoint *s = &pair[i];
        p = format_unsigned(p, i);
        p = append_text(p, ": ");
        p = hex_field(p, s->local_addr, 8);
        *p++ = ':';
        p = hex_field(p, s->local_port, 4);
        *p++ = ' ';
        p = hex_field(p, s->remote_addr, 8);
        *p++ = ':';
        p = hex_field(p, s->remote_port, 4);
        /* Only established sockets pass verification. Unused accounting
         * columns are neutral; lsof uses the kernel inode for ownership. */
        p = append_text(p, " 01 00000000:00000000 00:00000000 00000000 ");
        p = format_unsigned(p, s->uid);
        p = append_text(p, " 0 ");
        p = format_unsigned(p, s->inode);
        *p++ = '\n';
    }
    return (int)(p - out);
}

/* Called only after the OS has refused the real path. Fail with the same error
 * if no authorized connected pair can be proved now. Never cache a result
 * across opens or sessions. */
long steam_tcp_open(const char *guest, long flags) {
    if (!cfg.robust || !same(guest, "/proc/net/tcp") || !same(cfg.exe, "/usr/bin/lsof") ||
        (flags & ~(O_CLOEXEC | 0100000 /* O_LARGEFILE */ | 0400 /* O_NOCTTY */)))
        return -EACCES;
    char data[512];
    int length = steam_socket_rows(data, sizeof(data));
    if (length <= 0) return -EACCES;
    long fd = sys(279 /* memfd_create */, "burrow-tcp", 2 /* MFD_ALLOW_SEALING */ | !!(flags & O_CLOEXEC), 0, 0);
    if (fd < 0) return fd;
    if (sys(NR_write, fd, data, length, 0) != length ||
        sys(NR_fcntl, fd, 1033 /* F_ADD_SEALS */, 15 /* SEAL|SHRINK|GROW|WRITE */, 0) < 0 ||
        sys(NR_lseek, fd, 0, 0, 0) < 0) {
        sys(NR_close, fd, 0, 0, 0);
        return -EACCES;
    }
    return fd;
}
