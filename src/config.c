/*
 * Burrow's state, carried across execve() in the BURROW environment variable:
 * fields separated by 0x1f, numbers in decimal.
 */

#include "burrow.h"

struct config cfg;

#define SEP '\x1f'

/* Android shows the app's data directory both as /data/user/0/<package> and
 * as /data/data/<package>; proot wrote the latter into link2symlink's links. */
void set_root_alias(void) {
    static const char* const pairs[][2] = {{"/data/user/0/", "/data/data/"}, {"/data/data/", "/data/user/0/"}};
    cfg.root_alias_length = 0;
    cfg.root_alias[0] = 0;
    for (unsigned i = 0; i < 2; i++) {
        if (!starts_with(cfg.root, pairs[i][0])) continue;
        long head = length_of(pairs[i][1]);
        long tail = cfg.root_length - length_of(pairs[i][0]);
        if (head + tail >= (long) sizeof(cfg.root_alias)) return;
        memcpy(cfg.root_alias, pairs[i][1], head);
        memcpy(cfg.root_alias + head, cfg.root + length_of(pairs[i][0]), tail + 1);
        cfg.root_alias_length = head + tail;
        return;
    }
}

static char* put(char* at, char* end, const char* s) {
    if (!at) return 0;
    long n = length_of(s);
    if (n + 1 >= end - at) return 0;
    memcpy(at, s, n);
    at[n] = SEP;
    return at + n + 1;
}

/* Keep the bounds checks out of line: encode_config has many numeric fields. */
static __attribute__((noinline)) char* put_number(char* at, char* end, unsigned long value) {
    if (!at) return 0;
    /* Most ids, flags and binding types are one digit. Leave room for
     * the separator and at least the final NUL, as put() does. */
    if (value < 10) {
        if (end - at < 3) return 0;
        *at++ = '0' + value;
        *at++ = SEP;
        return at;
    }
    if (end - at >= 22) { /* up to 20 decimal digits */
        at = format_unsigned(at, value);
        *at++ = SEP;
        return at;
    }
    char digits[24];
    format_unsigned(digits, value);
    return put(at, end, digits);
}

long encode_config(char* to, long size, const struct exec_state* next) {
    char* end = to + size;
    char* at = put(to, end, "14");
    at = put_number(at, end, cfg.kgsl_rdev);
    at = put(at, end, cfg.root);
    at = put(at, end, cfg.self);
    at = put_number(at, end, cfg.real_uid);
    at = put_number(at, end, cfg.real_gid);
    for (int i = 0; i < ID_COUNT; i++) at = put_number(at, end, next->ids[i]);
    for (int i = 0; i < CAP_SET_COUNT; i++) at = put_number(at, end, next->caps[i]);
    at = put_number(at, end, next->securebits);
    at = put(at, end, next->exe);
    at = put(at, end, next->host_exe);
    at = put(at, end, next->name);
    at = put_number(at, end, cfg.dns_port);
    at = put(at, end, cfg.stats);
    at = put(at, end, cfg.ipc);
    at = put(at, end, cfg.x86);
    at = put_number(at, end, cfg.shm_cap);
    at = put_number(at, end, (unsigned long) (next->exec_fd + 1));
    at = put_number(at, end, (unsigned long) (next->prog_fd + 1));
    at = put(at, end, cfg.hostname);
    at = put_number(at, end, (unsigned long) cfg.allow_app_ports);
    at = put_number(at, end, (unsigned long) cfg.group_count);
    for (int i = 0; i < cfg.group_count; i++) at = put_number(at, end, cfg.groups[i]);
    at = put_number(at, end, (unsigned long) cfg.bind_count);
    for (int i = 0; i < cfg.bind_count; i++) {
        at = put(at, end, cfg.binds[i].guest);
        at = put(at, end, cfg.binds[i].host);
        at = put_number(at, end, (unsigned long) cfg.binds[i].walked);
    }
    at = put_number(at, end, (unsigned long) cfg.keep_count);
    for (int i = 0; i < cfg.keep_count; i++) {
        at = put(at, end, cfg.keeps[i].guest);
        at = put(at, end, cfg.keeps[i].host);
        at = put_number(at, end, (unsigned long) cfg.keeps[i].walked);
    }
    at = put_number(at, end, (unsigned long)cfg.robust);
    if (cfg.robust) {
        at = put_number(at, end, cfg.robust_socket_ino);
        at = put_number(at, end, cfg.robust_gate_ino);
    }
    /* Last so a separator in the original spelling is just a byte. */
    /* A relative execveat names the directory by its descriptor, even
     * when the descriptor will be closed in the new image. */
    if (at && next->exec_dirfd != AT_FDCWD && next->execfn[0] != '/') {
        char prefix[32] = "/dev/fd/";
        char* p = format_unsigned(prefix + 8, (unsigned int) next->exec_dirfd);
        if (next->execfn[0]) *p++ = '/';
        if (p - prefix >= end - at) return -E2BIG;
        memcpy(at, prefix, p - prefix);
        at += p - prefix;
    }
    at = put(at, end, next->execfn);
    if (at == 0) return -E2BIG;
    at[-1] = 0;
    return at - 1 - to;
}

/* Copies the field at *@s into @to and moves past it. */
static int take(const char** s, char* to, long size) {
    long n = 0;
    while ((*s)[n] && (*s)[n] != SEP) n++;
    if (n >= size) return 0;
    memcpy(to, *s, n);
    to[n] = 0;
    *s += n + ((*s)[n] == SEP);
    return 1;
}

static int take_number(const char** s, unsigned long* value) {
    /* Parse in place, keeping the same field width and delimiter checks. */
    const char* start = *s;
    *value = parse_unsigned(s);
    if (*s == start || *s - start >= 24 || (**s && **s != SEP)) return 0;
    if (**s == SEP) (*s)++;
    return 1;
}

int decode_config(const char* s) {
    char version[8];
    unsigned long v;
    if (!take(&s, version, sizeof(version)) || !same(version, "14")) return 0;
    if (!take_number(&s, &v)) return 0;
    cfg.kgsl_rdev = v;
    if (!take(&s, cfg.root, sizeof(cfg.root)) || !take(&s, cfg.self, sizeof(cfg.self))) return 0;
    if (!take_number(&s, &v)) return 0;
    cfg.real_uid = (uint32_t) v;
    if (!take_number(&s, &v)) return 0;
    cfg.real_gid = (uint32_t) v;
    for (int i = 0; i < ID_COUNT; i++) {
        if (!take_number(&s, &v)) return 0;
        cfg.ids[i] = (uint32_t) v;
    }
    for (int i = 0; i < CAP_SET_COUNT; i++) {
        if (!take_number(&s, &v)) return 0;
        cfg.caps[i] = v;
    }
    if (!take_number(&s, &v)) return 0;
    cfg.securebits = (uint32_t) v;
    if (!take(&s, cfg.exe, sizeof(cfg.exe)) || !take(&s, cfg.host_exe, sizeof(cfg.host_exe)) ||
        !take(&s, cfg.name, sizeof(cfg.name)))
        return 0;
    if (!take_number(&s, &v) || v > 65535) return 0;
    cfg.dns_port = (uint16_t) v;
    if (!take(&s, cfg.stats, sizeof(cfg.stats)) || !take(&s, cfg.ipc, sizeof(cfg.ipc)) ||
        !take(&s, cfg.x86, sizeof(cfg.x86)) || !take_number(&s, &v))
        return 0;
    cfg.shm_cap = v;
    if (!take_number(&s, &v)) return 0;
    cfg.exec_fd = (long) v - 1;
    if (!take_number(&s, &v)) return 0;
    cfg.prog_fd = (long) v - 1;
    if (!take(&s, cfg.hostname, sizeof(cfg.hostname))) return 0;
    if (!take_number(&s, &v)) return 0;
    cfg.allow_app_ports = (int) v;
    if (!take_number(&s, &v) || v > MAX_GROUPS) return 0;
    cfg.group_count = (int) v;
    for (int i = 0; i < cfg.group_count; i++) {
        if (!take_number(&s, &v)) return 0;
        cfg.groups[i] = (uint32_t) v;
    }
    if (!take_number(&s, &v) || v > MAX_BINDS) return 0;
    cfg.bind_count = (int) v;
    for (int i = 0; i < cfg.bind_count; i++) {
        struct bind* b = &cfg.binds[i];
        if (!take(&s, b->guest, sizeof(b->guest)) || !take(&s, b->host, sizeof(b->host)) || !take_number(&s, &v))
            return 0;
        b->walked = v != 0;
        b->guest_length = length_of(b->guest);
        b->host_length = length_of(b->host);
    }
    if (!take_number(&s, &v) || v > MAX_KEEPS) return 0;
    cfg.keep_count = (int) v;
    for (int i = 0; i < cfg.keep_count; i++) {
        struct bind* b = &cfg.keeps[i];
        if (!take(&s, b->guest, sizeof(b->guest)) || !take(&s, b->host, sizeof(b->host)) || !take_number(&s, &v))
            return 0;
        b->walked = v != 0;
        b->guest_length = length_of(b->guest);
        b->host_length = length_of(b->host);
    }
    if (!take_number(&s, &v) || v > 1) return 0;
    cfg.robust = (int) v;
    if (cfg.robust) {
        if (!take_number(&s, &v)) return 0;
        cfg.robust_socket_ino = v;
        if (!take_number(&s, &v)) return 0;
        cfg.robust_gate_ino = v;
    }
    if (!*s || copy(cfg.execfn, sizeof(cfg.execfn), s) < 0) return 0;
    cfg.root_length = length_of(cfg.root);
    set_root_alias();
    return 1;
}
