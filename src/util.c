/* What Burrow needs of a C library: it has none, being freestanding.
 *
 * A path is measured, copied and compared five to ten times before one syscall
 * answers it, so these take a word at a time where they took a byte: 2-5% of a
 * path call. Every read stays within the bytes asked for; length_of()'s word
 * reads are aligned, and an aligned word ends in the page it starts in. */

#include "burrow.h"

#define WORD unsigned long
#define WORD_BYTES ((long) sizeof(WORD))

void* memcpy(void* to, const void* from, size_t n) {
    unsigned char* t = to;
    const unsigned char* f = from;
    while (n >= 2 * WORD_BYTES) {
        WORD a = *(const WORD*) f, b = *(const WORD*) (f + WORD_BYTES);
        *(WORD*) t = a;
        *(WORD*) (t + WORD_BYTES) = b;
        f += 2 * WORD_BYTES, t += 2 * WORD_BYTES, n -= 2 * WORD_BYTES;
    }
    while (n--) *t++ = *f++;
    return to;
}

void* memmove(void* to, const void* from, size_t n) {
    unsigned char* t = to;
    const unsigned char* f = from;
    if (t < f) {
        while (n >= 2 * WORD_BYTES) {
            WORD a = *(const WORD*) f, b = *(const WORD*) (f + WORD_BYTES);
            *(WORD*) t = a;
            *(WORD*) (t + WORD_BYTES) = b;
            f += 2 * WORD_BYTES, t += 2 * WORD_BYTES, n -= 2 * WORD_BYTES;
        }
        while (n--) *t++ = *f++;
    } else {
        while (n >= 2 * WORD_BYTES) {
            WORD a = *(const WORD*) (f + n - 2 * WORD_BYTES), b = *(const WORD*) (f + n - WORD_BYTES);
            *(WORD*) (t + n - 2 * WORD_BYTES) = a;
            *(WORD*) (t + n - WORD_BYTES) = b;
            n -= 2 * WORD_BYTES;
        }
        while (n--) t[n] = f[n];
    }
    return to;
}

void* memset(void* to, int c, size_t n) {
    unsigned char* t = to;
    WORD w = (unsigned char) c;
    w |= w << 8, w |= w << 16, w |= w << 32;
    while (n >= 2 * WORD_BYTES) {
        *(WORD*) t = w;
        *(WORD*) (t + WORD_BYTES) = w;
        t += 2 * WORD_BYTES, n -= 2 * WORD_BYTES;
    }
    while (n--) *t++ = (unsigned char) c;
    return to;
}

int memcmp(const void* a, const void* b, size_t n) {
    const unsigned char* x = a;
    const unsigned char* y = b;
    while (n >= WORD_BYTES) {
        if (*(const WORD*) x != *(const WORD*) y) break;
        x += WORD_BYTES, y += WORD_BYTES, n -= WORD_BYTES;
    }
    for (size_t i = 0; i < n; i++)
        if (x[i] != y[i]) return x[i] - y[i];
    return 0;
}

/* The bytes before the first zero, a word at a time: (((v - 0x0101..) & ~v & 0x8080..) marks every zero byte. */
long length_of(const char* s) {
    const char* p = s;
    while ((unsigned long) p & (WORD_BYTES - 1)) { /* to a word boundary, so that no word read ends past a page */
        if (!*p) return p - s;
        p++;
    }
    for (;;) {
        WORD v = *(const WORD*) p;
        WORD zero = (v - 0x0101010101010101ul) & ~v & 0x8080808080808080ul;
        if (zero != 0) return p + (__builtin_ctzll(zero) >> 3) - s;
        p += WORD_BYTES;
    }
}

int same(const char* a, const char* b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

int starts_with(const char* s, const char* prefix) {
    while (*prefix)
        if (*s++ != *prefix++) return 0;
    return 1;
}

long copy(char* to, long size, const char* from) {
    long n = length_of(from);
    if (n >= size) return -ENAMETOOLONG;
    memcpy(to, from, n + 1);
    return n;
}

char* format_unsigned(char* to, unsigned long value) {
    char digits[24];
    int n = 0;
    do digits[n++] = (char) ('0' + value % 10);
    while ((value /= 10) != 0);
    while (n > 0) *to++ = digits[--n];
    *to = 0;
    return to;
}

unsigned long parse_unsigned(const char** s) {
    unsigned long value = 0;
    while (**s >= '0' && **s <= '9') value = value * 10 + (unsigned long) (*(*s)++ - '0');
    return value;
}

void say(const char* a, const char* b, const char* c) {
    const char* parts[] = {"burrow: ", a, b, c, "\n"};
    for (unsigned i = 0; i < sizeof(parts) / sizeof(*parts); i++)
        if (parts[i]) sys(NR_write, 2, parts[i], length_of(parts[i]), 0);
}

void die(const char* a, const char* b) {
    say(a, b, 0);
    sys(NR_exit_group, 127, 0, 0, 0);
    __builtin_unreachable();
}

/* What /proc/self/fd/@fd links to, terminated: a host path, "pipe:[...]", "/memfd:..."... */
long fd_path(long fd, char* out, long size) {
    char link[32] = "/proc/self/fd/";
    format_unsigned(link + 14, (unsigned long) fd);
    long n = sys(NR_readlinkat, AT_FDCWD, link, out, size - 1);
    if (n >= 0) out[n] = 0;
    return n;
}

/* Some fields of one /proc stat file: the supervisor's, a chroot record's, the CPU times'. */
int stat_fields(const char* path, int count, const int* fields, unsigned long* values) {
    char buf[1024];
    long fd = sys(NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    long n = sys(NR_read, fd, buf, sizeof(buf) - 1, 0);
    sys(NR_close, fd, 0, 0, 0);
    if (n <= 0) return 0;
    buf[n] = 0;
    /* "pid (comm) state ...": comm may hold anything, ")" included. */
    const char* p = 0;
    for (long i = 0; i < n; i++)
        if (buf[i] == ')') p = buf + i + 1;
    if (p == 0) return 0;
    int k = 0;
    for (int field = 3; k < count && *p; field++) {
        while (*p == ' ') p++;
        if (field == fields[k]) values[k++] = parse_unsigned(&p);
        while (*p && *p != ' ') p++;
    }
    return k == count;
}
