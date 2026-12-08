#include "../src/burrow.h"
#include <assert.h>
#include <stdio.h>

static long query_result, host_result;
static int query_calls, host_calls;
static uint64_t expected[5];

static long kernel(long nr, long a, long b, long c, long d, long e, long f) {
    (void) f;
    if (nr == NR_getpid) return 42;
    if (nr == NR_fcntl) {
        assert(a == 7 && b == 1027 && c == 8);
        query_calls++;
        return query_result;
    }
    assert(nr == NR_kcmp);
    assert((uint64_t) a == expected[0] && (uint64_t) b == expected[1] && (uint64_t) c == expected[2]);
    assert((uint64_t) d == expected[3] && (uint64_t) e == expected[4]);
    host_calls++;
    return host_result;
}

#undef sys
#define sys(n, a, b, c, d) kernel(n, (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)
#define sys6 kernel
#include "../src/kcmp.c"

int main(void) {
    uint64_t args[] = {42, 42, 0, 7, 8};
    for (int i = 0; i < 5; i++) expected[i] = args[i];
    query_result = 1;
    assert(do_kcmp(args) == 0 && query_calls == 1 && host_calls == 0);
    query_result = 0;
    assert(do_kcmp(args) > 0 && query_calls == 2 && host_calls == 0);
    query_result = -EBADF;
    assert(do_kcmp(args) == -EBADF && host_calls == 0);
    long unsupported[] = {-EINVAL, -ENOSYS, -EPERM, -EACCES};
    for (unsigned i = 0; i < sizeof unsupported / sizeof *unsupported; i++) {
        query_result = unsupported[i];
        host_result = -EPERM;
        assert(do_kcmp(args) == -EPERM);
        host_result = 0;
        assert(do_kcmp(args) == 0);
        host_result = 3;
        assert(do_kcmp(args) == 3);
    }
    int before = query_calls;
    args[1] = expected[1] = 43;
    host_result = -ENOSYS;
    assert(do_kcmp(args) == -ENOSYS && query_calls == before);
    args[1] = expected[1] = 42;
    args[2] = expected[2] = 1;
    assert(do_kcmp(args) == -ENOSYS && query_calls == before);
    args[2] = 0;
    args[3] = 0x100000007ull;
    assert(do_kcmp(args) == -EBADF && query_calls == before);
    args[3] = 7;
    args[4] = 0x100000008ull;
    assert(do_kcmp(args) == -EBADF && query_calls == before);
    puts("ok   kcmp kernel results, fallback errors, cross-process dispatch and fd width");
}
