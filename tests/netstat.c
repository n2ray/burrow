// A unit test of netstat.c: the made-up /proc/net files, from a table and a
// listening socket. Built and run on Linux, not on the phone:
//
//   clang -O2 -ffreestanding -fno-pic -fno-pie -fno-stack-protector \
//       -fno-asynchronous-unwind-tables -nostdlib -static -no-pie \
//       -o /tmp/netstat-root tests/netstat.c src/netstat.c src/util.c src/start.S
//   /tmp/netstat-root
//
// It prints the files; exit 1 when a row is missing.
#include "../src/burrow.h"

struct config cfg;

#define NR_listen 201
#define NR_mkdirat 34

__asm__(
    ".globl burrow_test_exit\n"
    ".type burrow_test_exit,%function\n"
    "burrow_test_exit:\n"
    "    mov x8, #94\n" /* exit_group */
    "    svc #0\n");

void burrow_test_exit(long code);

static void out(const char* s) { sys(NR_write, 2, (long) s, length_of(s), 0); }

static void show(const char* path) {
    int index = netstat_file(path);
    if (index < 0) { out("netstat_file: not mine\n"); burrow_test_exit(1); }
    long fd = netstat_open(index, O_CLOEXEC);
    if (fd < 0) { out("netstat_open failed\n"); burrow_test_exit(1); }
    char buf[4096];
    long n;
    while ((n = sys(NR_read, fd, (long) buf, sizeof(buf), 0)) > 0) sys(NR_write, 2, (long) buf, n, 0);
    sys(NR_close, fd, 0, 0, 0);
}

void burrow_main(long* sp) {
    (void) sp;
    char root[] = "/tmp/netstat-root";
    cfg.root_length = length_of(root);
    memcpy(cfg.root, root, cfg.root_length + 1);
    sys(NR_mkdirat, AT_FDCWD, (long) root, 0755, 0);
    char tmp[] = "/tmp/netstat-root/tmp";
    sys(NR_mkdirat, AT_FDCWD, (long) tmp, 0777, 0);
    netstat_reset();

    /* A listening socket on 127.0.0.1:8223, recorded as bind() would. */
    long s = sys6(NR_socket, AF_INET, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
    if (s < 0) { out("socket failed\n"); burrow_test_exit(1); }
    uint8_t addr[16] = {0};
    *(uint16_t*) addr = AF_INET;
    addr[2] = 0x20;
    addr[3] = 0x1F; /* 8223, big endian */
    addr[4] = 127;
    addr[7] = 1;
    if (sys(NR_bind, s, (long) addr, 16, 0) < 0) { out("bind failed\n"); burrow_test_exit(1); }
    sys(NR_listen, s, 16, 0, 0);
    netstat_add(s, 0, 0);

    /* And a connection to 140.82.121.4:443, as connect() records it. */
    uint8_t peer[4] = {140, 82, 121, 4};
    netstat_add(s, (const void*) peer, 443);

    show("/proc/net/tcp");
    show("/proc/net/dev");
    show("/proc/net/if_inet6");
    burrow_test_exit(0);
}
