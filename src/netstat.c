/*
 * /proc/net, made up: Android's SELinux policy refuses an app every file of it
 * (/proc/net/tcp, /dev, /route, /if_inet6, /arp, /unix ... are EACCES at any
 * uid), so ss, netstat, ifconfig, lsof -i and every socket monitor saw nothing
 * at all, and /proc/net/dev's counters were missing.
 *
 * What is still allowed: RTM_GETADDR and RTM_GETROUTE dumps for the addresses
 * and routes, the interface ioctls for flags and MTUs, and a table of the
 * sockets the guest itself bound and connected - Burrow is in every one of its
 * processes, so bind(), connect() and accept() record the endpoint (netstat_add)
 * and a reader checks each recording against /proc/<pid>/fd, which drops the
 * entry of a closed socket or a reused number.
 *
 * The counters (bytes, packets, errors) are not readable from an app on Android
 * (SIOCETHTOOL and /sys/class/net are refused too): they are zero, and
 * linux/check/network-check.sh reports them as a NOTE, not a PASS.
 */

#include "burrow.h"

#define NR_bind 200
#define NR_kill 129
#define NR_setsockopt 208
#define NR_memfd_create 279
#define NR_pwrite64 68
#define NR_ftruncate 46
#define NR_readlinkat 78
#define MFD_CLOEXEC 1
#define AF_NETLINK 16
#define AF_INET 2
#define AF_INET6 10
#define SOCK_RAW 3
#define SOCK_DGRAM 2
#define SOL_SOCKET 1
#define SO_RCVTIMEO 20
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_APPEND 02000

#define NLMSG_ERROR 2
#define NLMSG_DONE 3
#define NLM_F_MULTI 0x2
#define NLM_F_REQUEST 1
#define NLM_F_DUMP 0x300
#define RTM_NEWADDR 20
#define RTM_NEWROUTE 24
#define RTM_GETADDR 22
#define RTM_GETROUTE 26
#define IFA_ADDRESS 1
#define IFA_LABEL 3
#define RTA_DST 1
#define RTA_OIF 4
#define RTA_GATEWAY 5
#define RTA_PRIORITY 6
#define BUFFER 16384
#define MAX_LINKS 32

struct nlmsghdr {
    uint32_t len;
    uint16_t type, flags;
    uint32_t seq, pid;
};

struct ifaddrmsg {
    uint8_t family, prefix_length, flags, scope;
    uint32_t index;
};

struct rtmsg {
    uint8_t family, dst_len, src_len, tos, table, protocol, scope, type;
    uint32_t flags;
};

struct rtattr {
    uint16_t len, type;
};

static const char kernel[12] = {AF_NETLINK, 0}; /* sockaddr_nl of the kernel */

static uint32_t align4(uint32_t n) { return (n + 3) & ~3u; }

/* -- The sockets the guest bound and connected ----------------------------------------- */

/* A row of the table all the guest's processes share: a file in the rootfs'
 * /run, appended to by bind(), connect() and accept() and read by a dump. One
 * line per endpoint: "pid fd family local_hex port remote_hex port state inode",
 * the addresses in network order (put_bytes) and in /proc/net's when written. */
struct row {
    int pid, fd, family, state;
    uint32_t lport, rport;
    uint64_t inode;
    uint8_t local[16], remote[16];
};

static char table_path[PATH_MAX];

/* The table's file: the first of these in the rootfs that can be written - /run for a session, /tmp (cleared at
 * each start) or the home as the last resort. Empty until asked; "!" when none of them can be. */
static const char* table(void) {
    if (table_path[0] == '!') return 0;
    if (table_path[0]) return table_path;
    static const char* const candidates[] = {"/run/xdesk-sockets", "/tmp/.xdesk-sockets",
                                             "/home/xdesk/.xdesk-sockets"};
    for (unsigned i = 0; i < sizeof(candidates) / sizeof(*candidates); i++) {
        long n = cfg.root_length + length_of(candidates[i]);
        if (n + 1 >= (long) sizeof(table_path)) continue;
        memcpy(table_path, cfg.root, cfg.root_length);
        memcpy(table_path + cfg.root_length, candidates[i], length_of(candidates[i]) + 1);
        long fd = sys(NR_openat, AT_FDCWD, table_path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0) {
            /* A table that grew past 8 MB is dropped: its live rows are the last ones, and the rest are processes
             * that are gone (netstat's reader would drop them anyway). */
            struct kstat st;
            if (sys(NR_fstat, fd, &st, 0, 0) == 0 && st.size > 8 * 1024 * 1024) sys(NR_ftruncate, fd, 0, 0, 0);
            sys(NR_close, fd, 0, 0, 0);
            return table_path;
        }
        table_path[0] = 0;
    }
    table_path[0] = '!';
    table_path[1] = 0;
    return 0;
}

/* @a (@size bytes) as /proc/net writes it: IPv4 reversed, IPv6 in four reversed words. */
static char* put_address(char* at, const uint8_t* a, int size) {
    static const char digits[] = "0123456789ABCDEF";
    int words = size == 4 ? 1 : 4;
    int per = size == 4 ? 4 : 4;
    for (int word = 0; word < words; word++)
        for (int i = per - 1; i >= 0; i--) {
            uint8_t b = a[word * per + i];
            *at++ = digits[b >> 4];
            *at++ = digits[b & 15];
        }
    return at;
}

/* @a (@size bytes) as the table holds it: network order, so the same address read back is the same
 * bytes. /proc/net's own order is put_address()'s, applied when a row is written out. */
static char* put_bytes(char* at, const uint8_t* a, int size) {
    static const char digits[] = "0123456789ABCDEF";
    for (int i = 0; i < size; i++) {
        *at++ = digits[a[i] >> 4];
        *at++ = digits[a[i] & 15];
    }
    return at;
}

/* Appends one endpoint of @fd to the shared table: its local address and port,
 * and the peer's (none: a listening socket, TCP_LISTEN). Errors are ignored -
 * /proc/net is worth no failure of the call that got here. */
void netstat_add(long fd, const void* remote, uint32_t rport) {
    const char* path = table();
    if (path == 0) return;
    uint8_t local[32], peer[16];
    memset(local, 0, sizeof(local));
    memset(peer, 0, sizeof(peer));
    uint32_t n = sizeof(local);
    if (sys6(NR_getsockname, fd, (long) local, (long) &n, 0, 0, 0) < 0) return;
    uint16_t family = *(const uint16_t*) local;
    if (family != AF_INET && family != AF_INET6) return;
    if (n < (family == AF_INET ? 16u : 28u)) return;
    /* A datagram socket that connects (the resolver, every DNS query) is not an endpoint anyone lists, and a file
     * write per query is not free: only a stream connection and any bound socket are recorded. */
    if (remote != 0) {
        int type = 0;
        uint32_t t = sizeof(type);
        if (sys6(NR_getsockopt, fd, SOL_SOCKET, 3 /* SO_TYPE */, (long) &type, (long) &t, 0) == 0 && type == SOCK_DGRAM)
            return;
    }
    int size = family == AF_INET ? 4 : 16;
    const uint8_t* address = local + (family == AF_INET ? 4 : 8);
    if (remote != 0) memcpy(peer, remote, size);
    uint32_t lport = (uint32_t) ((local[2] << 8) | local[3]);
    char text[192];
    char* at = text;
    at = format_unsigned(at, (unsigned long) sys(NR_getpid, 0, 0, 0, 0));
    *at++ = ' ';
    at = format_unsigned(at, (unsigned long) fd);
    *at++ = ' ';
    at = format_unsigned(at, (unsigned long) family);
    *at++ = ' ';
    at = put_bytes(at, address, size);
    *at++ = ' ';
    at = format_unsigned(at, (unsigned long) lport);
    *at++ = ' ';
    at = put_bytes(at, peer, size);
    *at++ = ' ';
    at = format_unsigned(at, (unsigned long) rport);
    *at++ = ' ';
    /* TCP_LISTEN for a socket with no peer, TCP_ESTABLISHED for a connection; a connect() that is
     * still in progress is recorded too (trap.c), as the connection it is starting. */
    at = format_unsigned(at, rport == 0 ? 0x0A : 0x01);
    *at++ = ' ';
    /* The socket's inode, as the kernel's /proc/net lists it: what ss matches to a process. */
    char link[32] = "/proc/self/fd/";
    format_unsigned(link + 14, (unsigned long) fd);
    char target[64];
    long in = sys6(NR_readlinkat, AT_FDCWD, (long) link, (long) target, (long) sizeof(target) - 1, 0, 0);
    unsigned long inode = 0;
    if (in > 0) {
        target[in] = 0;
        const char* p = target;
        while (*p && (*p < '0' || *p > '9')) p++;
        inode = parse_unsigned(&p);
    }
    at = format_unsigned(at, inode);
    *at++ = '\n';
    long out = sys(NR_openat, AT_FDCWD, path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (out < 0) return;
    sys(NR_write, out, text, at - text, 0);
    sys(NR_close, out, 0, 0, 0);
}

/* Empties the table (a new session's): kept for the launcher, which does not need it - a row of a process that is
 * gone is dropped when the file is read (row_lives()). */
void netstat_reset(void) {
    const char* path = table();
    if (path == 0) return;
    long fd = sys(NR_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    sys(NR_ftruncate, fd, 0, 0, 0);
    sys(NR_close, fd, 0, 0, 0);
}

/* -- Reading the table ---------------------------------------------------------------- */

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int read_address(const char** s, uint8_t* out, int size) {
    for (int i = 0; i < size; i++) {
        int hi = hex_value((*s)[0]), lo = hex_value((*s)[1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t) (hi << 4 | lo);
        *s += 2;
    }
    return 1;
}

static uint64_t inode_of(const char* path) {
    char target[64];
    long in = sys6(NR_readlinkat, AT_FDCWD, (long) path, (long) target, (long) sizeof(target) - 1, 0, 0);
    if (in <= 0) return 0;
    target[in] = 0;
    if (*target != 's') return 0; /* not "socket:[...]" */
    const char* p = target;
    while (*p && (*p < '0' || *p > '9')) p++;
    return (uint64_t) parse_unsigned(&p);
}

/* Whether @r is still that socket: its process alive and the descriptor still
 * the one recorded, so a closed socket or a reused number drops out. */
static int row_lives(const struct row* r) {
    if (r->pid <= 0 || sys(NR_kill, r->pid, 0, 0, 0) < 0) return 0;
    char path[48] = "/proc/";
    char* at = format_unsigned(path + 6, (unsigned long) r->pid);
    memcpy(at, "/fd/", 5);
    at = format_unsigned(at + 4, (unsigned long) r->fd);
    (void) at;
    return inode_of(path) == r->inode;
}

/* Reads the table and calls @fn for each row that is still a socket. */
typedef void (*row_fn)(void* context, const struct row* r);

static int each_row(row_fn fn, void* context) {
    const char* path = table();
    if (path == 0) return 0;
    long fd = sys(NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    char buf[4096];
    long n, used = 0, start = 0, count = 0;
    while ((n = sys(NR_read, fd, buf + used, sizeof(buf) - used - 1, 0)) > 0) {
        long end = used + n;
        buf[end] = 0;
        for (long i = 0; i < end; i++) {
            if (buf[i] != '\n') continue;
            buf[i] = 0;
            const char* p = buf + start;
            struct row r;
            memset(&r, 0, sizeof(r));
            r.pid = (int) parse_unsigned(&p);
            while (*p == ' ') p++;
            r.fd = (int) parse_unsigned(&p);
            while (*p == ' ') p++;
            r.family = (int) parse_unsigned(&p);
            while (*p == ' ') p++;
            int size = r.family == AF_INET ? 4 : 16;
            int ok = read_address(&p, r.local, size);
            while (ok && *p == ' ') p++;
            r.lport = (uint32_t) parse_unsigned(&p);
            while (*p == ' ') p++;
            ok = ok && read_address(&p, r.remote, size);
            while (ok && *p == ' ') p++;
            r.rport = (uint32_t) parse_unsigned(&p);
            while (*p == ' ') p++;
            r.state = (int) parse_unsigned(&p);
            while (*p == ' ') p++;
            r.inode = (uint64_t) parse_unsigned(&p);
            if (ok && r.inode != 0 && row_lives(&r)) {
                count++;
                fn(context, &r);
            }
            start = i + 1;
        }
        used = end - start;
        if (used > 0) memmove(buf, buf + start, used);
        start = 0;
    }
    sys(NR_close, fd, 0, 0, 0);
    return (int) count;
}

/* -- The kernel's dumps ---------------------------------------------------------------- */

/* A request to the kernel; its answers in @out, as many as fit. 0 if none. */
static long dump(uint16_t type, uint8_t family, char* out, long size) {
    long s = sys(NR_socket, AF_NETLINK, SOCK_RAW | O_CLOEXEC, 0, 0);
    if (s < 0) return 0;
    struct {
        long seconds, microseconds;
    } wait = {1, 0};
    sys6(NR_setsockopt, s, SOL_SOCKET, SO_RCVTIMEO, (long) &wait, sizeof(wait), 0);
    struct {
        struct nlmsghdr h;
        uint8_t family, pad[7];
    } req = {{sizeof(req), type, NLM_F_REQUEST | NLM_F_DUMP, 1, 0}, family, {0}};
    long used = 0;
    if (sys6(NR_sendto, s, (long) &req, sizeof(req), 0, (long) kernel, sizeof(kernel)) < 0) goto out;
    while (used < size) {
        long n = sys6(NR_recvfrom, s, (long) out + used, size - used, 0, 0, 0);
        if (n <= 0) break;
        long at = 0;
        int done = 0;
        while (at + (long) sizeof(struct nlmsghdr) <= n) {
            const struct nlmsghdr* h = (const struct nlmsghdr*) (out + used + at);
            if (h->len < sizeof(*h) || (long) h->len > n - at) break;
            if (h->type == NLMSG_DONE || h->type == NLMSG_ERROR) done = 1;
            at += align4(h->len);
        }
        used += n;
        if (done) break;
    }
out:
    sys(NR_close, s, 0, 0, 0);
    return used;
}

/* -- The files ------------------------------------------------------------------------- */

struct text {
    char* at;
    char* end;
};

static void put(struct text* t, const char* s) {
    while (*s && t->at < t->end) *t->at++ = *s++;
}

static void number(struct text* t, unsigned long v) {
    char digits[24];
    format_unsigned(digits, v);
    put(t, digits);
}

static void hex(struct text* t, unsigned long v, int width) {
    static const char digits[] = "0123456789ABCDEF";
    char buf[17];
    for (int i = width - 1; i >= 0; i--) {
        buf[i] = digits[v & 15];
        v >>= 4;
    }
    buf[width] = 0;
    put(t, buf);
}

enum {
    NET_DEV,
    NET_ROUTE,
    NET_IPV6_ROUTE,
    NET_IF_INET6,
    NET_ARP,
    NET_TCP,
    NET_TCP6,
    NET_UDP,
    NET_UDP6,
    NET_UNIX,
    NET_SOCKSTAT,
    NET_SNMP,
    NET_NETSTAT,
    NET_COUNT,
};

static const char* const files[NET_COUNT] = {
    "/proc/net/dev",  "/proc/net/route", "/proc/net/ipv6_route", "/proc/net/if_inet6",
    "/proc/net/arp",  "/proc/net/tcp",   "/proc/net/tcp6",       "/proc/net/udp",
    "/proc/net/udp6", "/proc/net/unix",  "/proc/net/sockstat",   "/proc/net/snmp",
    "/proc/net/netstat",
};

int netstat_file(const char* host) {
    if (!starts_with(host, "/proc/net/")) return -1;
    for (int i = 0; i < NET_COUNT; i++)
        if (same(host, files[i])) return i;
    return -1;
}

static void tcp_header(struct text* t) {
    put(t, "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
}

/* One row of /proc/net/tcp{,6}; @udp lists the listening sockets too. */
static void tcp_row(struct text* t, int slot, const struct row* r) {
    put(t, "   ");
    number(t, (unsigned long) slot);
    put(t, ": ");
    t->at = put_address(t->at, r->local, r->family == AF_INET ? 4 : 16);
    put(t, ":");
    hex(t, r->lport, 4);
    put(t, " ");
    t->at = put_address(t->at, r->remote, r->family == AF_INET ? 4 : 16);
    put(t, ":");
    hex(t, r->rport, 4);
    put(t, " ");
    hex(t, (unsigned long) r->state, 2);
    put(t, " 00000000:00000000 00:00000000 00000000 ");
    number(t, cfg.real_uid);
    put(t, " 0 ");
    number(t, (unsigned long) r->inode);
    put(t, " 1 0000000000000000 100 0 0 10 0\n");
}

struct tcp_list {
    struct text* t;
    int family, slot;
};

static void tcp_row_of(void* context, const struct row* r) {
    struct tcp_list* l = context;
    if (r->family != l->family) return;
    tcp_row(l->t, l->slot++, r);
}

/* tcp, tcp6, udp, udp6: every endpoint of the family, the state in the row (0A a listener, 01 a connection) as the
 * kernel lists them. */
static void fill_tcp(struct text* t, int family) {
    tcp_header(t);
    struct tcp_list list = {t, family, 0};
    each_row(tcp_row_of, &list);
}

/* The interfaces, from the kernel's own address dump: its index->name labels
 * where it has them (an IPv4 address's), the name the peer's ioctl gives
 * otherwise (refused on Android: "if<N>"). */
static int interfaces(int32_t* index, char names[][16], int max) {
    char buf[4096];
    long n = dump(RTM_GETADDR, 0, buf, sizeof(buf));
    int count = 0;
    for (long at = 0; at + (long) sizeof(struct nlmsghdr) <= n;) {
        const struct nlmsghdr* h = (const struct nlmsghdr*) (buf + at);
        if (h->len < sizeof(*h) || (long) h->len > n - at) break;
        at += align4(h->len);
        if (h->type != RTM_NEWADDR || h->len < sizeof(*h) + sizeof(struct ifaddrmsg)) continue;
        const struct ifaddrmsg* ifa = (const struct ifaddrmsg*) (h + 1);
        int i = 0;
        while (i < count && index[i] != (int32_t) ifa->index) i++;
        if (i == count) {
            if (count == max) continue;
            index[count] = (int32_t) ifa->index;
            names[count][0] = 0;
            count++;
        }
        uint32_t a = sizeof(*h) + sizeof(*ifa);
        while (a + 4 <= h->len) {
            const struct rtattr* rta = (const struct rtattr*) ((const char*) h + a);
            if (rta->len < 4 || a + rta->len > h->len) break;
            if (rta->type == IFA_LABEL && names[i][0] == 0 && rta->len > 4) {
                long length = rta->len - 4;
                if (length > 15) length = 15;
                memcpy(names[i], (const char*) rta + 4, length);
                names[i][length] = 0;
            }
            a += align4(rta->len);
        }
    }
    for (int i = 0; i < count; i++)
        if (names[i][0] == 0) {
            char fallback[16] = "if";
            format_unsigned(fallback + 2, (unsigned long) index[i]);
            memcpy(names[i], fallback, sizeof(names[i]));
        }
    return count;
}

static int32_t link_index[MAX_LINKS];
static char link_name[MAX_LINKS][16];

static const char* name_of(int32_t index) {
    for (int i = 0; i < MAX_LINKS; i++)
        if (link_index[i] == index && link_name[i][0]) return link_name[i];
    return "?";
}

static void load_links(void) {
    static int loaded;
    if (loaded) return;
    loaded = 1;
    memset(link_index, 0, sizeof(link_index));
    memset(link_name, 0, sizeof(link_name));
    interfaces(link_index, link_name, MAX_LINKS);
}

static void fill_dev(struct text* t) {
    load_links();
    put(t, "Inter-|   Receive                                                |  Transmit\n"
           " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
    for (int i = 0; i < MAX_LINKS; i++) {
        if (link_name[i][0] == 0) continue;
        /* The counters are Android's to know and not an app's (SIOCETHTOOL and
         * /sys/class/net are refused): zero, and the check says so. */
        put(t, link_name[i]);
        put(t, ": 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");
    }
}

/* /proc/net/route and /proc/net/ipv6_route, from the kernel's route dump. */
static void fill_route(struct text* t, int family) {
    load_links();
    if (family == AF_INET)
        put(t, "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
    char buf[4096];
    long n = dump(RTM_GETROUTE, family == AF_INET ? AF_INET : AF_INET6, buf, sizeof(buf));
    for (long at = 0; at + (long) sizeof(struct nlmsghdr) <= n;) {
        const struct nlmsghdr* h = (const struct nlmsghdr*) (buf + at);
        if (h->len < sizeof(*h) || (long) h->len > n - at) break;
        at += align4(h->len);
        if (h->type != RTM_NEWROUTE || h->len < sizeof(*h) + sizeof(struct rtmsg)) continue;
        const struct rtmsg* r = (const struct rtmsg*) (h + 1);
        if (r->family != family) continue;
        const uint8_t *dst = 0, *gateway = 0;
        uint32_t index = 0, metric = 0;
        for (uint32_t a = sizeof(*h) + sizeof(*r); a + 4 <= h->len;) {
            const struct rtattr* rta = (const struct rtattr*) ((const char*) h + a);
            if (rta->len < 4 || a + rta->len > h->len) break;
            const void* value = (const char*) rta + 4;
            if (rta->type == RTA_DST) dst = value;
            else if (rta->type == RTA_GATEWAY) gateway = value;
            else if (rta->type == RTA_OIF && rta->len >= 8) index = *(const uint32_t*) value;
            else if (rta->type == RTA_PRIORITY && rta->len >= 8) metric = *(const uint32_t*) value;
            a += align4(rta->len);
        }
        if (family == AF_INET) {
            static const uint8_t zero[4] = {0};
            put(t, name_of((int32_t) index));
            put(t, "\t");
            t->at = put_address(t->at, dst ? dst : zero, 4);
            put(t, "\t");
            t->at = put_address(t->at, gateway ? gateway : zero, 4);
            put(t, gateway ? "\t0003\t0\t0\t" : "\t0001\t0\t0\t");
            number(t, metric);
            put(t, "\t");
            uint32_t mask = r->dst_len == 0 ? 0 : ~0u << (32 - r->dst_len);
            uint8_t mask_bytes[4] = {(uint8_t) (mask >> 24), (uint8_t) (mask >> 16), (uint8_t) (mask >> 8),
                                     (uint8_t) mask};
            t->at = put_address(t->at, mask_bytes, 4);
            put(t, "\t0\t0\t0\n");
        } else {
            static const uint8_t zero[16] = {0};
            t->at = put_address(t->at, dst ? dst : zero, 16);
            put(t, " ");
            hex(t, r->dst_len, 2);
            put(t, " ");
            t->at = put_address(t->at, zero, 16);
            put(t, " 00 ");
            t->at = put_address(t->at, gateway ? gateway : zero, 16);
            put(t, " ");
            hex(t, metric, 8);
            put(t, " 00000001 00000000 ");
            hex(t, r->dst_len == 0 && gateway ? 0x00000003 : 0x00000001, 8);
            put(t, " ");
            put(t, name_of((int32_t) index));
            put(t, "\n");
        }
    }
}

/* /proc/net/if_inet6: the global and link-local addresses, from the same dump. */
static void fill_if_inet6(struct text* t) {
    char buf[4096];
    long n = dump(RTM_GETADDR, AF_INET6, buf, sizeof(buf));
    for (long at = 0; at + (long) sizeof(struct nlmsghdr) <= n;) {
        const struct nlmsghdr* h = (const struct nlmsghdr*) (buf + at);
        if (h->len < sizeof(*h) || (long) h->len > n - at) break;
        at += align4(h->len);
        if (h->type != RTM_NEWADDR || h->len < sizeof(*h) + sizeof(struct ifaddrmsg)) continue;
        const struct ifaddrmsg* ifa = (const struct ifaddrmsg*) (h + 1);
        if (ifa->family != AF_INET6) continue;
        const uint8_t* address = 0;
        for (uint32_t a = sizeof(*h) + sizeof(*ifa); a + 4 <= h->len;) {
            const struct rtattr* rta = (const struct rtattr*) ((const char*) h + a);
            if (rta->len < 4 || a + rta->len > h->len) break;
            if (rta->type == IFA_ADDRESS && rta->len >= 20) address = (const uint8_t*) rta + 4;
            a += align4(rta->len);
        }
        if (address == 0) continue;
        t->at = put_address(t->at, address, 16);
        put(t, " ");
        hex(t, ifa->index, 2);
        put(t, " ");
        hex(t, ifa->prefix_length, 2);
        put(t, " ");
        hex(t, ifa->scope, 2);
        put(t, " ");
        hex(t, ifa->flags, 2);
        put(t, "     ");
        put(t, name_of((int32_t) ifa->index));
        put(t, "\n");
    }
}

static void fill(int which, struct text* t) {
    switch (which) {
    case NET_TCP: fill_tcp(t, AF_INET); break;
    case NET_TCP6: fill_tcp(t, AF_INET6); break;
    case NET_UDP: fill_tcp(t, AF_INET); break;
    case NET_UDP6: fill_tcp(t, AF_INET6); break;
    case NET_DEV: fill_dev(t); break;
    case NET_ROUTE: fill_route(t, AF_INET); break;
    case NET_IPV6_ROUTE: fill_route(t, AF_INET6); break;
    case NET_IF_INET6: fill_if_inet6(t); break;
    case NET_ARP: put(t, "IP address       HW type     Flags       HW address            Mask     Device\n"); break;
    case NET_UNIX: put(t, "Num       RefCount Protocol Flags    Type St Inode Path\n"); break;
    case NET_SOCKSTAT: put(t, "sockets: used 0\nTCP: inuse 0 orphan 0 tw 0 alloc 0 mem 0\nUDP: inuse 0 mem 0\n"); break;
    case NET_SNMP: put(t, "Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors\nIp: 2 64 0 0 0\n"); break;
    case NET_NETSTAT: put(t, "TcpExt: SyncookiesSent SyncookiesRecv\nTcpExt: 0 0\n"); break;
    }
}

long netstat_open(int which, long flags) {
    if (which < 0 || which >= NET_COUNT) return -EACCES;
    if ((flags & 3) != O_RDONLY) return -EACCES;
    char buf[12288];
    struct text t = {buf, buf + sizeof(buf)};
    fill(which, &t);
    long fd = sys(NR_memfd_create, "burrow-net", (flags & O_CLOEXEC) ? MFD_CLOEXEC : 0, 0, 0);
    if (fd < 0) return fd;
    sys6(NR_pwrite64, fd, (long) buf, t.at - buf, 0, 0, 0);
    return fd;
}
