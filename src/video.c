/*
 * The phone's cameras as V4L2 capture devices: /dev/video0 and up.
 *
 * A program opens /dev/video0, asks it for its format, requests buffers, maps them and streams, and gets the
 * phone's camera. Burrow answers that open with a memfd - the buffer ring of the device, which the session's
 * camera service (linux/camera/xdesk-camera.c) fills with frames from the app - and hands the V4L2 ioctls to
 * that service over /tmp/xdesk-video.sock. No V4L2 is answered here: which cameras the phone has, their names,
 * formats, sizes, and when a frame is ready are the service's to know, since it is the program that also speaks
 * to the app. Burrow makes the device look like one: the node is in /dev's listing, stat() calls it a character
 * device of the video major (81), and an ioctl that is a V4L2 one goes to the service instead of to the kernel.
 *
 * /dev itself is the phone's own, bound in, and no app may open it for reading - so it cannot be listed: a listing
 * of it is the rootfs's own /dev, which is empty, and getdents64() adds the nodes - nor look up the vendor's own
 * video* nodes in it (SELinux refuses them with EACCES, not ENOENT: see trap.c's do_stat()). The guest's /dev
 * answers alike to open(), stat(), access() and readdir().
 *
 * A descriptor says which device it is by its memfd's name, "xdesk-video-<node>": that survives dup(), fork()
 * and exec() without a table here to keep in step. mmap() and poll() ask nothing of ours - a memfd maps and is
 * always readable, and VIDIOC_DQBUF is where a program waits for a frame, as it would with a camera.
 */
#include "burrow.h"

#define SERVICE "/tmp/xdesk-video.sock"
#define NAME "xdesk-video-" /* a device descriptor's memfd, then the node's number */
#define MAX_CAMERAS 32      /* more than a phone has: the service refuses the rest */
#define MAX_IOCTL 256       /* the largest V4L2 argument, struct v4l2_format (208) */
#define SOCK_STREAM 1
#define SOCK_CLOEXEC 02000000
#define F_SETFD 2
#define FD_CLOEXEC 1
#define DT_CHR 2

enum { OPEN = 1, IOCTL = 2, COUNT = 3 };

struct request {
    uint32_t command, node, code, length;
};

struct reply {
    int32_t result;
    uint32_t length;
};

/* The three of a Unix message Burrow can ask for: an open's descriptor. */
struct iovec {
    void* base;
    size_t length;
};

struct msghdr {
    void* name;
    uint32_t name_length;
    struct iovec* iov;
    size_t iov_length;
    void* control;
    size_t control_length;
    int flags;
};

struct cmsghdr {
    size_t length;
    int level, type;
};

#define CMSG_ALIGN(n) (((n) + 7) & ~7l)
#define CMSG_SPACE(n) (CMSG_ALIGN(sizeof(struct cmsghdr)) + CMSG_ALIGN(n))
#define CMSG_DATA(h) ((char*) (h) + CMSG_ALIGN(sizeof(struct cmsghdr)))

struct dirent64 {
    uint64_t ino, offset;
    uint16_t length;
    uint8_t type;
    char name[];
};

/* The node number of the guest path @guest, or -1 if it is no camera's. */
int video_node(const char* guest) {
    if (!starts_with(guest, "/dev/video")) return -1;
    const char* p = guest + length_of("/dev/video");
    if (*p < '0' || *p > '9') return -1;
    unsigned long n = parse_unsigned(&p);
    return *p || n >= MAX_CAMERAS ? -1 : (int) n;
}

/* Whether @guest names the guest's /dev itself, however it is spelled: "/dev", "/dev/", "/dev/." (a directory is
 * opened and listed by any of them, and bash's globbing hands a pattern's directory over with its slash). */
int video_dev(const char* guest) {
    long n = length_of(guest);
    while (n > 1 && (guest[n - 1] == '/' || (guest[n - 1] == '.' && guest[n - 2] == '/'))) n--;
    return n == 4 && memcmp(guest, "/dev", 4) == 0;
}

/* The node of the device descriptor @fd, -1 if it is not one of Burrow's. */
static int own_fd(long fd) {
    char path[64];
    if (fd < 0 || fd_path(fd, path, sizeof path) <= 0 || !starts_with(path, "/memfd:" NAME)) return -1;
    const char* p = path + length_of("/memfd:" NAME);
    if (*p < '0' || *p > '9') return -1;
    return (int) parse_unsigned(&p);
}

/* The service, connected: one request per connection, closed after it. -ENOENT: no camera service in this
 * session, so the phone has no camera the guest can see. */
static long service(void) {
    char host[PATH_MAX];
    if (host_path(AT_FDCWD, SERVICE, 1, host) < 0) return -ENOENT;
    struct {
        uint16_t family;
        char path[108];
    } address = {AF_UNIX, {0}};
    long n = length_of(host);
    if (n >= 108) return -ENAMETOOLONG;
    memcpy(address.path, host, n + 1);
    long fd = sys(NR_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, 0);
    if (fd < 0) return fd;
    long r = sys(NR_connect, fd, &address, 2 + n + 1, 0);
    if (r < 0) {
        sys(NR_close, fd, 0, 0, 0);
        return r == -ECONNREFUSED ? -ENOENT : r;
    }
    return fd;
}

static long send_request(long fd, uint32_t command, uint32_t node, uint32_t code, uint32_t length, const void* data) {
    char buffer[sizeof(struct request) + MAX_IOCTL];
    struct request q = {command, node, code, length};
    memcpy(buffer, &q, sizeof q);
    if (length) memcpy(buffer + sizeof q, data, length);
    long all = (long) sizeof q + length;
    for (long sent = 0; sent < all;) {
        long r = waiting(NR_write, fd, (long) (buffer + sent), all - sent, 0, 0, 0);
        if (r <= 0) return r < 0 ? r : -EPIPE;
        sent += r;
    }
    return 0;
}

/* @n bytes of the answer into @data. waiting(): a DQBUF's answer is the frame. */
static long receive(long fd, void* data, long n) {
    for (long got = 0; got < n;) {
        long r = waiting(NR_recvfrom, fd, (long) data + got, n - got, 0, 0, 0);
        if (r <= 0) return r < 0 ? r : -EPIPE;
        got += r;
    }
    return 0;
}

/* open() of the node @node: a descriptor of the device, or -errno. */
long video_open(int node, long flags) {
    long sock = service();
    if (sock < 0) return sock;
    long r = send_request(sock, OPEN, (uint32_t) node, 0, 0, 0);
    struct reply rep = {0, 0};
    struct iovec iov = {&rep, sizeof rep};
    char control[CMSG_SPACE(sizeof(int))];
    memset(control, 0, sizeof control);
    struct msghdr m = {0, 0, &iov, 1, control, sizeof control, 0};
    int device = -1;
    if (r == 0) r = waiting(NR_recvmsg, sock, (long) &m, 0, 0, 0, 0);
    if (r >= 0) {
        for (char* at = m.control_length ? control : 0; at && at + sizeof(struct cmsghdr) <= control + m.control_length;) {
            struct cmsghdr* h = (struct cmsghdr*) at;
            if (h->level == 1 /* SOL_SOCKET */ && h->type == 1 /* SCM_RIGHTS */) memcpy(&device, CMSG_DATA(h), sizeof device);
            if (h->length < sizeof *h) break;
            at += CMSG_ALIGN(h->length);
        }
        r = rep.result;
    }
    sys(NR_close, sock, 0, 0, 0);
    if (r < 0) return r;
    if (device < 0) return -ENODEV;
    if (flags & O_CLOEXEC) sys(NR_fcntl, device, F_SETFD, FD_CLOEXEC, 0);
    return device;
}

/* ioctl() of the V4L2 command @code on the descriptor @fd: the device's answer, 0 or -errno. */
long video_ioctl(long fd, uint32_t code, void* arg) {
    int node = own_fd(fd);
    if (node < 0) return -ENOTTY;
    uint32_t length = (code >> 16) & 0x3fff; /* _IOC_SIZE */
    if (length > MAX_IOCTL || (length && arg == 0)) return -EINVAL;
    long sock = service();
    if (sock < 0) return -ENODEV;
    long r = send_request(sock, IOCTL, (uint32_t) node, code, length, arg);
    struct reply rep = {0, 0};
    if (r == 0) r = receive(sock, &rep, sizeof rep);
    if (r == 0 && rep.result < 0) r = rep.result;      /* the device's answer: ENOTTY, EBUSY, EINVAL */
    else if (r == 0 && rep.length > length) r = -EIO;  /* more than the caller's own structure */
    if (r == 0 && rep.length) r = receive(sock, arg, rep.length);
    sys(NR_close, sock, 0, 0, 0);
    return r < 0 ? r : rep.result;
}

/* How many cameras the session has: 0 when the service is not there, -1 if it could not say. */
static int video_count(void) {
    long sock = service();
    if (sock < 0) return 0;
    long r = send_request(sock, COUNT, 0, 0, 0, 0);
    struct reply rep = {0, 0};
    if (r == 0) r = receive(sock, &rep, sizeof rep);
    sys(NR_close, sock, 0, 0, 0);
    if (r < 0 || rep.result < 0) return -1;
    return rep.result > MAX_CAMERAS ? MAX_CAMERAS : (int) rep.result;
}

/* Whether the node @node is one: for access() and for a stat() the service cannot be asked twice for. */
int video_exists(int node) { return node < video_count(); }

/* stat() of the node @node into @st, as the kernel's character device 81:@node is; 1 if it is one. */
int video_stat(int node, struct kstat* st) {
    if (!video_exists(node)) return 0;
    memset(st, 0, sizeof *st);
    st->mode = S_IFCHR | 0660;
    st->nlink = 1;
    st->uid = cfg.real_uid;
    st->gid = cfg.real_gid;
    st->ino = (uint64_t) node + 1;
    st->rdev = (uint64_t) (81 << 8) | (uint64_t) node; /* new_encode_dev(): major 81, the video major */
    return 1;
}

/* statx() of it; @mask is what the caller asked for. */
int video_statx(int node, long mask, struct kstatx* stx) {
    struct kstat st;
    if (!video_stat(node, &st)) return 0;
    memset(stx, 0, sizeof *stx);
    stx->mask = mask | 1 /* STATX_TYPE */;
    stx->nlink = st.nlink;
    stx->uid = st.uid;
    stx->gid = st.gid;
    stx->mode = st.mode;
    stx->ino = st.ino;
    stx->rdev_major = 81;
    stx->rdev_minor = (uint32_t) node;
    return 1;
}

/*
 * A descriptor of the guest's /dev to read its listing by, or -errno. Android's /dev is the guest's, and Android
 * refuses an app opening it for reading (SELinux): the listing is the rootfs's own /dev - empty, since the session
 * binds Android's over it - which getdents64() fills with the nodes. Through the rootfs, a name opened by this
 * descriptor is the guest's /dev/<name>, so stat() and open() of an entry of the listing answer as they do for
 * /dev/video0 itself.
 */
long video_dev_open(long flags) {
    char host[PATH_MAX];
    long n = copy(host, sizeof host, cfg.root);
    if (n < 0 || n + 5 >= (long) sizeof host) return -ENAMETOOLONG;
    memcpy(host + n, "/dev", 5);
    return sys(NR_openat, AT_FDCWD, host, flags, 0);
}

/*
 * Whether @fd lists one of the two directories the guest's /dev is: the one /dev is bound to (the
 * phone's own) and the rootfs's own, which video_dev_open() hands out where Android refuses the app
 * the phone's. Both are learned once, by their inode; a descriptor's is then its own, which is one
 * fstat(). It used to be the descriptor's path - a readlinkat() and a walk of the bindings, on every
 * getdents64() call of the system. A directory bound at another guest path is /dev's too, by inode.
 */
static int dev_listing(long fd) {
    static uint64_t dev[2], ino[2];
    static int known; /* bit 0: the one /dev is bound to, bit 1: the rootfs's own */
    char host[PATH_MAX];
    struct kstat st;
    int seen = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (!(seen & 1) && to_host("/dev", 1, host, 0) == 0 && sys(NR_newfstatat, AT_FDCWD, host, &st, 0) == 0)
        dev[0] = st.dev, ino[0] = st.ino, __atomic_store_n(&known, seen | 1, __ATOMIC_RELEASE);
    seen = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (!(seen & 2) && cfg.root_length + 5 < (long) sizeof host) {
        memcpy(host, cfg.root, cfg.root_length);
        memcpy(host + cfg.root_length, "/dev", 5);
        if (sys(NR_newfstatat, AT_FDCWD, host, &st, 0) == 0) dev[1] = st.dev, ino[1] = st.ino, __atomic_store_n(&known, seen | 2, __ATOMIC_RELEASE);
    }
    if (sys(NR_fstat, fd, &st, 0, 0) != 0) return 0;
    seen = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    for (int i = 0; i < 2; i++)
        if ((seen & (1 << i)) && st.dev == dev[i] && st.ino == ino[i]) return 1;
    return 0;
}

/*
 * getdents64() of /dev: the nodes, after the kernel's own entries. Chrome finds the phone's cameras by reading
 * /dev (media/capture/video/linux). A listing's first batch always starts with ".", which is how a new listing of
 * /dev - a new opendir(), perhaps on the descriptor of the one just closed - is told apart from a later batch of
 * the same one. @size: the batch the kernel wrote into @buf; the answer is that, more with the nodes, or 0 when
 * this is another directory or the nodes have been added. Android's /dev cannot be read at all, so a listing of it
 * is of the rootfs's own (empty) /dev - video_dev_open() - and both are /dev to the guest: dev_listing() says which.
 */
long video_dirents(long fd, char* buf, long capacity, long size) {
    static uint8_t added[512]; /* by descriptor: this listing of /dev has had the nodes */
    if (fd < 0 || fd >= (long) sizeof added || !dev_listing(fd)) return size;
    if (size > 0) {
        if (((struct dirent64*) buf)->name[0] == '.') added[fd] = 0; /* a new listing */
        return size;
    }
    if (size < 0 || added[fd]) return size; /* the kernel's own answer, or this listing has had them */
    int count = video_count();
    if (count <= 0) return 0;
    long at = 0;
    for (int node = 0; node < count; node++) {
        char name[16];
        memcpy(name, "video", 5);
        format_unsigned(name + 5, (unsigned long) node);
        long n = length_of(name);
        long entry = ((long) sizeof(struct dirent64) + n + 1 + 7) & ~7l;
        if (at + entry > capacity) return 0; /* no room in this batch: the next one may have it */
        struct dirent64* d = (struct dirent64*) (buf + at);
        d->ino = 0x1000 + (uint64_t) node;
        d->offset = 0x40000000 + (uint64_t) node;
        d->length = (uint16_t) entry;
        d->type = DT_CHR;
        memcpy(d->name, name, n + 1);
        at += entry;
    }
    added[fd] = 1;
    return at;
}
