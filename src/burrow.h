/*
 * Burrow: runs the programs of a Linux rootfs on Android (and arm64 Linux),
 * without root and without ptrace.
 *
 * Burrow is one static binary (linked at a fixed address) with two roles:
 *
 * - Launcher: the app (the user Burrow runs as; on Android, an app's uid)
 *   starts it with the rootfs, the bindings and a guest command. It installs a seccomp filter that traps the syscalls Burrow
 *   emulates (paths, ids, exec) with SIGSYS, unless they come from Burrow's
 *   own syscall gadget, then executes the command.
 *
 * - Loader: every guest execve() is emulated as an execve() of Burrow itself,
 *   with Burrow's state in the BURROW environment variable. Burrow removes the
 *   variable, installs its SIGSYS handler (the filter survives exec, handlers
 *   do not), maps the guest program and its ELF interpreter, fixes the
 *   auxiliary vector and jumps to it. Burrow's image stays mapped: the handler
 *   lives there.
 *
 * The handler runs on the trapping thread, in the guest process: an emulated
 * syscall costs about a microsecond, against ~60 for a ptrace stop. Guest
 * paths are resolved in the rootfs component by component (symlinks are
 * guest paths), bindings map guest directories to host ones, and the result
 * is a host path for the real syscall. Ids follow proot's fake_id0: the guest
 * runs as root and files owned by the app's uid show as the saved set-uid's.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#if !defined(__aarch64__)
#error "Burrow is arm64 only"
#endif

#define PATH_MAX 4096
#define MAX_BINDS 384 /* bwrap's sandboxes: Flatpak binds a few dozen, the Steam Runtime a few hundred */
#define MAX_KEEPS 16 /* guest paths that stay where they are in every new root (-k) */
#define MAX_GROUPS 32
/* SECCOMP_RET_DATA of Burrow's filter, seen as si_errno: tells our traps
 * from those of the guest's own filters and of Android's. */
#define TRAP_DATA 0x0b07

/* -- Kernel interface (arm64, asm-generic) ------------------------------------ */

enum {
    NR_setxattr = 5, NR_lsetxattr = 6, NR_getxattr = 8, NR_lgetxattr = 9, NR_listxattr = 11, NR_llistxattr = 12,
    NR_removexattr = 14, NR_lremovexattr = 15, NR_getcwd = 17, NR_epoll_pwait = 22, NR_fcntl = 25,
    NR_pselect6 = 72, NR_ppoll = 73, NR_rt_sigsuspend = 133, NR_epoll_pwait2 = 441, NR_ioctl = 29, NR_inotify_add_watch = 27,
    NR_mknodat = 33, NR_mkdirat = 34, NR_unlinkat = 35, NR_symlinkat = 36, NR_linkat = 37, NR_renameat = 38,
    NR_statfs = 43, NR_fstatfs = 44, NR_truncate = 45, NR_ftruncate = 46, NR_fallocate = 47,
    NR_faccessat = 48, NR_chdir = 49, NR_chroot = 51, NR_fchmodat = 53, NR_fchownat = 54,
    NR_fchown = 55, NR_openat = 56, NR_close = 57, NR_getdents64 = 61, NR_lseek = 62, NR_read = 63, NR_write = 64,
    NR_pread64 = 67,
    NR_readlinkat = 78, NR_newfstatat = 79, NR_fstat = 80, NR_utimensat = 88, NR_exit_group = 94,
    NR_tgkill = 131, NR_sigaltstack = 132, NR_rt_sigaction = 134, NR_rt_sigprocmask = 135, NR_rt_sigreturn = 139,NR_setregid = 143, NR_setgid = 144,
    NR_setreuid = 145, NR_setuid = 146, NR_setresuid = 147, NR_getresuid = 148, NR_setresgid = 149,
    NR_getresgid = 150, NR_uname = 160, NR_setfsuid = 151, NR_setfsgid = 152, NR_getgroups = 158, NR_setgroups = 159, NR_umask = 166, NR_prctl = 167,
    NR_capget = 90, NR_capset = 91,
    NR_getpid = 172, NR_getuid = 174, NR_geteuid = 175, NR_getgid = 176, NR_getegid = 177, NR_gettid = 178,
    NR_socket = 198, NR_bind = 200, NR_connect = 203, NR_getsockname = 204, NR_getpeername = 205, NR_sendto = 206, NR_recvfrom = 207, NR_getsockopt = 209, NR_sendmsg = 211, NR_recvmsg = 212, NR_munmap = 215, NR_execve = 221, NR_mmap = 222, NR_mprotect = 226, NR_accept4 = 242,
    NR_kcmp = 272, NR_renameat2 = 276, NR_seccomp = 277, NR_execveat = 281,
    NR_statx = 291, NR_openat2 = 437,
    NR_clone = 220, NR_clone3 = 435, NR_faccessat2 = 439, NR_fchmodat2 = 452, NR_process_vm_readv = 270,
    NR_set_robust_list = 99, NR_get_robust_list = 100, NR_umount2 = 39, NR_mount = 40, NR_unshare = 97, NR_open_tree = 428, NR_move_mount = 429, NR_fsopen = 430,
    NR_fsconfig = 431, NR_fsmount = 432, NR_fspick = 433, NR_mount_setattr = 442,
    NR_shmget = 194, NR_shmctl = 195, NR_shmat = 196, NR_shmdt = 197, NR_msgget = 186, NR_msgctl = 187,
    NR_msgrcv = 188, NR_msgsnd = 189, NR_semget = 190, NR_semctl = 191, NR_semtimedop = 192, NR_semop = 193,
};

enum {
    EPERM = 1, ENOENT = 2, ESRCH = 3, EINTR = 4, EIO = 5, E2BIG = 7, ENOEXEC = 8, EBADF = 9, ENOMEM = 12, EACCES = 13,
    EAGAIN = 11, EFAULT = 14, EEXIST = 17, EXDEV = 18, ENODEV = 19, ENOTDIR = 20, EISDIR = 21, EINVAL = 22, ENOTTY = 25,
    ENOSPC = 28, EPIPE = 32, ERANGE = 34, ENAMETOOLONG = 36, ENOSYS = 38,
    ELOOP = 40, EINPROGRESS = 115,
};

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_SYMLINK_FOLLOW 0x400
#define AT_EMPTY_PATH 0x1000
#define O_RDONLY 0
#define O_ACCMODE 3 /* the access mode: O_RDONLY, O_WRONLY (1) or O_RDWR (2) */
#define O_CREAT 0100
#define O_EXCL 0200
#define O_DIRECTORY 040000
#define O_NOFOLLOW 0100000
#define O_CLOEXEC 02000000
#define O_PATH 010000000
#define RESOLVE_NO_SYMLINKS 0x04
#define S_IFMT 0170000
#define S_IFLNK 0120000
#define S_IFREG 0100000
#define S_IFCHR 0020000
#define S_ISUID 04000
#define S_ISGID 02000
#define S_IFDIR 0040000
#define STATX_UID 0x8u
#define STATX_GID 0x10u
#define IN_DONT_FOLLOW 0x02000000
#define X_OK 1
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define ECONNREFUSED 111
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_NORESERVE 0x4000
#define SIGSYS 31
#define SYS_SECCOMP 1
#define SA_SIGINFO 0x4
#define SA_RESTORER 0x04000000
#define SA_ONSTACK 0x08000000
#define SA_NODEFER 0x40000000
#define SIG_BLOCK 0
#define SIG_SETMASK 2
#define PR_GET_KEEPCAPS 7
#define PR_SET_KEEPCAPS 8
#define PR_GET_SECUREBITS 27
#define PR_SET_SECUREBITS 28
#define PR_SET_NO_NEW_PRIVS 38
#define PR_GET_AUXV 0x41555856

/* The capabilities Burrow's model knows: the numbers are the kernel's, and a set is one
 * word (CAP_LAST_CAP is 40 on the kernels the app runs on). */
enum {
    CAP_CHOWN = 0, CAP_DAC_OVERRIDE = 1, CAP_DAC_READ_SEARCH = 2, CAP_FOWNER = 3, CAP_FSETID = 4,
    CAP_SETGID = 6, CAP_SETUID = 7, CAP_SETPCAP = 8, CAP_SYS_CHROOT = 18, CAP_SYS_ADMIN = 21,
    CAP_LAST_CAP = 40,
};
#define CAP_ALL ((1ull << (CAP_LAST_CAP + 1)) - 1)
/* What a fsuid change takes out of the effective set (CAP_FS_MASK). */
#define CAP_FS_MASK (0x1full | 1ull << 32 /* CAP_MAC_OVERRIDE */)

/* securebits (include/uapi/linux/securebits.h): KEEPCAPS and NO_SETUID_FIXUP are the two
 * that change what a setuid() does to the capability sets. */
#define SECBIT_NOROOT 1u
#define SECBIT_NOROOT_LOCKED 2u
#define SECBIT_NO_SETUID_FIXUP 4u
#define SECBIT_NO_SETUID_FIXUP_LOCKED 8u
#define SECBIT_KEEP_CAPS 16u
#define SECBIT_KEEP_CAPS_LOCKED 32u
#define SECBIT_NO_CAP_AMBIENT_RAISE 64u
#define SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED 128u
#define SECBITS_BITS (SECBIT_NOROOT | SECBIT_KEEP_CAPS | SECBIT_NO_SETUID_FIXUP | SECBIT_NO_CAP_AMBIENT_RAISE)
#define SECBITS_LOCKS                                                                                  \
    (SECBIT_NOROOT_LOCKED | SECBIT_KEEP_CAPS_LOCKED | SECBIT_NO_SETUID_FIXUP_LOCKED | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED)

struct open_how {
    uint64_t flags, mode, resolve;
};

struct kstat {
    uint64_t dev, ino;
    uint32_t mode, nlink, uid, gid;
    uint64_t rdev, pad1;
    int64_t size;
    int32_t blksize, pad2;
    int64_t blocks, times[6];
    uint32_t unused[2];
};

/* struct statx up to the device. */
struct kstatx {
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid;
    uint16_t mode, pad;
    uint64_t ino, size, blocks, attributes_mask;
    int64_t times[8];
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
};

struct ksigaction {
    uintptr_t handler;
    unsigned long flags;
    uintptr_t restorer;
    uint64_t mask;
};

struct ksiginfo {
    int signo, errno_, code, pad;
    uintptr_t call_addr; /* SIGSYS */
    int syscall;
    unsigned arch;
};

struct ksigcontext {
    uint64_t fault_address;
    uint64_t regs[31];
    uint64_t sp, pc, pstate;
    uint8_t reserved[4096] __attribute__((aligned(16)));
};

struct kucontext {
    unsigned long flags;
    struct kucontext* link;
    struct {
        void* sp;
        int flags;
        size_t size;
    } stack;
    uint64_t sigmask;
    uint8_t unused[1024 / 8 - 8];
    struct ksigcontext mcontext;
};

/* -- State ---------------------------------------------------------------------- */

/* A binding from -b leaves what is below it to the kernel: symlinks there are
 * host paths (/proc's magic links). One from a guest's mount() of a directory
 * of the rootfs is walked like the rootfs: its symlinks are guest paths. */
struct bind {
    char guest[256];
    char host[512];
    long guest_length, host_length;
    int walked;
};

enum { RUID, EUID, SUID, FSUID, RGID, EGID, SGID, FSGID, ID_COUNT };
enum { CAP_EFFECTIVE, CAP_PERMITTED, CAP_INHERITABLE, CAP_SET_COUNT };

struct config {
    uint64_t kgsl_rdev; /* host device number + 1, or 0 when KGSL is absent */
    /* With --robust: the mapping pool the supervisor holds for the guests, and its gate page. Both 0 when
     * the pool could not be made, and then no mapping is tracked and nothing is recovered. */
    uint64_t robust_socket_ino, robust_gate_ino;
    int robust; /* opted-in session under the exit supervisor */
    char root[512]; /* the rootfs, a host path without symlinks */
    long root_length;
    char root_alias[512]; /* the same directory under /data/data (or /data/user/0) */
    long root_alias_length;
    char self[512]; /* Burrow's binary */
    struct bind binds[MAX_BINDS];
    int bind_count;
    struct bind keeps[MAX_KEEPS]; /* -k: bound again at the same path after chroot() and pivot_root() */
    int keep_count;
    uint32_t real_uid, real_gid;
    uint32_t ids[ID_COUNT]; /* the guest's, emulated; atomic */
    uint64_t caps[CAP_SET_COUNT]; /* and its capability sets, atomic */
    uint32_t securebits;
    uint32_t groups[MAX_GROUPS]; /* its supplementary groups, emulated */
    int group_count;
    char exe[PATH_MAX];      /* the guest program, as a guest path */
    char host_exe[PATH_MAX]; /* and as a host path */
    char name[16];           /* its process name: the file execve() was given */
    uint16_t dns_port;       /* the app's DNS proxy on 127.0.0.1, 0 if none */
    char stats[512];         /* the statistics file (-s), a host path; empty if none */
    char ipc[512];           /* SysV IPC's directory, a host path: in the first root, which chroot() keeps */
    char x86[512];           /* the x86 programs' interpreter (-x, FEX), a guest path; empty if none */
    uint64_t shm_cap;        /* bytes /dev/shm may hold (shm.c), decided once at launch */
    long exec_fd;            /* the program's open file for the interpreter (AT_EXECFD), -1 if none */
    long prog_fd;            /* the guest program's open file, which the loader maps, -1 if none */
    char hostname[65];       /* the guest's /etc/hostname at launch, uname()'s nodename; empty for the kernel's */
    int allow_app_ports;     /* a guest may connect to the app's own loopback servers (--allow-app-ports) */
    /* Last so a short AT_EXECFN normally shares a page with the fields above. */
    char execfn[PATH_MAX + 32]; /* original spelling plus execveat's optional /dev/fd/N/ */
};

extern struct config cfg;

void dri_init(void);
int kgsl_device(uint32_t mode, uint64_t rdev);
void dri_statx(struct kstatx* st);
long do_kcmp(const uint64_t* x);

/* video.c: the phone's cameras as /dev/video* (V4L2), answered by the session's camera service. */
int video_node(const char* guest);         /* the node of this guest path, -1 if it is no camera's */
int video_dev(const char* guest);          /* whether this guest path is /dev itself, however it is spelled */
long video_open(int node, long flags);     /* a descriptor of it, or -errno */
long video_ioctl(long fd, uint32_t code, void* arg);
int video_exists(int node);
int video_stat(int node, struct kstat* st);
int video_statx(int node, long mask, struct kstatx* stx);
long video_dev_open(long flags);           /* a descriptor of /dev to read its listing by, or -errno */
long video_dirents(long fd, char* buf, long capacity, long size); /* getdents64() of /dev, with the nodes */

/* -- Functions -------------------------------------------------------------------- */

/* A syscall through Burrow's gadget, which the filter lets through. */
static inline long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("bl burrow_gadget"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "x30", "memory", "cc");
    return x0;
}
#define sys(n, a, b, c, d) sys6(n, (long) (a), (long) (b), (long) (c), (long) (d), 0, 0)

/* util.c */
void* memcpy(void* to, const void* from, size_t n);
void* memmove(void* to, const void* from, size_t n);
void* memset(void* to, int c, size_t n);
int memcmp(const void* a, const void* b, size_t n);
long length_of(const char* s);
int same(const char* a, const char* b);
int starts_with(const char* s, const char* prefix);
long copy(char* to, long size, const char* from); /* -ENAMETOOLONG if it does not fit */
char* format_unsigned(char* to, unsigned long value);
/* What /proc/self/fd/@fd links to (a host path, "pipe:[...]"...), terminated; its length or -errno. */
long fd_path(long fd, char* out, long size);
/* Fields @fields (ascending, numbered as in proc(5): 4 is the parent) of the
 * /proc stat file @path into @values; 1 if all were read. */
int stat_fields(const char* path, int count, const int* fields, unsigned long* values);
unsigned long parse_unsigned(const char** s);
void say(const char* a, const char* b, const char* c);
__attribute__((noreturn)) void die(const char* a, const char* b);

/* config.c */
void set_root_alias(void);
/* Only the fields that change across exec. Keep the current image's cfg intact. */
struct exec_state {
    const char *exe, *host_exe, *name, *execfn;
    long exec_dirfd;
    long prog_fd, exec_fd;
    uint32_t ids[ID_COUNT], securebits;
    uint64_t caps[CAP_SET_COUNT];
};
long encode_config(char* to, long size, const struct exec_state* next);
int decode_config(const char* s);

/* path.c */
long guest_absolute(long dirfd, const char* path, char* out);
long to_host(const char* guest, int follow, char* host, char* resolved);
long host_path(long dirfd, const char* path, int follow, char* host);
long host_to_guest(const char* host, char* out, long size);
void note_path(const char* host, const char* guest);
long waiting(long nr, long a, long b, long c, long d, long e, long f);
long open_checked(long nr, const char* host, long flags, long a, long b);
int guest_walked(const char* resolved_guest);
/* Records this process's root after chroot(), for /proc/<pid>/root in other processes. */
void record_root(void);
/* The bindings or the root changed: what path.c remembers of guest directories goes. */
void bindings_changed(void);
/* A path-mutating call (see path_mutates()): every path remembered may answer another way now. */
int path_mutates(long nr);
void paths_changed(void);
uint64_t path_stamp(void); /* a shared generation for cached link counts, zero if unavailable */
/* BURROW_NO_PATH_CACHE=1 in the environment: the path cache off, for A/B. */
void path_cache_switch(char** envp);
/* Whether the guest sees the host path @host (in the root or a binding). */
int guest_sees(const char* host);
/* host_path() for a call that creates nothing, in one walk when it can: *@fd
 * is then the file, opened O_PATH (to be closed), else -1 and @host is to be
 * used. ENOENT is final: no directory is checked for a file to create. */
long host_fd(long dirfd, const char* path, int follow, char* host, long* fd);
/* openat() in one walk, when the kernel resolves the path as we would: a
 * plain path and no symlink. -ELOOP, -EINVAL (openat2() is stricter) and
 * -EACCES (the fake root's permissions) mean taking to_host()'s way. Where the
 * kernel has no openat2 it is to_host()'s way already: -ELOOP. */
long open_direct(const char* guest, long flags, long mode);

/* trap.c */
void install_handler(void);
long install_filter(void);
int robust_read(long tid, uintptr_t remote, void *local, size_t bytes);
long robust_registration(long nr, const uint64_t *args);
void robust_publish(long pid);
void managed_thread(long tid, uintptr_t head);
void managed_publish_thread(long pid, long tid, uintptr_t head);
int managed_pool_init(void);
void managed_pool_guest(void);
int managed_supervise(void);
unsigned managed_wakes(void);
void managed_wait(unsigned seen, int watching);
void managed_poke(void);
int managed_forget_all(void);
void managed_page_size(unsigned long size);
long managed_vm_call(long nr, const uint64_t *args);
long managed_exec_private(const uint64_t *args);
long emulate_execve(long dirfd, const char* path, char* const* argv, char* const* envp, long flags);

/* Statistics (-s): Burrow's own steps, counted past the syscalls. */
enum {
    STATS_PROBE = 500, STATS_WALK, STATS_OPEN, STATS_CACHE, STATS_LEAF,
    STATS_SHM_GROW, STATS_SHM_SPACE, STATS_SHM_PEAK
};
uint64_t stats_start(void);
void stats_step(int step, uint64_t start);
void stats_shm(int growth, uint64_t start, uint64_t entries);

/* sysv.c */
long emulate_sysv(long nr, const uint64_t* x);

/* netlink.c: route sockets Android refuses (bind(), RTM_GETLINK) answered by
 * Burrow. Each takes the real call's result @r and returns the guest's. */
long netlink_bind(long fd, long r);
long netlink_send(long fd, const void* buf, long n, long r);
long netlink_sendmsg(long fd, const void* iov, size_t count, long r);
void netlink_name(char* addr, uint32_t length, int self); /* our socket's name as a netlink address */
/* trap.c: the process unshared a network namespace of its own, pretended (do_unshare()): netlink
 * requests that would change it are not made, only acknowledged. */
int network_pretends(void);

/* netstat.c: the files of /proc/net Android refuses, made up; and the table of
 * the sockets the guest bound and connected that their tcp/udp rows come from. */
int netstat_file(const char* host); /* its index, -1 if none */
long netstat_open(int which, long flags);
void netstat_add(long fd, const void* remote, uint32_t remote_port);
void netstat_reset(void);

/* procfs.c: the files of /proc that Android refuses, made up. */
int proc_file(const char* host); /* its index, -1 if none */
long proc_open(int which, long flags);
void proc_rewind(long fd); /* lseek(fd, 0, SEEK_SET): a made-up file's content made again */
int proc_maps(const char* host); /* 1 for /proc/<pid>/maps */
int proc_self_file(const char* path, const char* leaf);
long proc_auxv_open(const char* host, long flags);
long proc_maps_open(const char* host, long flags);
int proc_status(const char* host); /* 1 for /proc/<pid>/status */
struct status_credentials {
    uint32_t ids[ID_COUNT];
    uint64_t caps[CAP_SET_COUNT];
    uint32_t groups[MAX_GROUPS];
    int group_count;
};
int status_credentials(long pid, struct status_credentials* out);
long proc_status_open(const char* host, long flags);
int proc_mounts(const char* host); /* 1 for /proc/<pid>/mounts, 2 for mountinfo */
long proc_mounts_open(const char* host, long flags);
/* For @host, an fd link to a rewritten copy (maps, status): the /proc file it stands for in @out, its length; -1 if none. */
long proc_copy_target(const char* host, char* out);
long proc_stat(struct kstat* st);
long proc_statx(struct kstatx* stx);

/* shm.c: /dev/shm, the binding that makes it the session's shared memory: its cap, and the growth of the
 * files under it that a tmpfs would refuse (statfs() says the cap; a call that sizes them past it is ENOSPC). */
int shm_setup(void);                                 /* the binding and the cap, once per process */
int shm_statfs(const char* host, void* buf);         /* 1 when @host was in /dev/shm, answered from the cap */
long shm_resize(long nr, const uint64_t* x);         /* ftruncate, fallocate */
long shm_truncate(const char* host, int64_t length); /* truncate */

/* l2s.c */
int l2s_stat(const char* host, struct kstat* st);
int l2s_statx(const char* host, long flags, long mask, struct kstatx* stx);
uint32_t l2s_fd_count(long fd, uint64_t dev, uint64_t ino);
void l2s_plain(const char* host, const struct kstat* st, uint64_t stamp);
uint32_t l2s_followed_count(const char* host);
long l2s_link(const char* old, const char* new, const struct kstat* st, int learn);
int l2s_refused(const char* old, const char* new, struct kstat* st); /* st->dev nonzero if both paths were checked */
void l2s_granted(void);
long rename_as_root(const char* from, const char* to, long flags);
long l2s_rename(const char* from, const char* to, long flags);
long l2s_unlink(const char* host, long flags);
int l2s_target(const char* t); /* whether the symlink content @t names a faked hard link */
long l2s_resolve_target(const char* intermediate, long size, char* final);
int l2s_file(const char* host, char* final); /* the file of the faked hard link @host, if it is one */
long l2s_dirents(long dirfd, char* buf, long size); /* getdents64() entries of faked hard links as files */

/* elf.c */
__attribute__((noreturn)) void load_and_run(long* sp);
const void* guest_auxv(size_t* bytes);
