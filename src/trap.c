/*
 * The seccomp filter and the SIGSYS handler that emulates the trapped
 * syscalls in the guest process.
 *
 * The handler runs on the trapping thread with the syscall's registers in the
 * signal frame: it makes the real syscalls through the gadget and writes the
 * result into x0. The kernel resets a blocked or ignored SIGSYS to the
 * default action (death) before delivering a trap, so the guest never gets to
 * block it: masks are filtered (also the ones signal frames bring back at
 * rt_sigreturn) and the guest's own SIGSYS disposition is only
 * recorded (its handler gets the traps of its own filters).
 */

#include "burrow.h"

extern char burrow_gadget[], burrow_sigreturn[];

/* -- The filter --------------------------------------------------------------------- */

static const uint16_t trapped[] = {
    NR_setxattr, NR_lsetxattr, NR_getxattr, NR_lgetxattr, NR_listxattr, NR_llistxattr, NR_removexattr,
    NR_lremovexattr, NR_getcwd, NR_inotify_add_watch, NR_mknodat, NR_mkdirat, NR_unlinkat, NR_symlinkat,
    NR_linkat, NR_renameat, NR_statfs, NR_fstatfs, NR_truncate, NR_faccessat, NR_chdir, NR_fchmodat, NR_fchownat, NR_fchown,
    NR_openat, NR_readlinkat, NR_getdents64, NR_newfstatat, NR_fstat, NR_utimensat, NR_rt_sigaction, NR_rt_sigprocmask,
    NR_rt_sigreturn, NR_rt_sigsuspend,
    NR_setregid, NR_setgid, NR_setreuid, NR_setuid, NR_setresuid, NR_getresuid, NR_setresgid, NR_getresgid,
    NR_setfsuid, NR_setfsgid, NR_getgroups, NR_setgroups, NR_uname, NR_getuid, NR_geteuid, NR_getgid, NR_getegid, NR_bind, NR_connect,
    NR_accept4,
    NR_capget, NR_capset,
    NR_execve, NR_renameat2, NR_execveat, NR_statx, NR_openat2, NR_faccessat2, NR_fchmodat2, NR_sendmsg,
    NR_getsockname, NR_getpeername, NR_chroot,
    NR_kcmp,
    /* /dev/shm: the calls that size shared memory, which the cap must not let grow past (shm.c). Not the
     * write path: a write() traps for no reason there, and a program that writes its way past the cap
     * fills the disk as it could through its home directory (shm.c says so). */
    NR_ftruncate, NR_fallocate,
    NR_clone3, /* ENOSYS, as under Android: CLONE_CLEAR_SIGHAND would drop our handler */
    117 /* ptrace: a guest tracer must not attach, see emulate() */,
    NR_mount, NR_umount2, NR_unshare, 41 /* pivot_root */,
    /* ENOSYS: the new mount API takes paths we would not translate (libglnx,
     * Flatpak's, opened the host's root with open_tree()), and falls back. */
    NR_open_tree, NR_move_mount, NR_fsopen, NR_fsconfig, NR_fsmount, NR_fspick, NR_mount_setattr,
};

/* Trapped only with --robust: their ledger (managed-maps.c) has no reader without it. munmap and mremap
 * cannot be range-filtered. mmap (shared or fixed only) is conditional below. madvise never traps: the ledger
 * only cares that a view exists, and recovery only follows robust lists through views.
 * mprotect traps for PROT_EXEC alone (execmod, do_mprotect()), with or without --robust.
 * set/get_robust_list are here for the ledger too, but they are answered in every mode: Android's app policy
 * traps them anyway, so foreign() below takes them when --robust is off. */
static const uint16_t robust_only[] = {NR_munmap, 216 /* mremap */, NR_set_robust_list, NR_get_robust_list};

/* SysV IPC (semaphores, message queues, shared memory; sysv.c).  Trapped only where the kernel refuses
 * them -- Android's app policy.  Where the kernel provides them, the objects must be the kernel's own: an
 * X client hands the X server a window's pixels through shmget()/shmat() (MIT-SHM) and the kernel's ids
 * are the ones a server can attach by id; sysv.c's are files, which only a server that knows where they
 * are can map (lorie's shmat, told by XDESK_BURROW_IPC -- it asks the kernel first and falls back to the
 * store, so either kind of host serves a client that asks that way). */
static const uint16_t sysv[] = {
    NR_shmget, NR_shmctl, NR_shmat, NR_shmdt,
    NR_semget, NR_semctl, NR_semtimedop, NR_semop, NR_msgget, NR_msgctl, NR_msgrcv, NR_msgsnd,
};

/* Whether the kernel answers SysV IPC: one segment, made and removed.  On the phone it is the app's
 * SELinux domain that refuses, and what the errno is does not matter -- any failure means emulate. */
static int kernel_sysv_ipc(void) {
    long id = sys(NR_shmget, 0 /* IPC_PRIVATE */, 4096, 01000 /* IPC_CREAT */ | 0600, 0);
    if (id < 0) return 0;
    sys(NR_shmctl, id, 0 /* IPC_RMID */, 0, 0);
    return 1;
}

struct sock_filter {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};

#define LD_ABS 0x20 /* BPF_LD | BPF_W | BPF_ABS */
#define JEQ 0x15    /* BPF_JMP | BPF_JEQ | BPF_K */
#define JGE 0x35    /* BPF_JMP | BPF_JGE | BPF_K */
#define JSET 0x45   /* BPF_JMP | BPF_JSET | BPF_K */
#define AND 0x54    /* BPF_ALU | BPF_AND | BPF_K */
/* CLONE_NEWTIME, NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET */
#define CLONE_NAMESPACES 0x7e020080u
#define RET 0x06    /* BPF_RET | BPF_K */
#define RET_ALLOW 0x7fff0000u
#define RET_TRAP 0x00030000u
#define RET_ERRNO 0x00050000u
#define AUDIT_ARCH_AARCH64 0xc00000b7u
#define DRM_IOCTL_VERSION 0xc0406400u
#define SIOCGIFNAME 0x8910u
#define SIOCGIFCOUNT 0x8938u
#define EXEC_STACK 0x01000007u /* PROT_READ | PROT_WRITE | PROT_EXEC | PROT_GROWSDOWN */
#define MMAP_TRAPPED 0x100011u /* MAP_SHARED (also _VALIDATE) | MAP_FIXED | MAP_FIXED_NOREPLACE */
#define N_TRAPPED (sizeof(trapped) / sizeof(*trapped))
#define N_ROBUST (sizeof(robust_only) / sizeof(*robust_only))
#define TCGETS 0x5401u
#define TCSETS 0x5402u
#define TCSETSW 0x5403u
#define TCSETSF 0x5404u
#define TCGETS2 0x802c542au
#define TCSETS2 0x402c542bu
#define TCSETSW2 0x402c542cu
#define TCSETSF2 0x402c542du

long install_filter(void) {
    uint64_t gadget = (uint64_t) burrow_gadget;
    /* Stage 1: arch and nr only. An nr the rest of the filter never looks at is ALLOWed here,
     * which the kernel (5.11+) caches per nr: reading the IP or an argument makes an nr
     * uncacheable, and every syscall would run the whole filter. Stage 2 is for the others. */
    static const uint16_t conditional[] = {NR_ioctl, NR_ppoll, NR_epoll_pwait, NR_epoll_pwait2, NR_pselect6,
                                           NR_lseek, NR_getsockopt, NR_socket, NR_prctl, NR_clone,
                                           NR_mprotect, NR_sendto, NR_recvfrom, NR_mmap /* last: only with --robust */};
    enum { N_SYSV = sizeof(sysv) / sizeof(*sysv), N_COND = sizeof(conditional) / sizeof(*conditional),
           N_MAX = N_TRAPPED + N_SYSV + N_ROBUST };
    _Static_assert(N_COND + N_MAX < 255, "jt is 8 bit");
    uint16_t trapping[N_MAX];
    unsigned n_trap = N_TRAPPED, n_cond = N_COND;
    memcpy(trapping, trapped, sizeof trapped);
    if (!kernel_sysv_ipc()) memcpy(trapping + n_trap, sysv, sizeof sysv), n_trap += N_SYSV;
    if (cfg.robust) memcpy(trapping + n_trap, robust_only, sizeof robust_only), n_trap += N_ROBUST;
    else n_cond--;
    unsigned n_watched = n_cond + n_trap;
    struct sock_filter f[12 + N_COND + 2 * N_MAX + 102];
    int i = 0;
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 4}; /* arch */
    f[i++] = (struct sock_filter){JEQ, 1, 0, AUDIT_ARCH_AARCH64};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 0}; /* nr */
    for (unsigned t = 0; t < n_watched; t++)
        f[i++] = (struct sock_filter){JEQ, (uint8_t) (n_watched - t), 0, t < n_cond ? conditional[t] : trapping[t - n_cond]};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 12}; /* instruction pointer, high half */
    f[i++] = (struct sock_filter){JEQ, 0, 4, (uint32_t) (gadget >> 32)};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 8};
    f[i++] = (struct sock_filter){JEQ, 1, 0, (uint32_t) gadget + 4};
    f[i++] = (struct sock_filter){JEQ, 0, 1, (uint32_t) gadget};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 0}; /* nr */
    for (unsigned t = 0; t < n_trap; t++)
        f[i++] = (struct sock_filter){JEQ, (uint8_t) (n_trap - t + 1), 0, trapping[t]};
    /* getsockopt(), only for SO_PEERCRED: the ids it reports are real. */
    f[i++] = (struct sock_filter){JEQ, 2, 6, NR_getsockopt};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW}; /* unused: keeps the jumps above to RET_TRAP */
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 32}; /* args[2], low half */
    f[i++] = (struct sock_filter){JEQ, 0, 1, 17 /* SO_PEERCRED */};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    /* lseek(fd, 0, SEEK_SET) only: made-up /proc files read again (proc_rewind()). */
    f[i++] = (struct sock_filter){JEQ, 0, 6, NR_lseek};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 24}; /* args[1], low half */
    f[i++] = (struct sock_filter){JEQ, 0, 3, 0};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 32}; /* args[2], low half */
    f[i++] = (struct sock_filter){JEQ, 0, 1, 0 /* SEEK_SET */};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    /* socket(AF_NETLINK, *, NETLINK_AUDIT): SELinux says EACCES, which PAM
     * takes for a broken audit system (su and sudo fail); a kernel without
     * audit says EPROTONOSUPPORT. */
    f[i++] = (struct sock_filter){JEQ, 0, 6, NR_socket};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 16}; /* args[0], low half */
    f[i++] = (struct sock_filter){JEQ, 0, 2, 16 /* AF_NETLINK */};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 32}; /* args[2], low half */
    f[i++] = (struct sock_filter){JEQ, 1, 0, 9 /* NETLINK_AUDIT */};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ERRNO | 93 /* EPROTONOSUPPORT */};
    /* Only prctl's auxiliary vector and capability options need translation. */
    f[i++] = (struct sock_filter){JEQ, 0, 8, NR_prctl};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 16}; /* args[0], low half */
    f[i++] = (struct sock_filter){JEQ, 4, 0, PR_GET_AUXV};
    f[i++] = (struct sock_filter){JEQ, 3, 0, PR_SET_KEEPCAPS};
    f[i++] = (struct sock_filter){JEQ, 2, 0, PR_GET_KEEPCAPS};
    f[i++] = (struct sock_filter){JEQ, 1, 0, PR_SET_SECUREBITS};
    f[i++] = (struct sock_filter){JEQ, 0, 1, PR_GET_SECUREBITS};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    /* ioctl(DRM_IOCTL_VERSION): the render node is KGSL, see do_drm_version().
     * The termios2 ioctls (glibc 2.42+): Android's SELinux refuses them, see do_termios2().
     * The interface ioctls (SIOCGIFNAME up to SIOCGIFCOUNT), see do_interface().
     * A V4L2 ioctl (type 'V' in bits 8 to 15): the phone's cameras, see video_ioctl(). */
    f[i++] = (struct sock_filter){JEQ, 0, 14, NR_ioctl};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 24}; /* args[1], low half */
    f[i++] = (struct sock_filter){JEQ, 6, 0, DRM_IOCTL_VERSION};
    f[i++] = (struct sock_filter){JEQ, 5, 0, TCGETS2};
    f[i++] = (struct sock_filter){JEQ, 4, 0, TCSETS2};
    f[i++] = (struct sock_filter){JEQ, 3, 0, TCSETSW2};
    f[i++] = (struct sock_filter){JEQ, 2, 0, TCSETSF2};
    f[i++] = (struct sock_filter){JGE, 0, 2, SIOCGIFNAME};
    f[i++] = (struct sock_filter){JGE, 1, 0, SIOCGIFCOUNT + 1};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 24};
    f[i++] = (struct sock_filter){AND, 0, 0, 0xff00};
    f[i++] = (struct sock_filter){JEQ, 0, 1, 0x5600};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    /* The waits that swap in a signal mask, only with one (see wait_masked()). */
    static const struct {
        uint16_t nr, arg;
    } masked[] = {{NR_ppoll, 3}, {NR_pselect6, 5}, {NR_epoll_pwait, 4}, {NR_epoll_pwait2, 4}};
    for (unsigned m = 0; m < sizeof(masked) / sizeof(*masked); m++) {
        uint32_t low = 16 + 8 * (uint32_t) masked[m].arg;
        f[i++] = (struct sock_filter){JEQ, 0, 6, masked[m].nr};
        f[i++] = (struct sock_filter){LD_ABS, 0, 0, low};
        f[i++] = (struct sock_filter){JEQ, 0, 2, 0};
        f[i++] = (struct sock_filter){LD_ABS, 0, 0, low + 4};
        f[i++] = (struct sock_filter){JEQ, 1, 0, 0};
        f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
        f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    }
    /* clone() into new namespaces only, see do_clone(). */
    f[i++] = (struct sock_filter){JEQ, 0, 4, NR_clone};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 16}; /* args[0], low half */
    f[i++] = (struct sock_filter){JSET, 0, 1, CLONE_NAMESPACES};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    /* mmap() that is shared or fixed only (--robust): the ledger tracks shared anonymous views and
     * forgets one a MAP_FIXED mapping replaces. A private, non-fixed mapping lands in free space. */
    f[i++] = (struct sock_filter){JEQ, 0, 4, NR_mmap};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 40}; /* args[3], low half */
    f[i++] = (struct sock_filter){JSET, 0, 1, MMAP_TRAPPED};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    /* sendto(), with or without a destination: a netlink client addresses the kernel with bind()
     * and writes with send() (iproute2's rtnl_dump_request), and a socket of netlink.c's is a Unix
     * socket that refuses that call (ENOTCONN) - netlink_send() takes it. Everything else pays the
     * trap and lands where it did (do_sendto() with no address rewrites nothing). */
    f[i++] = (struct sock_filter){JEQ, 0, 1, NR_sendto};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    /* recvfrom() with an address only: do_recvfrom() rewrites the DNS proxy's sender, and
     * netlink.c queues its answers. recv() on any socket passes (Firefox's and curl's
     * network, PipeWire, bwrap's netlink ACK): ~2 us less a call on the phone. */
    f[i++] = (struct sock_filter){JEQ, 0, 6, NR_recvfrom};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 48}; /* args[4], low half */
    f[i++] = (struct sock_filter){JEQ, 0, 3, 0};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 52}; /* high half */
    f[i++] = (struct sock_filter){JEQ, 0, 1, 0};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    /* mprotect() to executable only, see emulate(). Last: its jump lands on the final ALLOW. */
    f[i++] = (struct sock_filter){JEQ, 0, 3, NR_mprotect};
    f[i++] = (struct sock_filter){LD_ABS, 0, 0, 32}; /* args[2], low half */
    f[i++] = (struct sock_filter){JSET, 0, 1, PROT_EXEC};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_TRAP | TRAP_DATA};
    f[i++] = (struct sock_filter){RET, 0, 0, RET_ALLOW};
    struct {
        unsigned short len;
        struct sock_filter* filter;
    } prog = {(unsigned short) i, f};
    long r = sys(NR_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0);
    if (r < 0) return r;
    return sys(NR_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, 0, &prog, 0);
}

/* -- Ids (proot's fake_id0) ------------------------------------------------------------ */

static uint32_t id(int which) { return __atomic_load_n(&cfg.ids[which], __ATOMIC_RELAXED); }
static void set_id(int which, uint32_t value) { __atomic_store_n(&cfg.ids[which], value, __ATOMIC_RELAXED); }

/* A set-uid file the session owns is the guest's root's: the app is that root,
 * so the file shows as root's 4755 and running it takes root's ids (a browser's
 * sandbox helper is only usable when its own file says so). */
static int setuid_file(uint32_t mode, uint32_t uid) { return (mode & S_ISUID) && uid == cfg.real_uid; }

/* Files the app owns show as the saved set-ids' - a set-uid one as root's - until
 * a program drops its ids (apt's _apt then finds its own files). */
static void fake_owner(uint32_t* uid, uint32_t* gid, uint32_t mode) {
    if (*uid == cfg.real_uid) *uid = setuid_file(mode, *uid) ? 0 : id(SUID);
    if (*gid == cfg.real_gid) *gid = id(SGID);
}

static int one_of(uint32_t v, int base) { return v == id(base) || v == id(base + 1) || v == id(base + 2); }

/* -- Capabilities -------------------------------------------------------------------- */

/* Linux decides these calls by a capability, not by the effective uid: setpriv
 * --reuid=1000 --clear-groups keeps CAP_SETGID through the id change (KEEPCAPS, then
 * capset) and calls setgroups() as uid 1000. The guest's sets are its own, as a kernel's
 * would be; the bounding set is all of them, and no file has capabilities, so an exec
 * gives a root the whole set and anyone else none. */

static uint64_t caps(int set) { return __atomic_load_n(&cfg.caps[set], __ATOMIC_RELAXED); }
static void set_caps(int set, uint64_t value) { __atomic_store_n(&cfg.caps[set], value, __ATOMIC_RELAXED); }
static int capable(int cap) { return (int) ((caps(CAP_EFFECTIVE) >> cap) & 1); }

/* A namespace of its own, set by unshare() and clone() (see do_unshare()). */
static int own_namespace;

/* Whether the guest may use @cap: it holds it, or it unshared a namespace, in which it is
 * root and holds every capability. */
static int has_cap(int cap) { return capable(cap) || own_namespace; }

/* The privilege check for the ids' calls: setuid() and setresuid() need CAP_SETUID, the
 * gid ones CAP_SETGID. */
static int may_set_ids(int base) { return has_cap(base == RUID ? CAP_SETUID : CAP_SETGID); }

/* CAP_DAC_READ_SEARCH permits reading and directory searches, not writes. */
static int may_ignore_permissions(uint64_t set, int writing) {
    return (set & (1ull << CAP_DAC_OVERRIDE)) || (!writing && (set & (1ull << CAP_DAC_READ_SEARCH)));
}

/* cap_emulate_setxuid(): a drop out of root clears the effective set and, without
 * KEEPCAPS, the permitted one; a return to euid 0 makes the effective set the permitted
 * one again. */
static void setuid_caps(uint32_t old_ruid, uint32_t old_euid, uint32_t old_suid) {
    if (cfg.securebits & SECBIT_NO_SETUID_FIXUP) return;
    if ((old_ruid == 0 || old_euid == 0 || old_suid == 0) && id(RUID) != 0 && id(EUID) != 0 && id(SUID) != 0) {
        if (!(cfg.securebits & SECBIT_KEEP_CAPS)) {
            set_caps(CAP_PERMITTED, 0);
            set_caps(CAP_EFFECTIVE, 0);
        }
    }
    if (old_euid == 0 && id(EUID) != 0) set_caps(CAP_EFFECTIVE, 0);
    if (old_euid != 0 && id(EUID) == 0) set_caps(CAP_EFFECTIVE, caps(CAP_PERMITTED));
}

/* The same for the file-system ids (LSM_SETID_FS): only the caps that are file-system
 * permissions follow a fsuid change. */
static void setfsid_caps(uint32_t old, uint32_t now) {
    if (cfg.securebits & SECBIT_NO_SETUID_FIXUP) return;
    if (old == 0 && now != 0) set_caps(CAP_EFFECTIVE, caps(CAP_EFFECTIVE) & ~CAP_FS_MASK);
    if (old != 0 && now == 0) set_caps(CAP_EFFECTIVE, caps(CAP_EFFECTIVE) | (caps(CAP_PERMITTED) & CAP_FS_MASK));
}

/* setuid() and friends, @base RUID or RGID. -1 leaves an id as it is. */
static long set_ids(int base, uint32_t r, uint32_t e, uint32_t s, int kind) {
    int privileged = may_set_ids(base);
    uint32_t none = (uint32_t) -1;
    uint32_t old_r = id(base), old_e = id(base + 1), old_s = id(base + 2);
    if (kind == 1) { /* setuid */
        if (r == none) return -EINVAL;
        if (privileged) {
            set_id(base, r), set_id(base + 1, r), set_id(base + 2, r), set_id(base + 3, r);
        } else if (r == id(base) || r == id(base + 2)) {
            set_id(base + 1, r), set_id(base + 3, r);
        } else {
            return -EPERM;
        }
        if (base == RUID) setuid_caps(old_r, old_e, old_s);
        return 0;
    }
    if (!privileged) {
        /* setreuid may choose a saved id as the effective id only. */
        if (kind == 2 && r != none && r != old_r && r != old_e) return -EPERM;
        if (r != none && !one_of(r, base)) return -EPERM;
        if (e != none && !one_of(e, base)) return -EPERM;
        if (s != none && !one_of(s, base)) return -EPERM;
    }
    if (r != none) set_id(base, r);
    if (e != none) set_id(base + 1, e);
    if (kind == 2) { /* setreuid: the saved id follows a new effective one */
        if (r != none || (e != none && e != old_r)) set_id(base + 2, id(base + 1));
    } else if (s != none) {
        set_id(base + 2, s);
    }
    set_id(base + 3, id(base + 1));
    if (base == RUID) setuid_caps(old_r, old_e, old_s);
    return 0;
}

static long get_ids(int base, uint32_t* r, uint32_t* e, uint32_t* s) {
    *r = id(base);
    *e = id(base + 1);
    *s = id(base + 2);
    return 0;
}

static long set_fs_id(int base, uint32_t v) {
    uint32_t old = id(base + 3);
    /* setfsuid(-1) and setfsgid(-1) query the id, even with CAP_SETUID/SETGID. */
    if (v == (uint32_t) -1) return old;
    if (may_set_ids(base) || one_of(v, base) || v == old) {
        set_id(base + 3, v);
        if (base == RUID) setfsid_caps(old, v);
    }
    return old;
}

/* capget() and capset(): the guest's sets, in the kernel's structures (two 32-bit words of
 * data; version 1 has one). */
#define CAP_VERSION_1 0x19980330u
#define CAP_VERSION_2 0x20071026u
#define CAP_VERSION_3 0x20080522u

struct cap_header {
    uint32_t version;
    int pid; /* 0: this thread; a tid; -1: every thread of the process, for capget */
};

struct cap_data {
    uint32_t effective, permitted, inheritable;
};

/* The words of data @h's version stands for, or 0 for a version the kernel does not know
 * (cap_validate_magic()). */
static int cap_words(const struct cap_header* h) {
    if (h->version == CAP_VERSION_1) return 1;
    if (h->version == CAP_VERSION_2 || h->version == CAP_VERSION_3) return 2;
    return 0;
}

/* capget() and capset() name a thread with @h->pid: 0 is the caller's, and libcap-ng sends
 * the caller's tid (gettid(), not getpid()). Another thread's is a ptrace question, which is
 * not modelled. */
static long cap_thread(const struct cap_header* h) {
    if (h->pid < 0) return -EINVAL;
    return h->pid == 0 || h->pid == (int) sys(NR_gettid, 0, 0, 0, 0) ? 0 : -EPERM;
}

static long do_capget(struct cap_header* h, struct cap_data* d) {
    if (h == 0) return -EFAULT;
    int words = cap_words(h);
    if (words == 0) {
        /* An unknown version: the kernel names version 3 in the header and answers EINVAL —
         * or 0 when no data was asked for, which is how libcap-ng learns the version it may
         * use (capget(header, NULL)). */
        h->version = CAP_VERSION_3;
        return d == 0 ? 0 : -EINVAL;
    }
    if (d == 0) return 0;
    long r = cap_thread(h);
    if (r < 0) return r;
    uint64_t value[CAP_SET_COUNT] = {caps(CAP_EFFECTIVE), caps(CAP_PERMITTED), caps(CAP_INHERITABLE)};
    for (int w = 0; w < words; w++) {
        d[w].effective = (uint32_t) (value[CAP_EFFECTIVE] >> (32 * w));
        d[w].permitted = (uint32_t) (value[CAP_PERMITTED] >> (32 * w));
        d[w].inheritable = (uint32_t) (value[CAP_INHERITABLE] >> (32 * w));
    }
    return 0;
}

/* cap_capset(): the permitted set only shrinks, the effective one stays within it, and
 * the inheritable one within the old inheritable or permitted (CAP_SETPCAP lifts that). */
static long do_capset(const struct cap_header* h, const struct cap_data* d) {
    if (h == 0) return -EFAULT;
    int words = cap_words(h);
    if (words == 0) return -EINVAL;
    long r = cap_thread(h);
    if (r < 0) return r;
    if (d == 0) return -EFAULT;
    uint64_t set[CAP_SET_COUNT] = {0, 0, 0};
    for (int w = 0; w < words; w++) {
        set[CAP_EFFECTIVE] |= (uint64_t) d[w].effective << (32 * w);
        set[CAP_PERMITTED] |= (uint64_t) d[w].permitted << (32 * w);
        set[CAP_INHERITABLE] |= (uint64_t) d[w].inheritable << (32 * w);
    }
    uint64_t old_permitted = caps(CAP_PERMITTED), old_inheritable = caps(CAP_INHERITABLE);
    if (!capable(CAP_SETPCAP) && (set[CAP_INHERITABLE] & ~(old_inheritable | old_permitted))) return -EPERM;
    if (set[CAP_PERMITTED] & ~old_permitted) return -EPERM;
    if (set[CAP_EFFECTIVE] & ~(set[CAP_PERMITTED] & CAP_ALL)) return -EPERM;
    for (int i = 0; i < CAP_SET_COUNT; i++) set_caps(i, set[i] & CAP_ALL);
    return 0;
}

static long do_prctl(const uint64_t* x) {
    switch ((int) x[0]) {
    case PR_GET_AUXV: {
        /* Ubuntu's uutils reads AT_EXECFN here. Let the kernel check the
         * arguments and buffer, and preserve its padded size and errors. */
        long r = sys6(NR_prctl, PR_GET_AUXV, x[1], x[2], x[3], x[4], 0);
        if (r <= 0) return r;
        size_t bytes;
        const void* auxv = guest_auxv(&bytes);
        if (bytes > (size_t) r) bytes = r;
        if (bytes > x[2]) bytes = x[2];
        if (bytes) memcpy((void*) x[1], auxv, bytes);
        return r;
    }
    case PR_GET_KEEPCAPS:
        return (cfg.securebits & SECBIT_KEEP_CAPS) != 0;
    case PR_SET_KEEPCAPS:
        if (x[1] > 1) return -EINVAL;
        if (cfg.securebits & SECBIT_KEEP_CAPS_LOCKED) return -EPERM;
        if (x[1]) cfg.securebits |= SECBIT_KEEP_CAPS;
        else cfg.securebits &= ~SECBIT_KEEP_CAPS;
        return 0;
    case PR_GET_SECUREBITS:
        return cfg.securebits;
    case PR_SET_SECUREBITS: {
        uint32_t bits = (uint32_t) x[1];
        /* A locked bit does not change, a lock does not come off, an unknown bit is no bit,
         * and all of it needs CAP_SETPCAP (the sendmail bug). */
        if ((bits & ~(SECBITS_BITS | SECBITS_LOCKS)) || (cfg.securebits & SECBITS_LOCKS & ~bits) ||
            (((cfg.securebits & SECBITS_LOCKS) >> 1) & (cfg.securebits ^ bits)) || !capable(CAP_SETPCAP))
            return -EPERM;
        cfg.securebits = bits;
        return 0;
    }
    }
    return -ENOSYS;
}

/* What an exec gives the new image: Linux computes it from the new ids and the bounding
 * set, since no file Burrow runs has file capabilities (cap_bprm_creds_from_file()). */
static void exec_credentials(struct exec_state* next, uint32_t mode) {
    for (int i = 0; i < ID_COUNT; i++) next->ids[i] = id(i);
    /* A set-id file the session owns shows as root's (fake_owner()). */
    if (mode & S_ISUID) next->ids[EUID] = next->ids[SUID] = next->ids[FSUID] = 0;
    if (mode & S_ISGID) next->ids[EGID] = next->ids[SGID] = next->ids[FSGID] = 0;
    int root = next->ids[EUID] == 0 || next->ids[RUID] == 0;
    next->caps[CAP_PERMITTED] = root ? CAP_ALL : 0;
    next->caps[CAP_EFFECTIVE] = next->ids[EUID] == 0 ? CAP_ALL : 0;
    next->caps[CAP_INHERITABLE] = caps(CAP_INHERITABLE);
    next->securebits = cfg.securebits & ~SECBIT_KEEP_CAPS;
}

/* -- Signals ------------------------------------------------------------------------- */

static struct ksigaction guest_sigsys; /* the guest's SIGSYS disposition */

#define SIGSYS_BIT (1ull << (SIGSYS - 1))

static long do_sigaction(long sig, const struct ksigaction* act, struct ksigaction* old, long size) {
    if (sig == SIGSYS) {
        struct ksigaction previous = guest_sigsys;
        if (act != 0) guest_sigsys = *act;
        if (old != 0) *old = previous;
        return 0;
    }
    struct ksigaction mine;
    if (act != 0) {
        mine = *act;
        mine.mask &= ~SIGSYS_BIT;
        act = &mine;
    }
    return sys(NR_rt_sigaction, sig, act, old, size);
}

/* The handler's return restores the mask saved in the signal frame, @mask:
 * the change goes there (to the thread, it would be undone). */
static long do_sigprocmask(uint64_t* mask, long how, const uint64_t* set, uint64_t* old, long size) {
    if (size != 8) return -EINVAL;
    uint64_t now = *mask;
    if (set != 0) {
        if (how == 0 /* SIG_BLOCK */) now |= *set;
        else if (how == 1 /* SIG_UNBLOCK */) now &= ~*set;
        else if (how == 2 /* SIG_SETMASK */) now = *set;
        else return -EINVAL;
        now &= ~(SIGSYS_BIT | 1ull << (9 - 1) /* SIGKILL */ | 1ull << (19 - 1) /* SIGSTOP */);
    }
    if (old != 0) *old = *mask;
    *mask = now;
    return 0;
}

/* sigsuspend() and the waits that take a mask (ppoll, pselect6, epoll_pwait,
 * epoll_pwait2) block it for their length, and the signals they let in run
 * with it: a JavaScriptCore thread suspended by SIGPWR waits in sigsuspend()
 * with all but the resume signal blocked, and the resume handler's trapped
 * rt_sigreturn killed it. Their masks are filtered too; the call blocks here,
 * guest signals open (on_our_stack()). */
static long wait_masked(long nr, const uint64_t* x) {
    uint64_t mask;
    if (nr == NR_rt_sigsuspend) {
        if (x[1] != 8) return -EINVAL;
        mask = *(const uint64_t*) x[0] & ~SIGSYS_BIT;
        return sys(NR_rt_sigsuspend, &mask, 8, 0, 0);
    }
    if (nr == NR_pselect6) {
        const uint64_t* data = (const uint64_t*) x[5]; /* {sigmask, size} */
        uint64_t mine[2] = {data[0], data[1]};
        if (mine[0] != 0 && mine[1] == 8) {
            mask = *(const uint64_t*) mine[0] & ~SIGSYS_BIT;
            mine[0] = (uint64_t) &mask;
        }
        return sys6(nr, (long) x[0], (long) x[1], (long) x[2], (long) x[3], (long) x[4], (long) mine);
    }
    int arg = nr == NR_ppoll ? 3 : 4; /* the mask, then its size */
    uint64_t a[6] = {x[0], x[1], x[2], x[3], x[4], x[5]};
    if (a[arg] != 0 && a[arg + 1] == 8) {
        mask = *(const uint64_t*) a[arg] & ~SIGSYS_BIT;
        a[arg] = (uint64_t) &mask;
    }
    return sys6(nr, (long) a[0], (long) a[1], (long) a[2], (long) a[3], (long) a[4], (long) a[5]);
}

/* Records the inet socket behind @fd for /proc/net (netstat.c); defined below the foreign-trap
 * handler, which records an accept() hand-written by a guest (Xwayland) too. */
static void record_socket(long fd, const char* addr, long length, int connecting);

/* A SIGSYS that is not ours: the guest's own filters (Firefox's sandbox),
 * Android's, or a kill(). */
static void foreign(int sig, struct ksiginfo* info, struct kucontext* uc) {
    uintptr_t h = guest_sigsys.handler;
    if (info->code == SYS_SECCOMP && info->errno_ == 0) {
        /* Android's app policy traps with a bare SECCOMP_RET_TRAP. */
        uint64_t* x = uc->mcontext.regs;
        switch (info->syscall) {
        case NR_set_robust_list:
        case NR_get_robust_list:
            /* Android's app policy traps both, so the kernel never keeps the guest's list: answer
             * from the guest's own table, as --robust does. A program that checks its registration
             * back (Steam's IPC aborts with "futex robust_list not initialized by pthreads") gets
             * the head it registered, and glibc's robust mutexes have the list glibc set up. The
             * supervisor's recovery of dead owners' futexes is still --robust's alone. */
            x[0] = (uint64_t) robust_registration(info->syscall, x);
            break;
        case 202: /* accept: apps must use accept4 (Xwayland does not) */
            x[0] = (uint64_t) sys(242 /* accept4 */, x[0], x[1], x[2], 0);
            if ((long) x[0] >= 0 && x[1] != 0 && x[2] != 0)
                record_socket((long) x[0], (const char*) x[1], (long) *(const int*) x[2], 1);
            break;
        case 39:  /* umount2 */
        case 40:  /* mount */
        case 41:  /* pivot_root */
        case 97:  /* unshare */
        case 268: /* setns: as proot, pretend (sandbox helpers carry on) */
            x[0] = 0;
            break;
        default: /* clone3 (glibc falls back to clone), SysV semaphores and queues... */
            x[0] = (uint64_t) -ENOSYS;
        }
    } else if (h > 1) {
        if (guest_sigsys.flags & SA_SIGINFO) {
            ((void (*)(int, struct ksiginfo*, struct kucontext*)) h)(sig, info, uc);
        } else {
            ((void (*)(int)) h)(sig);
        }
    } else if (info->code == SYS_SECCOMP) {
        uc->mcontext.regs[0] = (uint64_t) -ENOSYS;
    } else if (h == 0) {
        /* The default action: die by it. */
        struct ksigaction dfl = {0, 0, 0, 0};
        sys(NR_rt_sigaction, SIGSYS, &dfl, 0, 8);
        sys(NR_tgkill, sys(NR_getpid, 0, 0, 0, 0), sys(NR_gettid, 0, 0, 0, 0), SIGSYS, 0);
    }
}

/* -- Path syscalls ---------------------------------------------------------------------- */

/* Android's shared storage, where the app may do anything with every file
 * (all-files access): its files show as the guest's own, else KIO marks
 * those of other apps unreadable. Its device, found once per process. */
static int on_shared_storage(uint32_t major, uint32_t minor) {
    static uint64_t device = 0; /* major << 32 | minor, 1 if none */
    if (device == 0) {
        struct kstat st;
        uint64_t d = 1;
        if (sys(NR_newfstatat, AT_FDCWD, "/storage/emulated/0", &st, 0) == 0)
            d = (uint64_t) ((st.dev >> 8) & 0xfff) << 32 | ((st.dev & 0xff) | ((st.dev >> 12) & 0xfff00));
        __atomic_store_n(&device, d, __ATOMIC_RELAXED);
    }
    return __atomic_load_n(&device, __ATOMIC_RELAXED) == ((uint64_t) major << 32 | minor);
}

static void fake_stat(long r, struct kstat* st) {
    if (r != 0) return;
    if (kgsl_device(st->mode, st->rdev)) st->rdev = (226u << 8) | 128u;
    if (on_shared_storage((st->dev >> 8) & 0xfff, (st->dev & 0xff) | ((st->dev >> 12) & 0xfff00)))
        st->uid = cfg.real_uid, st->gid = cfg.real_gid;
    fake_owner(&st->uid, &st->gid, st->mode);
}

static void fake_statx(long r, struct kstatx* stx) {
    if (r != 0) return;
    dri_statx(stx);
    uint32_t uid = (stx->mask & STATX_UID) ? stx->uid : ~0u;
    uint32_t gid = (stx->mask & STATX_GID) ? stx->gid : ~0u;
    if (on_shared_storage(stx->dev_major, stx->dev_minor)) uid = cfg.real_uid, gid = cfg.real_gid;
    fake_owner(&uid, &gid, stx->mode);
    if (stx->mask & STATX_UID) stx->uid = uid;
    if (stx->mask & STATX_GID) stx->gid = gid;
}

/* An *at() syscall on the path (@dirfd, @path) with its host path instead. */
#define ON_HOST(follow, call)                                    \
    do {                                                         \
        char host[PATH_MAX];                                     \
        long r_ = host_path(dirfd, path, (follow), host);        \
        return r_ < 0 ? r_ : (call);                             \
    } while (0)

static int empty(const char* path) { return path != 0 && path[0] == 0; }

#define SYSFS_MAGIC 0x62656572
#define CGROUP2_MAGIC 0x63677270

/* statfs(), fstatfs(): a binding of a directory onto /sys is sysfs to the guest
 * (systemd's sd-device refuses other file systems), /sys/fs/cgroup cgroup2. */
static long do_statfs(long nr, const uint64_t* x) {
    char host[PATH_MAX], guest[PATH_MAX];
    long r;
    if (nr == NR_statfs) {
        long dirfd = AT_FDCWD;
        const char* path = (const char*) x[0];
        if ((r = host_path(dirfd, path, 1, host)) < 0) return r;
        if ((r = sys(NR_statfs, host, x[1], 0, 0)) < 0) return r;
    } else {
        if ((r = sys(NR_fstatfs, x[0], x[1], 0, 0)) < 0) return r;
        if (fd_path((long) x[0], host, PATH_MAX) <= 0) return 0;
    }
    long* type = (long*) x[1]; /* f_type, the first field */
    /* /dev/shm, which the app binds a directory of its data volume at: it reports the cap Burrow gives it
     * (shm.c), not the whole phone's storage. */
    if (host[0] == '/' && shm_statfs(host, (void*) x[1])) return 0;
    if (*type == SYSFS_MAGIC || *type == CGROUP2_MAGIC || host[0] != '/' || !guest_sees(host) ||
        host_to_guest(host, guest, PATH_MAX) < 0 || !starts_with(guest, "/sys/"))
        return 0;
    *type = starts_with(guest, "/sys/fs/cgroup") && (guest[14] == 0 || guest[14] == '/') ? CGROUP2_MAGIC : SYSFS_MAGIC;
    return 0;
}

/* The guest program of the Burrow process named by @guest, a /proc/<pid>/...
 * path, read from its state like peer_ids() does; 0 if none (the launcher). */
static long remote_exe(const char* guest, char* out) {
    if (!starts_with(guest, "/proc/")) return 0;
    const char* p = guest + 6;
    long pid = (long) parse_unsigned(&p);
    if (p == guest + 6) return 0;
    struct {
        void* base;
        size_t length;
    } local = {out, PATH_MAX}, remote = {cfg.exe, PATH_MAX};
    if (sys6(NR_process_vm_readv, pid, (long) &local, 1, (long) &remote, 1, 0) != PATH_MAX) return 0;
    out[PATH_MAX - 1] = 0;
    return length_of(out);
}

/* The /proc/<pid>/ entries the kernel answers only to a process that may trace the target --
 * the same uid, or CAP_SYS_PTRACE -- and not just to anyone who can read a directory. */
static const char* const inspected[] = {"exe", "cwd", "root", "environ", "auxv", "maps", "smaps",
                                        "mem", "fd", "fdinfo", "ns", "map_files"};

static int inspected_name(const char* name, long len) {
    for (unsigned i = 0; i < sizeof inspected / sizeof *inspected; i++)
        if ((long) length_of(inspected[i]) == len && memcmp(name, inspected[i], (size_t) len) == 0) return 1;
    return 0;
}

static int peer_ids(long pid, uint32_t* ids);

/* Whether the guest may look at /proc/<pid>/<one of those>.  Burrow resolves them with the ids
 * it itself runs with, and a guest that setuid()ed has left those behind: an unprivileged guest
 * then reads the exe of every process on the host, which Linux never lets it do, and a program
 * that looks around itself (a client composing a report of its machine) sees a machine that is
 * not its own.  The rule applied here is the kernel's -- the caller's fsuid must be one of the
 * target's -- against the target's emulated ids if it is a guest process, its real ones if not. */
static int may_inspect(const char* guest) {
    if (!starts_with(guest, "/proc/")) return 1;
    const char* p = guest + 6;
    long pid = (long) parse_unsigned(&p);
    if (p == guest + 6 || *p != '/' || id(FSUID) == 0) return 1;
    p++;
    long len = 0;
    while (p[len] && p[len] != '/') len++;
    if (len == 4 && memcmp(p, "task", 4) == 0) { /* a thread: the same rule, one component deeper */
        const char* q = p + len;
        if (*q != '/') return 1;
        q++;
        (void) parse_unsigned(&q);
        if (*q != '/') return 1;
        p = q + 1;
        len = 0;
        while (p[len] && p[len] != '/') len++;
    }
    if (!inspected_name(p, len)) return 1;
    uint32_t mine = id(FSUID), ids[ID_COUNT];
    if (peer_ids(pid, ids)) /* a guest process: its emulated ids are what the guest sees */
        return ids[RUID] == mine || ids[EUID] == mine || ids[SUID] == mine || ids[FSUID] == mine;
    char path[32], buf[512];
    char* end = format_unsigned(memcpy(path, "/proc/", 6) + 6, (unsigned long) pid);
    copy(end, 16, "/status");
    long fd = sys(NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 1; /* gone already: the path's own answer will say so */
    long n = sys(NR_read, fd, buf, sizeof(buf) - 1, 0);
    sys(NR_close, fd, 0, 0, 0);
    if (n <= 0) return 1;
    buf[n] = 0;
    const char* u = buf;
    while (*u && !(u[0] == '\n' && starts_with(u + 1, "Uid:"))) u++;
    if (!*u) return 1;
    u += 5; /* "\nUid:" */
    for (int i = 0; i < 4; i++) { /* real, effective, saved, fs */
        while (*u == ' ' || *u == '\t') u++;
        if (*u < '0' || *u > '9') break;
        if ((uint32_t) parse_unsigned(&u) == mine) return 1;
    }
    return 0;
}

static long do_readlink(long dirfd, const char* path, char* buf, long size) {
    if (size <= 0) return -EINVAL;
    if (empty(path)) return sys(NR_readlinkat, dirfd, path, buf, size);
    char guest[PATH_MAX], host[PATH_MAX], target[PATH_MAX];
    if (path == 0) return -EFAULT;
    long r = guest_absolute(dirfd, path, guest);
    if (r < 0) return r;
    if (!may_inspect(guest)) return -EACCES;
    if (proc_self_file(guest, "/exe")) {
        r = copy(target, PATH_MAX, cfg.exe);
    } else {
        long fd;
        r = host_fd(AT_FDCWD, guest, 0, host, &fd);
        if (r < 0) return r;
        if (fd >= 0) {
            r = sys(NR_readlinkat, fd, "", target, PATH_MAX - 1);
            sys(NR_close, fd, 0, 0, 0);
            if (r == -ENOENT) r = -EINVAL; /* older kernels, on no symlink */
        } else {
            r = sys(NR_readlinkat, AT_FDCWD, host, target, PATH_MAX - 1);
        }
        if (r < 0) return r;
        target[r] = 0;
        static const char deleted[] = " (deleted)";
        if (fd < 0 && r > (long) sizeof(deleted) && same(target + r - sizeof(deleted) + 1, deleted)) {
            long n = proc_copy_target(host, target);
            if (n > 0) r = n;
        }
        /* A faked hard link (to its intermediate, not to the file as /proc's fd links) is a file, no symlink. */
        if (l2s_target(target) && r > 5 && target[r - 5] != '.') return -EINVAL;
        /* Another process's exe is Burrow: KWin finds its clients' desktop files by it. */
        long n = same(target, cfg.self) ? remote_exe(guest, target) : 0;
        if (n > 0) r = n;
        else if (target[0] == '/') r = host_to_guest(target, target, PATH_MAX);
    }
    if (r < 0) return r;
    if (r > size) r = size;
    memcpy(buf, target, r);
    return r;
}

static long do_getcwd(char* buf, long size) {
    char host[PATH_MAX], guest[PATH_MAX];
    long r = sys(NR_getcwd, host, PATH_MAX, 0, 0);
    if (r < 0) return r;
    if (!guest_sees(host)) {
        /* Outside the root (a chroot() moved it): as the kernel says it, glibc's getcwd() then fails with ENOENT. */
        static const char unreachable[] = "(unreachable)";
        r = length_of(host);
        if (r + (long) sizeof(unreachable) > PATH_MAX) return -ENAMETOOLONG;
        memcpy(guest, unreachable, sizeof(unreachable) - 1);
        memcpy(guest + sizeof(unreachable) - 1, host, r + 1);
        r += sizeof(unreachable) - 1;
    } else if ((r = host_to_guest(host, guest, PATH_MAX)) < 0) {
        return r;
    }
    if (r + 1 > size) return -ERANGE;
    memcpy(buf, guest, r + 1);
    return r + 1;
}

/* fchownat(): a fake root's chown succeeds on any file it can see. */
static long do_chown(long dirfd, const char* path, long flags) {
    struct kstat st;
    if (empty(path) && (flags & AT_EMPTY_PATH)) return sys(NR_fstat, dirfd, &st, 0, 0);
    ON_HOST(!(flags & AT_SYMLINK_NOFOLLOW), sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW));
}

/* newfstatat() of @path into @st, the last component followed if @follow;
 * @host is the host path. */
static long stat_host(long dirfd, const char* path, int follow, char* host, struct kstat* st) {
    long fd, r = host_fd(dirfd, path, follow, host, &fd);
    if (r < 0) return r;
    if (fd < 0) return sys(NR_newfstatat, AT_FDCWD, host, st, follow ? 0 : AT_SYMLINK_NOFOLLOW);
    r = sys(NR_newfstatat, fd, "", st, AT_EMPTY_PATH);
    sys(NR_close, fd, 0, 0, 0);
    return r;
}

/* Whether @host is one of the files Burrow makes up (a /proc file or a /proc/net one): Android refuses an app
 * the real one, so open(), stat() and access() have to answer for it alike. */
static int made_up(const char* host) { return proc_file(host) >= 0 || netstat_file(host) >= 0; }

/* Whether @path, seen from @dirfd, is one of the phone's cameras (/dev/videoN): its node, or -1. */
static int video_node_of(long dirfd, const char* path) {
    /* A camera always ends in a videoN component. Avoid resolving the
     * descriptor or cwd again on an ordinary negative lookup. Leave any
     * potentially relevant spelling to guest_absolute() and video_node(). */
    if (path && *path && *path != '/') {
        const char* last = path;
        long i = 0;
        for (; i < PATH_MAX && path[i]; ++i)
            if (path[i] == '/') last = path + i + 1;
        if (i == PATH_MAX || !starts_with(last, "video")) return -1;
    }
    char guest[PATH_MAX];
    return guest_absolute(dirfd, path, guest) < 0 ? -1 : video_node(guest);
}

/* Whether the failed lookup @r of @path is one the phone's cameras answer: absent from the guest's /dev, or -
 * Android's /dev also holds the vendor's own video* nodes, whose getattr SELinux refuses, EACCES and not ENOENT -
 * present there and refused. Either way the node the guest sees is Burrow's. */
static int camera_lookup(long r, long dirfd, const char* path) {
    if (r != -ENOENT && r != -EACCES) return -1;
    return video_node_of(dirfd, path);
}

static void fd_links(long fd, long r, struct kstat* st) {
    if (r == 0 && (st->mode & S_IFMT) == S_IFREG && st->nlink == 1)
        st->nlink = l2s_fd_count(fd, st->dev, st->ino);
}

/* stat() and lstat(): a faked hard link shows as its file. The last
 * component is looked at unfollowed first: most are no symlink, and that one
 * call answers both. */
static long do_stat(long dirfd, const char* path, struct kstat* st, long flags) {
    long r;
    if (empty(path) && (flags & AT_EMPTY_PATH)) {
        r = sys(NR_newfstatat, dirfd, path, st, flags);
        fd_links(dirfd, r, st);
    } else {
        char host[PATH_MAX];
        r = stat_host(dirfd, path, 0, host, st);
        int camera = camera_lookup(r, dirfd, path);
        if (camera >= 0 && video_stat(camera, st)) r = 0;
        if (r == -EACCES && made_up(host)) r = proc_stat(st);
        if (r == 0 && (st->mode & S_IFMT) == S_IFLNK && !l2s_stat(host, st) && !(flags & AT_SYMLINK_NOFOLLOW)) {
            r = stat_host(dirfd, path, 1, host, st);
            if (r == 0 && (st->mode & S_IFMT) == S_IFREG && st->nlink == 1) st->nlink = l2s_followed_count(host);
        }
    }
    fake_stat(r, st);
    return r;
}

/* statx() of @path into @stx, with @flags but for following, the last
 * component followed if @follow; @host is the host path. */
static long statx_host(long dirfd, const char* path, int follow, long flags, long mask, char* host,
                       struct kstatx* stx) {
    long fd, r = host_fd(dirfd, path, follow, host, &fd);
    if (r < 0) return r;
    flags &= ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW);
    if (fd < 0) return sys6(NR_statx, AT_FDCWD, (long) host, flags | (follow ? 0 : AT_SYMLINK_NOFOLLOW), mask, (long) stx, 0);
    r = sys6(NR_statx, fd, (long) "", flags | AT_EMPTY_PATH, mask, (long) stx, 0);
    sys(NR_close, fd, 0, 0, 0);
    return r;
}

static long do_statx(long dirfd, const char* path, long flags, long mask, struct kstatx* stx) {
    long r;
    if (empty(path) && (flags & AT_EMPTY_PATH)) {
        r = sys6(NR_statx, dirfd, (long) path, flags, mask | 0x101 /* TYPE | INO */, (long) stx, 0);
        if (r == 0 && (stx->mode & S_IFMT) == S_IFREG && stx->nlink == 1) {
            uint64_t dev = (stx->dev_major << 8) | (stx->dev_minor & 255) | ((stx->dev_minor & ~255u) << 12);
            stx->nlink = l2s_fd_count(dirfd, dev, stx->ino);
        }
    } else {
        char host[PATH_MAX];
        long nofollow = (flags & ~AT_EMPTY_PATH) | AT_SYMLINK_NOFOLLOW;
        r = statx_host(dirfd, path, 0, flags, mask | 1 /* STATX_TYPE */, host, stx);
        int camera = camera_lookup(r, dirfd, path);
        if (camera >= 0 && video_statx(camera, mask, stx)) r = 0;
        if (r == -EACCES && made_up(host)) r = proc_statx(stx);
        if (r == 0 && (stx->mode & S_IFMT) == S_IFLNK && !l2s_statx(host, nofollow, mask, stx) &&
            !(flags & AT_SYMLINK_NOFOLLOW)) {
            r = statx_host(dirfd, path, 1, flags, mask | 1 /* STATX_TYPE */, host, stx);
            if (r == 0 && (stx->mode & S_IFMT) == S_IFREG && stx->nlink == 1) stx->nlink = l2s_followed_count(host);
        }
    }
    fake_statx(r, stx);
    return r;
}

/* A Unix socket address with its path translated into @un; 0 if none to
 * translate. A host path too long for sockaddr_un goes through its directory,
 * opened as *@dir (closed by the caller after the syscall, -1 if none):
 * /proc/self/fd/<dir>/<name>. */
static long socket_address(const char* addr, long length, int follow, void* un, long* un_length, long* dir) {
    struct sockaddr {
        uint16_t family;
        char path[108];
    }* out = un;
    *dir = -1;
    if (addr == 0 || length <= 2 || *(const uint16_t*) addr != AF_UNIX || addr[2] == 0 /* abstract */) return 0;
    char path[109], host[PATH_MAX], guest[PATH_MAX], resolved[PATH_MAX];
    long n = length - 2 < 108 ? length - 2 : 108;
    memcpy(path, addr + 2, n);
    path[n] = 0;
    /* @resolved asked: the host path, given back by getsockname(), names no symlink (path.c's memo would). */
    long r = guest_absolute(AT_FDCWD, path, guest);
    if (r >= 0) r = to_host(guest, follow, host, resolved);
    if (r < 0) return r;
    long h = length_of(host);
    if (h >= 108) {
        long slash = h;
        while (slash > 0 && host[slash] != '/') slash--;
        host[slash] = 0;
        long d = sys(NR_openat, AT_FDCWD, slash ? host : "/", O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
        if (d < 0) return d;
        char* end = format_unsigned((char*) memcpy(out->path, "/proc/self/fd/", 14) + 14, (unsigned long) d);
        if (end - out->path + (h - slash) >= 108) {
            sys(NR_close, d, 0, 0, 0);
            return -ENAMETOOLONG;
        }
        memcpy(end, host + slash, h - slash);
        end[0] = '/';
        end[h - slash] = 0;
        *dir = d;
        h = end + (h - slash) - out->path;
    } else {
        memcpy(out->path, host, h + 1);
    }
    out->family = AF_UNIX;
    *un_length = 2 + h + 1;
    return 1;
}

/* The guest's nameserver, 127.0.0.53:53, becomes the DNS proxy given with
 * -d (on 127.0.0.1) in @out: on Android, the app's, so that Android resolves. */
static int dns_address(const char* addr, long length, char* out) {
    static const char nameserver[6] = {0, 53, 127, 0, 0, 53}; /* port and address, big-endian */
    if (cfg.dns_port == 0 || addr == 0 || length < 8 || *(const uint16_t*) addr != AF_INET ||
        memcmp(addr + 2, nameserver, 6) != 0)
        return 0;
    memset(out, 0, 16);
    memcpy(out, addr, 2);
    out[2] = (char) (cfg.dns_port >> 8);
    out[3] = (char) cfg.dns_port;
    out[4] = 127, out[7] = 1;
    return 1;
}

/* bind() on a Unix socket path, connect() on one or to the nameserver. */
static long do_socket_path(long nr, long fd, const char* addr, long length) {
    char un[110];
    long un_length, dir;
    if (nr == NR_connect && dns_address(addr, length, un)) return waiting(nr, fd, (long) un, 16, 0, 0, 0);
    long r = socket_address(addr, length, nr == NR_connect, un, &un_length, &dir);
    if (r < 0) return r;
    if (r == 0) return nr == NR_connect ? waiting(nr, fd, (long) addr, length, 0, 0, 0) : sys(nr, fd, addr, length, 0);
    r = nr == NR_connect ? waiting(nr, fd, (long) un, un_length, 0, 0, 0) : sys(nr, fd, un, un_length, 0);
    if (dir >= 0) sys(NR_close, dir, 0, 0, 0);
    return r;
}

struct kmsghdr {
    void* name;
    uint32_t namelen;
    void* iov;
    size_t iovlen;
    void* control;
    size_t controllen;
    int flags;
};

#define MSG_DONTWAIT 0x40
#define MSG_WAITALL 0x100
#define O_NONBLOCK 04000

long waiting(long nr, long a, long b, long c, long d, long e, long f);

/* Whether a call on the socket @fd with @flags waits when it cannot go on. */
static int socket_waits(long fd, long flags) {
    return !(flags & MSG_DONTWAIT) && !(sys(NR_fcntl, fd, 3 /* F_GETFL */, 0, 0) & O_NONBLOCK);
}

/* sendmsg() that lets the guest's signals in only if it has to wait: first
 * without waiting, then what a stream socket did not take. */
static long send_message(long fd, const struct kmsghdr* m, long flags) {
    long r = sys(NR_sendmsg, fd, m, flags | MSG_DONTWAIT, 0);
    if (r == -EAGAIN) return socket_waits(fd, flags) ? waiting(NR_sendmsg, fd, (long) m, flags, 0, 0, 0) : r;
    if (r < 0 || m == 0 || m->iovlen > 64 || !socket_waits(fd, flags)) return r;
    struct { char* base; size_t length; } rest[64];
    const struct { char* base; size_t length; }* iov = m->iov;
    size_t skip = (size_t) r, n = 0;
    for (size_t i = 0; i < m->iovlen; i++) {
        if (skip >= iov[i].length) { skip -= iov[i].length; continue; }
        rest[n].base = iov[i].base + skip, rest[n].length = iov[i].length - skip;
        skip = 0, n++;
    }
    if (n == 0) return r;
    struct kmsghdr more = {m->name, m->namelen, rest, n, 0, 0, 0}; /* the control data went with the first part */
    long w = waiting(NR_sendmsg, fd, (long) &more, flags, 0, 0, 0);
    return w < 0 ? r : r + w;
}

/* sendmsg(): SCM_CREDENTIALS must carry the real ids (D-Bus and X11 clients
 * send their own, which are fake), and a datagram's destination path the
 * host's. */
static long do_sendmsg(long fd, const struct kmsghdr* m, long flags) {
    struct kmsghdr copy;
    char control[1024], un[110];
    int changed = 0;
    long dir = -1;
    if (m != 0 && m->control != 0 && m->controllen >= 16 && m->controllen <= sizeof(control)) {
        for (size_t at = 0; at + 16 <= m->controllen;) {
            const char* c = (const char*) m->control + at;
            size_t length = *(const size_t*) c;
            if (length < 16 || at + length > m->controllen) break;
            if (*(const int*) (c + 8) == 1 /* SOL_SOCKET */ && *(const int*) (c + 12) == 2 /* SCM_CREDENTIALS */ &&
                length >= 16 + 12) {
                if (!changed) {
                    memcpy(control, m->control, m->controllen);
                    copy = *m;
                    copy.control = control;
                    changed = 1;
                }
                uint32_t* cred = (uint32_t*) (control + at + 16); /* pid, uid, gid */
                cred[1] = cfg.real_uid;
                cred[2] = cfg.real_gid;
            }
            at += (length + 7) & ~(size_t) 7;
        }
    }
    if (m != 0 && m->name != 0 && dns_address(m->name, m->namelen, un)) {
        if (!changed) copy = *m, changed = 1;
        copy.name = un;
        copy.namelen = 16;
    } else if (m != 0 && m->name != 0) {
        long un_length;
        long r = socket_address(m->name, m->namelen, 1, un, &un_length, &dir);
        if (r < 0) return r;
        if (r > 0) {
            if (!changed) copy = *m, changed = 1;
            copy.name = un;
            copy.namelen = (uint32_t) un_length;
        }
    }
    long r = send_message(fd, changed ? &copy : m, flags);
    if (dir >= 0) sys(NR_close, dir, 0, 0, 0);
    return r;
}

/* sendto() to @to, as send_message(). */
/* A network namespace of its own, pretended like the others (see do_unshare()):
 * the host's loopback stays, already up. bwrap --unshare-net (Glycin's image
 * loaders, behind every GTK file manager) brings "lo" up over a route netlink
 * socket, which Android refuses an app to bind or send on: netlink.c answers
 * those, and in a pretended namespace it only acknowledges the requests that
 * would change it. exec() forgets it. */
static int own_network;

int network_pretends(void) { return own_network; }

/* The app's own servers on the phone's loopback: its web server (47150), the
 * receiver ("share to computer", 7892) and adbd (5555). The guest shares
 * Android's loopback - that is what makes a Linux server visible on the phone -
 * so without a policy a program in the guest can drive them. Refused unless the
 * session was started with --allow-app-ports (MANUAL.md, SECURITY.md). */
static int app_loopback_port(const char* addr, long length) {
    if (addr == 0 || length < 8) return 0;
    uint32_t port = (uint32_t) (((uint8_t) addr[2] << 8) | (uint8_t) addr[3]);
    if (port != 47150 && port != 7892 && port != 5555) return 0;
    if (*(const uint16_t*) addr == AF_INET) return ((const uint8_t*) addr)[4] == 127;
    if (*(const uint16_t*) addr == AF_INET6 && length >= 24) {
        static const uint8_t loop[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        return memcmp(addr + 8, loop, 16) == 0;
    }
    return 0;
}

/* Records the inet socket behind @fd for /proc/net (netstat.c): the peer's
 * endpoint when connecting, the bound one (a listener) otherwise. */
static void record_socket(long fd, const char* addr, long length, int connecting) {
    if (addr == 0 || length < 8) return;
    uint16_t family = *(const uint16_t*) addr;
    uint32_t port = (uint32_t) (((uint8_t) addr[2] << 8) | (uint8_t) addr[3]);
    if (family == AF_INET) netstat_add(fd, connecting ? addr + 4 : 0, connecting ? port : 0);
    else if (family == AF_INET6 && length >= 24) netstat_add(fd, connecting ? addr + 8 : 0, connecting ? port : 0);
}

static long send_to(const uint64_t* x, const char* to, long to_length) {
    long fd = (long) x[0], size = (long) x[2], flags = (long) x[3];
    long r = sys6(NR_sendto, fd, (long) x[1], size, flags | MSG_DONTWAIT, (long) to, to_length);
    if (r == -EAGAIN) return socket_waits(fd, flags) ? waiting(NR_sendto, fd, (long) x[1], size, flags, (long) to, to_length) : r;
    if (r < 0 || r >= size || !socket_waits(fd, flags)) return r;
    long w = waiting(NR_sendto, fd, (long) x[1] + r, size - r, flags, (long) to, to_length);
    return w < 0 ? r : r + w;
}

static long do_sendto(const uint64_t* x) {
    char un[110];
    long un_length, dir;
    if (dns_address((const char*) x[4], (long) x[5], un)) return send_to(x, un, 16);
    long r = socket_address((const char*) x[4], (long) x[5], 1, un, &un_length, &dir);
    if (r < 0) return r;
    if (r == 0) return send_to(x, (const char*) x[4], (long) x[5]);
    r = send_to(x, un, un_length);
    if (dir >= 0) sys(NR_close, dir, 0, 0, 0);
    return r;
}

/* recvfrom(): answers of the DNS proxy come from the nameserver, else
 * resolvers (glibc's, c-ares) drop them. */
static long do_recvfrom(const uint64_t* x) {
    /* Without waiting first; MSG_WAITALL would take a part of what it is to wait for. */
    long r;
    if (x[3] & MSG_WAITALL) {
        r = socket_waits((long) x[0], (long) x[3])
                ? waiting(NR_recvfrom, (long) x[0], (long) x[1], (long) x[2], (long) x[3], (long) x[4], (long) x[5])
                : sys6(NR_recvfrom, (long) x[0], (long) x[1], (long) x[2], (long) x[3], (long) x[4], (long) x[5]);
    } else {
        r = sys6(NR_recvfrom, (long) x[0], (long) x[1], (long) x[2], (long) x[3] | MSG_DONTWAIT, (long) x[4], (long) x[5]);
        if (r == -EAGAIN && socket_waits((long) x[0], (long) x[3]))
            r = waiting(NR_recvfrom, (long) x[0], (long) x[1], (long) x[2], (long) x[3], (long) x[4], (long) x[5]);
    }
    char* from = (char*) x[4];
    /* An answer of netlink.c's comes from the kernel, not from our socket's name. */
    if (r >= 0 && from != 0 && x[5] != 0 && *(const uint32_t*) x[5] == 12) netlink_name(from, 12, 0);
    if (r < 0 || cfg.dns_port == 0 || from == 0 || x[5] == 0 || *(const uint32_t*) x[5] < 8 ||
        *(const uint16_t*) from != AF_INET)
        return r;
    static const char proxy_address[4] = {127, 0, 0, 1};
    if ((((unsigned char) from[2] << 8) | (unsigned char) from[3]) == cfg.dns_port &&
        memcmp(from + 4, proxy_address, 4) == 0) {
        from[2] = 0, from[3] = 53;
        from[7] = 53;
    }
    return r;
}

/* getsockname(), getpeername(): a Unix socket's host path becomes the guest's. */
static long do_sockname(long nr, long fd, char* addr, uint32_t* length) {
    char a[129];
    uint32_t n = sizeof(a) - 1;
    long r = sys(nr, fd, a, &n, 0);
    if (r < 0) return r;
    if (n > 2 && n < sizeof(a) && *(const uint16_t*) a == AF_UNIX && a[2] == '/') {
        char guest[PATH_MAX];
        a[n] = 0;
        long g = host_to_guest(a + 2, guest, sizeof(guest));
        if (g >= 0 && g < 108) {
            memcpy(a + 2, guest, g + 1);
            n = (uint32_t) (2 + g + 1);
        }
    }
    if (length == 0) return -EFAULT;
    /* One of netlink.c's sockets: its name as the netlink address the guest bound. */
    netlink_name(a, n, nr == NR_getsockname);
    memcpy(addr, a, *length < n ? *length : n);
    *length = n;
    return 0;
}

static int burrow_process(long pid) {
    char link[48] = "/proc/", exe[512];
    char* end = format_unsigned(link + 6, (unsigned long) pid);
    memcpy(end, "/exe", 5);
    long n = sys(NR_readlinkat, AT_FDCWD, link, exe, sizeof(exe) - 1);
    if (n <= 0) return 0;
    exe[n] = 0;
    return same(exe, cfg.self);
}

/* The emulated ids of Burrow process @pid, read where Burrow keeps them:
 * its image is at the same address in every process. */
static int peer_ids(long pid, uint32_t* ids) {
    if (!burrow_process(pid)) return 0;
    struct {
        void* base;
        size_t length;
    } local = {ids, sizeof(cfg.ids)}, remote = {cfg.ids, sizeof(cfg.ids)};
    return sys6(NR_process_vm_readv, pid, (long) &local, 1, (long) &remote, 1, 0) == (long) sizeof(cfg.ids);
}

/* A reader of /proc/<pid>/status needs that process's groups and capabilities
 * as well as its ids. Leave the kernel's lines alone for an unknown peer. */
int status_credentials(long pid, struct status_credentials* out) {
    if (pid == sys(NR_getpid, 0, 0, 0, 0)) {
        for (int i = 0; i < ID_COUNT; i++) out->ids[i] = id(i);
        for (int i = 0; i < CAP_SET_COUNT; i++) out->caps[i] = caps(i);
        out->group_count = cfg.group_count;
        memcpy(out->groups, cfg.groups, sizeof(cfg.groups));
    } else {
        if (!burrow_process(pid)) return 0;
        struct {
            void* base;
            size_t length;
        } local[] = {{out->ids, sizeof(out->ids)}, {out->caps, sizeof(out->caps)},
                     {out->groups, sizeof(out->groups)}, {&out->group_count, sizeof(out->group_count)}},
          remote[] = {{cfg.ids, sizeof(cfg.ids)}, {cfg.caps, sizeof(cfg.caps)},
                      {cfg.groups, sizeof(cfg.groups)}, {&cfg.group_count, sizeof(cfg.group_count)}};
        long length = sizeof(cfg.ids) + sizeof(cfg.caps) + sizeof(cfg.groups) + sizeof(cfg.group_count);
        if (sys6(NR_process_vm_readv, pid, (long) local, 4, (long) remote, 4, 0) != length) return 0;
    }
    return (unsigned) out->group_count <= MAX_GROUPS;
}

/* getsockopt(SO_PEERCRED): the peer's real ids become its fake ones, root's
 * when they cannot be read. */
static long do_peercred(const uint64_t* x) {
    long r = sys6(NR_getsockopt, (long) x[0], (long) x[1], (long) x[2], (long) x[3], (long) x[4], 0);
    if (r < 0 || x[1] != 1 /* SOL_SOCKET */ || x[4] == 0 || *(const uint32_t*) x[4] < 12) return r;
    uint32_t* cred = (uint32_t*) x[3]; /* pid, uid, gid */
    uint32_t ids[ID_COUNT];
    int known = peer_ids(cred[0], ids);
    if (cred[1] == cfg.real_uid) cred[1] = known ? ids[EUID] : 0;
    if (cred[2] == cfg.real_gid) cred[2] = known ? ids[EGID] : 0;
    return r;
}

/* DRM_IOCTL_VERSION: the guest's render node is KGSL, which knows no DRM
 * ioctl, and Chromium's GPU process dies without a version. KGSL answers as
 * "kgsl": Mesa's loader is told its driver (zink), Turnip's msm probe skips
 * any name but "msm". */
/* TCGETS2 and friends, done with the old ioctls: Android's ioctl allow-list
 * for app terminals lacks them, so isatty() of a recent glibc gets EACCES. A
 * struct termios2 is a struct termios (36 bytes) and two speeds. */
static long do_termios2(const uint64_t* x) {
    static const uint32_t low[16] = {0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400};
    static const uint32_t high[16] = {0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000,
                                      1500000, 2000000, 2500000, 3000000, 3500000, 4000000};
    char t[44];
    uint32_t cmd = (uint32_t) x[1];
    if (cmd == TCGETS2) {
        long r = sys(NR_ioctl, x[0], TCGETS, t, 0);
        if (r < 0) return r;
        uint32_t cflag;
        memcpy(&cflag, t + 8, 4);
        uint32_t speed = ((cflag & 010000) ? high : low)[cflag & 017];
        memcpy(t + 36, &speed, 4);
        memcpy(t + 40, &speed, 4);
        memcpy((void*) x[2], t, 44);
        return 0;
    }
    memcpy(t, (const void*) x[2], 44);
    if (cmd == TCSETS2) return sys(NR_ioctl, x[0], TCSETS, t, 0);
    return waiting(NR_ioctl, (long) x[0], cmd == TCSETSW2 ? TCSETSW : TCSETSF, (long) t, 0, 0, 0); /* drains first */
}

/* The interface ioctls (if_nametoindex(), getifaddrs() helpers): Android's
 * SELinux allows an app these on an internet socket only, and glibc asks on a
 * Unix one where it can. Asked again on a socket that may. */
static long do_interface(const uint64_t* x) {
    long r = sys(NR_ioctl, x[0], x[1], x[2], 0);
    if (r != -EACCES) return r;
    long s = sys(NR_socket, 2 /* AF_INET */, 2 /* SOCK_DGRAM */ | O_CLOEXEC, 0, 0);
    if (s < 0) return r;
    long again = sys(NR_ioctl, s, x[1], x[2], 0);
    sys(NR_close, s, 0, 0, 0);
    return again;
}

static long do_drm_version(const uint64_t* x) {
    long r = sys(NR_ioctl, x[0], x[1], x[2], 0);
    if (r != -25 /* ENOTTY */ && r != -EINVAL) return r;
    struct kstat st;
    if (sys(NR_fstat, x[0], &st, 0, 0) < 0 || !kgsl_device(st.mode, st.rdev)) return r;
    struct drm_version {
        int major, minor, patchlevel;
        size_t name_length;
        char* name;
        size_t date_length;
        char* date;
        size_t desc_length;
        char* desc;
    }* v = (struct drm_version*) x[2];
    if (v == 0) return -EFAULT;
    static const char* const strings[] = {"kgsl", "20260101", "Qualcomm KGSL (Burrow)"};
    size_t* lengths[] = {&v->name_length, &v->date_length, &v->desc_length};
    char* buffers[] = {v->name, v->date, v->desc};
    v->major = 1, v->minor = 0, v->patchlevel = 0;
    for (int i = 0; i < 3; i++) {
        size_t length = (size_t) length_of(strings[i]);
        if (buffers[i] != 0) memcpy(buffers[i], strings[i], *lengths[i] < length ? *lengths[i] : length);
        *lengths[i] = length;
    }
    return 0;
}

/* -- execve ------------------------------------------------------------------------------ */

static void* map(long size) {
    long p = sys6(NR_mmap, 0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p < 0 && p > -4096 ? 0 : (void*) p;
}

/* Reads "#!interpreter [argument]" from @head (@n bytes). Returns 1 with the
 * strings cut in place, 0 if it is no script. */
static int shebang(char* head, long n, char** interpreter, char** argument) {
    if (n < 2 || head[0] != '#' || head[1] != '!') return 0;
    long i = 2, end = 2;
    while (end < n && head[end] != '\n') end++;
    head[end < n ? end : n - 1] = 0;
    while (head[i] == ' ' || head[i] == '\t') i++;
    *interpreter = head + i;
    while (head[i] && head[i] != ' ' && head[i] != '\t') i++;
    *argument = 0;
    if (head[i]) {
        head[i++] = 0;
        while (head[i] == ' ' || head[i] == '\t') i++;
        if (head[i]) {
            *argument = head + i;
            long last = length_of(head + i) - 1;
            while (last >= 0 && (head[i + last] == ' ' || head[i + last] == '\t')) head[i + last--] = 0;
        }
    }
    return **interpreter != 0;
}

/* The loader and an x86 interpreter take one file each across execve(). */
static long failed(long prog_fd, long exec_fd, long r) {
    if (prog_fd >= 0) sys(NR_close, prog_fd, 0, 0, 0);
    if (exec_fd >= 0) sys(NR_close, exec_fd, 0, 0, 0);
    return r;
}

long emulate_execve(long dirfd, const char* path, char* const* argv, char* const* envp, long flags) {
    union {
        char guest[PATH_MAX];
        char* vector[PATH_MAX / sizeof(char*)];
    } scratch;
    char *guest = scratch.guest, host[PATH_MAX], resolved[PATH_MAX];
    char heads[4][256];
    /* argv's head after the scripts' interpreters: at each level the kernel
     * runs "interpreter [argument] file args[1..]". */
    const char* head[12];
    int head_count = 1;
    const char* file = path;
    long r;
    if (path == 0) return -EFAULT;
    head[0] = argv != 0 ? argv[0] : 0;
    if (empty(path) && (flags & AT_EMPTY_PATH)) {
        r = fd_path((int) dirfd, host, PATH_MAX);
        if (r < 0) return -EBADF;
        r = host_to_guest(host, guest, PATH_MAX);
    } else {
        if (path[0] == 0) return -ENOENT;
        r = guest_absolute(dirfd, path, guest);
    }
    if (r < 0) return r;
    /* The process name: the base name of the file execve() was given. */
    char name[16];
    const char* b = guest;
    for (const char* p = guest; *p; p++)
        if (*p == '/' && p[1]) b = p + 1;
    long l = 0;
    while (b[l] && b[l] != '/' && l < 15) name[l] = b[l], l++;
    name[l] = 0;
    uint32_t set_ids_mode = 0; /* S_ISUID (a file the session owns, see setuid_file()) and S_ISGID of the file
                               * itself: scripts' are ignored, as by Linux */
    long prog_fd = -1, exec_fd = -1;
    for (int depth = 0;; depth++) {
        struct kstat st;
        r = to_host(guest, !(flags & AT_SYMLINK_NOFOLLOW), host, resolved);
        if (r >= 0) r = sys(NR_newfstatat, AT_FDCWD, host, &st, 0);
        /* -x names an interpreter that is not installed (yet): as with none. */
        if (r < 0) return failed(prog_fd, exec_fd, exec_fd >= 0 && r == -ENOENT ? -ENOEXEC : r);
        if ((st.mode & S_IFMT) != S_IFREG) return failed(prog_fd, exec_fd, -EACCES);
        if (depth == 0) set_ids_mode = st.mode & (S_ISGID | (setuid_file(st.mode, st.uid) ? S_ISUID : 0));
        r = sys(NR_faccessat, AT_FDCWD, host, X_OK, 0);
        if (r < 0) return failed(prog_fd, exec_fd, r);
        long fd = sys(NR_openat, AT_FDCWD, host, O_RDONLY, 0); /* no O_CLOEXEC: it crosses the execve() */
        if (fd < 0) return failed(prog_fd, exec_fd, fd);
        prog_fd = fd;
        char* h = heads[depth];
        long n = sys(NR_pread64, fd, h, sizeof(heads[0]) - 1, 0);
        if (n < 0) return failed(prog_fd, exec_fd, n);
        h[n] = 0;
        if (n >= 20 && h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F') {
            uint16_t machine = *(uint16_t*) (h + 18);
            if (h[4] == 2 /* ELFCLASS64 */ && machine == 183 /* EM_AARCH64 */) break;
            int x86 = (h[4] == 2 && machine == 62 /* EM_X86_64 */) || (h[4] == 1 && machine == 3 /* EM_386 */);
            if (!x86 || !cfg.x86[0] || exec_fd >= 0) return failed(prog_fd, exec_fd, -ENOEXEC);
            if (depth == 3) return failed(prog_fd, exec_fd, -ELOOP);
            /* As binfmt_misc with flags "POC" (FEX's): "interpreter file argv[0] args[1..]",
             * the file open in AT_EXECFD, the file's set-ids. */
            exec_fd = prog_fd;
            prog_fd = -1;
            memmove(head + 2, head, head_count * sizeof(*head));
            head[0] = cfg.x86;
            head[1] = file;
            head_count += 2;
            file = cfg.x86;
            flags &= ~AT_SYMLINK_NOFOLLOW;
            r = guest_absolute(AT_FDCWD, cfg.x86, guest);
            if (r < 0) return failed(prog_fd, exec_fd, r);
            continue;
        }
        char *interpreter, *argument;
        if (!shebang(h, n, &interpreter, &argument)) return failed(prog_fd, exec_fd, -ENOEXEC);
        if (depth == 3) return failed(prog_fd, exec_fd, -ELOOP);
        /* Only the script's name and shebang survive resolution. Free its slot
         * before opening the interpreter, including when -x itself is a script. */
        sys(NR_close, prog_fd, 0, 0, 0);
        prog_fd = -1;
        const char* rest[12];
        int rest_count = head_count - 1;
        memcpy(rest, head + 1, rest_count * sizeof(*rest));
        head_count = 0;
        head[head_count++] = interpreter;
        if (argument) head[head_count++] = argument;
        head[head_count++] = file;
        memcpy(head + head_count, rest, rest_count * sizeof(*rest));
        head_count += rest_count;
        file = interpreter;
        flags &= ~AT_SYMLINK_NOFOLLOW;
        r = guest_absolute(AT_FDCWD, interpreter, guest);
        if (r < 0) return failed(prog_fd, exec_fd, r);
        set_ids_mode = 0;
    }

    long argc = 0, envc = 0;
    while (argv != 0 && argv[argc] != 0) argc++;
    while (envp != 0 && envp[envc] != 0) envc++;

    struct exec_state next = {.exe = resolved, .host_exe = host, .name = name, .prog_fd = prog_fd, .exec_fd = exec_fd,
                              .execfn = path, .exec_dirfd = (int) dirfd};
    exec_credentials(&next, set_ids_mode);

    /* Most argv/envp pointer vectors and the BURROW variable fit in the
     * scratch space used for the path above. Retain the full mmap fallback
     * for large environments and sessions with hundreds of bindings. */
    long words = head_count + argc + envc + 3;
    long bytes = words * (long) sizeof(char*);
    long size = bytes + 4 * PATH_MAX + MAX_BINDS * 800 + 160;
    char** block = scratch.vector;
    r = -E2BIG;
    if (bytes + 7 < PATH_MAX)
        r = encode_config((char*) block + bytes + 7, PATH_MAX - bytes - 7, &next);
    if (r == -E2BIG) {
        block = map(size);
        if (!block) return failed(prog_fd, exec_fd, -ENOMEM);
        r = encode_config((char*) block + bytes + 7, size - bytes - 7, &next);
    }
    if (r < 0) {
        if (block != scratch.vector) sys(NR_munmap, block, size, 0, 0);
        return failed(prog_fd, exec_fd, r);
    }
    char* state = (char*) (block + words);
    memcpy(state, "BURROW=", 7);
    char** new_argv = block;
    long a = 0;
    for (int i = 0; i < head_count; i++)
        if (head[i] != 0) new_argv[a++] = (char*) head[i];
    for (long i = 1; i < argc; i++) new_argv[a++] = argv[i];
    new_argv[a++] = 0;
    char** new_envp = new_argv + a;
    long e = 0;
    for (long i = 0; i < envc; i++)
        if (!starts_with(envp[i], "BURROW=")) new_envp[e++] = envp[i];
    new_envp[e++] = state;
    new_envp[e] = 0;
    r = sys(NR_execve, cfg.self, new_argv, new_envp, 0);
    if (block != scratch.vector) sys(NR_munmap, block, size, 0, 0);
    return failed(prog_fd, exec_fd, r);
}

/* openat()/openat2() of @host; @a and @b are the call's third and fourth
 * arguments. Root opens files whatever their mode: when the fake root is
 * refused a file of the app's, it gets the permission it lacks for the time
 * of the open, as proot lends u+rw. */
/* Root writes into read-only directories (dpkg unpacking into one, a 0555
 * directory a rootfs came with): the kernel refuses the app, so for the guest's
 * root the directory of @host, if ours, gets u+wx for the call. Its path into
 * @dir, its mode into @mode; 0 when there was nothing to open up. */
static int unlock_dir(const char* host, char* dir, uint32_t* mode) {
    if (!capable(CAP_DAC_OVERRIDE)) return 0;
    long n = copy(dir, PATH_MAX, host);
    if (n < 0) return 0;
    while (n > 1 && dir[n - 1] == '/') n--; /* mkdir("a/b/") */
    while (n > 0 && dir[n - 1] != '/') n--;
    while (n > 1 && dir[n - 1] == '/') n--;
    if (n <= 1) return 0;
    dir[n] = 0;
    struct kstat st;
    if (sys(NR_newfstatat, AT_FDCWD, dir, &st, 0) < 0 || st.uid != cfg.real_uid || (st.mode & 0300) == 0300) return 0;
    if (sys(NR_fchmodat, AT_FDCWD, dir, (st.mode & 07777) | 0300, 0) < 0) return 0;
    *mode = st.mode & 07777;
    return 1;
}

static void relock_dir(const char* dir, uint32_t mode) {
    sys(NR_fchmodat, AT_FDCWD, dir, mode, 0);
}

/* @call, again with @host's directory opened up when it was EACCES. */
#define IN_LOCKED_DIR(host, call)                          \
    ({                                                     \
        long r_ = (call);                                  \
        char d_[PATH_MAX];                                 \
        uint32_t m_;                                       \
        if (r_ == -EACCES && unlock_dir((host), d_, &m_)) { \
            r_ = (call);                                   \
            relock_dir(d_, m_);                            \
        }                                                  \
        r_;                                                \
    })

/* /proc/self/mountinfo of a process that mounts (see do_unshare()): the
 * bindings as the mounts they stand for, which the kernel's list knows nothing
 * of. bwrap looks every bind mount it made up there, to mount it again with
 * its flags. */
static int own_mountinfo(const char* host);
static int guest_mounts_file(const char* host);

static char* mount_field(char* at, const char* end, const char* path) {
    for (; *path != 0 && at + 5 < end; path++) {
        unsigned char c = (unsigned char) *path;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\\') {
            *at++ = '\\';
            *at++ = (char) ('0' + (c >> 6));
            *at++ = (char) ('0' + ((c >> 3) & 7));
            *at++ = (char) ('0' + (c & 7));
        } else {
            *at++ = (char) c;
        }
    }
    return at;
}

static long mountinfo_open(long flags) {
    long fd = sys(279 /* memfd_create */, "burrow-mountinfo", (flags & O_CLOEXEC) ? 1 : 0, 0, 0);
    if (fd < 0) return fd;
    char line[PATH_MAX + 128];
    static const char first[] = "1 0 0:1 / / rw,relatime - rootfs rootfs rw\n";
    sys(64 /* write */, fd, first, sizeof(first) - 1, 0);
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        int parent = -1;
        for (int k = 0; k < cfg.bind_count; k++) {
            const struct bind* p = &cfg.binds[k];
            if (k != i && p->guest_length < b->guest_length && memcmp(p->guest, b->guest, p->guest_length) == 0 &&
                b->guest[p->guest_length] == '/' && (parent < 0 || p->guest_length > cfg.binds[parent].guest_length))
                parent = k;
        }
        char* at = format_unsigned(line, (unsigned long) i + 2);
        *at++ = ' ';
        at = format_unsigned(at, (unsigned long) parent + 2);
        at = (char*) memcpy(at, " 0:", 3) + 3;
        at = format_unsigned(at, (unsigned long) i + 2);
        at = (char*) memcpy(at, " / ", 3) + 3;
        at = mount_field(at, line + sizeof(line) - 40, b->guest);
        at = (char*) memcpy(at, " rw,relatime - bind bind rw\n", 28) + 28;
        sys(64 /* write */, fd, line, at - line, 0);
    }
    sys(NR_lseek, fd, 0, 0 /* SEEK_SET */, 0);
    return fd;
}

/* The id maps of a user namespace, which a kernel without them does not
 * have: bwrap writes them for the namespace clone() pretended, and the ids
 * are made up anyway. */
static int id_map(const char* host) {
    if (!starts_with(host, "/proc/")) return 0;
    long n = length_of(host);
    return (n > 8 && same(host + n - 8, "/uid_map")) || (n > 8 && same(host + n - 8, "/gid_map")) ||
           (n > 10 && same(host + n - 10, "/setgroups"));
}

static long open_as_root(long nr, const char* host, long flags, long a, long b) {
    if (!(flags & O_PATH) && proc_self_file(host, "/auxv")) return proc_auxv_open(host, flags);
    if (!(flags & O_PATH) && proc_maps(host)) return proc_maps_open(host, flags);
    if (!(flags & O_PATH) && proc_status(host)) return proc_status_open(host, flags);
    if (!(flags & O_PATH) && own_mountinfo(host)) return mountinfo_open(flags);
    if (!(flags & O_PATH) && guest_mounts_file(host)) return proc_mounts_open(host, flags);
    long r = open_waits(host, flags) ? waiting(nr, AT_FDCWD, (long) host, a, b, 0, 0) : sys(nr, AT_FDCWD, host, a, b);
    if (r == -ELOOP && (flags & O_NOFOLLOW) && !(flags & O_PATH)) {
        /* A faked hard link is its file, also unfollowed (ostree's checkouts). */
        char final[PATH_MAX];
        if (l2s_file(host, final)) return open_as_root(nr, final, flags, a, b);
    }
    int proc = r == -EACCES && !(flags & O_PATH) ? proc_file(host) : -1;
    if (proc >= 0) return proc_open(proc, flags);
    int net = r == -EACCES && !(flags & O_PATH) ? netstat_file(host) : -1;
    if (net >= 0) return netstat_open(net, flags);
    if (r == -ENOENT && id_map(host)) return sys(NR_openat, AT_FDCWD, "/dev/null", flags & ~(long) (O_CREAT | O_EXCL), 0);
    if (r != -EACCES || (flags & O_PATH)) return r;
    int writing = (flags & O_ACCMODE) != O_RDONLY || (flags & 01000 /* O_TRUNC */);
    if (!may_ignore_permissions(caps(CAP_EFFECTIVE), writing)) return r;
    struct kstat st;
    if ((flags & O_CREAT) && sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW) == -ENOENT) {
        /* A new file in a read-only directory. */
        char dir[PATH_MAX];
        uint32_t mode;
        if (!unlock_dir(host, dir, &mode)) return r;
        r = sys(nr, AT_FDCWD, host, a, b);
        relock_dir(dir, mode);
        return r;
    }
    if (sys(NR_newfstatat, AT_FDCWD, host, &st, 0) < 0 || st.uid != cfg.real_uid) return r;
    uint32_t need = (flags & O_ACCMODE) == 1 ? 0200 : writing ? 0600 : 0400;
    if ((st.mode & need) == need) return r;
    if (sys(NR_fchmodat, AT_FDCWD, host, (st.mode & 07777) | need, 0) < 0) return r;
    r = sys(nr, AT_FDCWD, host, a, b);
    sys(NR_fchmodat, AT_FDCWD, host, st.mode & 07777, 0);
    return r;
}

/* A descriptor opened O_PATH | O_NOFOLLOW on a faked hard link becomes its
 * file's: the link is that file (ostree checks what it opened is no symlink). */
static long l2s_path_fd(long fd, long flags) {
    struct kstat st;
    if (fd < 0 || (flags & (O_PATH | O_NOFOLLOW)) != (O_PATH | O_NOFOLLOW)) return fd;
    if (sys(NR_fstat, fd, &st, 0, 0) < 0 || (st.mode & S_IFMT) != S_IFLNK) return fd;
    char host[PATH_MAX], final[PATH_MAX];
    if (fd_path(fd, host, PATH_MAX) <= 0) return fd;
    if (!l2s_file(host, final)) return fd;
    long r = sys(NR_openat, AT_FDCWD, final, flags, 0);
    if (r < 0) return fd;
    sys(NR_close, fd, 0, 0, 0);
    return r;
}

/* Whether @path, seen from @dirfd, is the guest's /dev: the phone's own, which Android refuses to read, so Burrow
 * serves its listing (open() of it for reading and getdents64() - video_dev_open() and video_dirents()). The
 * permission bits have to agree with that, or a program that asks before it lists takes Android's EACCES for "no
 * such directory". */
static int dev_readable(long dirfd, const char* path) {
    char guest[PATH_MAX];
    return guest_absolute(dirfd, path, guest) >= 0 && video_dev(guest);
}

/* Whether the host path @host is a directory of the host's /sys that its mode
 * lets everyone read: SELinux denies apps most of them (/sys/dev, /sys/class),
 * where Linux lets anyone list them. Flatpak shares only those access() lets
 * read, and Mesa finds the GPU by the bindings below them (/sys/dev/char). */
static int readable_sysfs_dir(const char* host) {
    struct kstat st;
    if (!starts_with(host, "/sys/")) return 0;
    if (sys(NR_newfstatat, AT_FDCWD, host, &st, 0) < 0) return 0;
    return (st.mode & S_IFMT) == S_IFDIR && (st.mode & 05) == 05;
}

/* A permission probe before open() should agree with open_as_root(). Check only
 * denied probes, only for the app's own files, and only when their mode explains
 * the denial. access() uses the real ids, AT_EACCESS the effective credentials. */
static long access_host(long dirfd, const char* path, long mode, long flags) {
    long r = flags ? sys(NR_faccessat2, dirfd, path, mode, flags) : sys(NR_faccessat, dirfd, path, mode, 0);
    if (r != -EACCES || mode == 0) return r;
    uint64_t set = (flags & 0x200 /* AT_EACCESS */) || (cfg.securebits & SECBIT_NO_SETUID_FIXUP)
                       ? caps(CAP_EFFECTIVE) : id(RUID) == 0 ? caps(CAP_PERMITTED) : 0;
    if (!may_ignore_permissions(set, mode & 2 /* W_OK */)) return r;
    struct kstat st;
    if (sys(NR_newfstatat, dirfd, path, &st, flags & (AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) < 0 ||
        st.uid != cfg.real_uid || ((st.mode >> 6) & mode) == mode)
        return r;
    if ((st.mode & S_IFMT) == S_IFDIR) return 0;
    /* A regular file still needs execute permission. */
    return (st.mode & S_IFMT) == S_IFREG && !(mode & X_OK) ? 0 : r;
}

/* faccessat() and faccessat2(): the made-up files of /proc and /proc/net are readable,
 * the directories of /sys as on Linux, and the guest's /dev is a directory whose
 * listing Burrow serves - so it may be read, though not written, as open() says. */
static long do_access(long dirfd, const char* path, long mode, long flags) {
    char host[PATH_MAX];
    long fd, r = host_fd(dirfd, path, !(flags & AT_SYMLINK_NOFOLLOW), host, &fd);
    if (r < 0) return r;
    if (fd >= 0) {
        r = access_host(fd, "", mode, (flags & ~AT_SYMLINK_NOFOLLOW) | AT_EMPTY_PATH);
        sys(NR_close, fd, 0, 0, 0);
    } else {
        r = access_host(AT_FDCWD, host, mode, flags);
        if (r == -EACCES && !(mode & 3 /* W_OK | X_OK */) && made_up(host)) return 0;
    }
    if (r == -ENOENT || r == -EACCES) {
        int camera = video_node_of(dirfd, path);
        if (camera >= 0 && video_exists(camera)) return 0;
    }
    if (r == -EACCES && !(mode & 2 /* W_OK */) && (readable_sysfs_dir(host) || dev_readable(dirfd, path))) return 0;
    return r;
}

/* unshare(): namespaces pretend, as Android answers apps. A new user or
 * mount namespace lets the process mount and chroot, as its root there could
 * (bwrap's sandboxes); exec() forgets it, the mounts made stay. The flag
 * itself is above, with has_cap(), which reads it. */

/* note_path() of the directory @fd, opened by the guest path @guest in a process that mounts. */
static void note_opened(long fd, const char* guest) {
    if (!own_namespace) return;
    char host[PATH_MAX];
    long n = fd_path(fd, host, PATH_MAX);
    if (n <= 0 || host[0] != '/') return;
    note_path(host, guest);
}

static int own_mountinfo(const char* host) {
    long n = length_of(host);
    return own_namespace && starts_with(host, "/proc/") && n > 10 && same(host + n - 10, "/mountinfo");
}

/* /proc/<pid>/mounts and mountinfo of a process that did not unshare: the
 * guest's, from cfg.binds (proc_mounts() in procfs.c). One that did keeps
 * own_mountinfo(), which knows the mounts it made and cfg.binds cannot. */
static int guest_mounts_file(const char* host) { return !own_namespace && proc_mounts(host); }

static long do_unshare(long flags) {
    if (flags & (0x00020000 /* CLONE_NEWNS */ | 0x10000000 /* CLONE_NEWUSER */)) own_namespace = 1;
    if (flags & 0x40000000 /* CLONE_NEWNET */) own_network = 1;
    return 0;
}

/* clone() into new namespaces, as bwrap starts its sandbox: the kernel
 * refuses an app (and this phone's has no user namespaces at all). The child
 * is made without them and may mount and chroot as after unshare(). Only a
 * fork: a child on a stack of its own would return from our handler there. */
static long do_clone(const uint64_t* x) {
    if ((x[0] & 0x100 /* CLONE_VM */) || x[1] != 0) return -EPERM;
    int own = own_namespace, network = own_network;
    if (x[0] & (0x00020000 /* CLONE_NEWNS */ | 0x10000000 /* CLONE_NEWUSER */)) own_namespace = 1;
    if (x[0] & 0x40000000 /* CLONE_NEWNET */) own_network = 1;
    long r = sys6(NR_clone, (long) (x[0] & ~(uint64_t) CLONE_NAMESPACES), 0, (long) x[2], (long) x[3], (long) x[4], 0);
    if (r != 0) own_namespace = own, own_network = network; /* the parent, or no child */
    return r;
}

/* The file behind /proc/self/fd/N, the host path @host: its own host path,
 * in place. bwrap 0.13 names both ends of a bind mount this way. */
static long behind_fd(char* host) {
    if (!starts_with(host, "/proc/")) return 0;
    long fd = sys(NR_openat, AT_FDCWD, host, O_PATH | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    long n = fd_path(fd, host, PATH_MAX);
    sys(NR_close, fd, 0, 0, 0);
    if (n <= 0 || host[0] != '/') return -ENOENT;
    return 0;
}

/* The guest path @target resolved into @guest, without a trailing slash. */
static long mount_point(const char* target, char* guest) {
    char absolute[PATH_MAX], host[PATH_MAX];
    if (target == 0) return -EFAULT;
    if (target[0] == 0) return -ENOENT;
    long r = guest_absolute(AT_FDCWD, target, absolute);
    if (r >= 0) r = to_host(absolute, 1, host, guest);
    if (r < 0) return r;
    if (starts_with(guest, "/proc/")) {
        r = behind_fd(host);
        if (r >= 0) r = host_to_guest(host, guest, PATH_MAX);
        if (r < 0) return r;
    }
    long n = length_of(guest);
    if (n > 1 && guest[n - 1] == '/') guest[--n] = 0;
    return n;
}

/* Whether the host path @host comes from the rootfs or a walked binding (also
 * one of the first root, after chroot), not from a binding left to the kernel. */
static int walked_host(const char* host) {
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        long n = b->host_length;
        if (!b->walked && starts_with(host, b->host) && (host[n] == 0 || host[n] == '/' || b->host[n - 1] == '/'))
            return 0;
    }
    return 1;
}

/* Binds the guest path @guest (@g bytes) to the host path @host (@h bytes),
 * replacing a binding of the same guest path. */
static long add_binding(const char* guest, long g, const char* host, long h, int walked) {
    if (g >= (long) sizeof(cfg.binds[0].guest) || h >= (long) sizeof(cfg.binds[0].host)) return -ENAMETOOLONG;
    int i = 0;
    while (i < cfg.bind_count && !same(cfg.binds[i].guest, guest)) i++;
    if (i == MAX_BINDS) return -ENOMEM;
    struct bind* b = &cfg.binds[i];
    memmove(b->guest, guest, g + 1);
    memmove(b->host, host, h + 1);
    b->guest_length = g;
    b->host_length = h;
    b->walked = walked;
    if (i == cfg.bind_count) cfg.bind_count++;
    bindings_changed();
    return 0;
}

/* mount(): a bind mount becomes a binding of this process, inherited by its
 * children; the others (tmpfs, proc, remounts, propagation) pretend. A
 * recursive one takes the bindings below its source along, as the kernel
 * takes the mounts: Flatpak binds /dev and /sys whole, and the GPU's render
 * node and sysfs entries are bindings below them. */
/* A new filesystem of @type at @guest (@g bytes): /proc and /sys are the
 * ones the guest has, a tmpfs is a new directory in the guest's /tmp, which
 * goes with it (bwrap builds its new root in one and wants it empty). The
 * others pretend. ponytail: the directory stays until /tmp is cleared;
 * remove it at the last umount if sandboxes pile up. */
static struct bind covered; /* the binding a tmpfs was mounted over, the last one: bwrap's /tmp */

static long new_filesystem(const char* type, const char* guest, long g) {
    static unsigned made;
    char host[PATH_MAX], resolved[PATH_MAX];
    if (type == 0) return 0;
    if (same(type, "proc") || same(type, "sysfs")) {
        long r = to_host(type[0] == 'p' ? "/proc" : "/sys", 1, host, resolved);
        return r < 0 ? r : add_binding(guest, g, host, length_of(host), 0);
    }
    if (!same(type, "tmpfs")) return 0;
    /* The first one's /tmp serves the next: bwrap's new root has none yet. */
    static char first[PATH_MAX];
    long r = to_host("/tmp", 1, host, resolved);
    struct kstat st;
    if (r < 0 || sys(NR_newfstatat, AT_FDCWD, host, &st, 0) < 0) {
        if (first[0] == 0) return r < 0 ? r : -ENOENT;
        copy(host, PATH_MAX, first);
    } else if (first[0] == 0) {
        copy(first, PATH_MAX, host);
    }
    long n = length_of(host);
    if (n + 64 >= PATH_MAX) return -ENAMETOOLONG;
    char* at = (char*) memcpy(host + n, "/.burrow-tmpfs-", 15) + 15;
    at = format_unsigned(at, (unsigned long) sys(NR_getpid, 0, 0, 0, 0));
    *at++ = '-';
    at = format_unsigned(at, __atomic_add_fetch(&made, 1, __ATOMIC_RELAXED));
    r = sys(NR_mkdirat, AT_FDCWD, host, 0777, 0);
    if (r < 0) return r;
    /* What was mounted there is covered, not gone: pivot_root() into the tmpfs
     * shows it again below the old root. The tmpfs comes last, after the
     * bindings below it that it covers too (see do_pivot_root()). */
    for (int i = 0; i < cfg.bind_count; i++) {
        if (!same(cfg.binds[i].guest, guest)) continue;
        covered = cfg.binds[i];
        memmove(&cfg.binds[i], &cfg.binds[i + 1], (cfg.bind_count - i - 1) * sizeof(*cfg.binds));
        cfg.bind_count--;
        break;
    }
    return add_binding(guest, g, host, at - host, 1);
}

static long do_mount(const char* source, const char* target, const char* type, long flags) {
    char host[PATH_MAX], guest[PATH_MAX], from[PATH_MAX], below[PATH_MAX];
    if (!has_cap(CAP_SYS_ADMIN)) return -EPERM;
    if (flags & 32 /* MS_REMOUNT */) return 0;
    if (!(flags & 4096 /* MS_BIND */)) {
        if (flags & (1 << 17 | 1 << 18 | 1 << 19 | 1 << 20 /* propagation */ | 8192 /* MS_MOVE */)) return 0;
        long g = mount_point(target, guest);
        return g < 0 ? g : new_filesystem(type, guest, g);
    }
    if (source == 0) return -EFAULT;
    long r = host_path(AT_FDCWD, source, 1, host);
    if (r >= 0) r = behind_fd(host);
    if (r < 0) return r;
    /* bwrap binds "/oldroot/": a binding's host path has no slash at its end (guest_part()). */
    for (long h = length_of(host); h > 1 && host[h - 1] == '/';) host[--h] = 0;
    long g = mount_point(target, guest);
    if (g < 0) return g;
    long f = (flags & 16384 /* MS_REC */) ? mount_point(source, from) : -1;
    int n = cfg.bind_count; /* the bindings so far: binding / below itself must not copy the new one */
    r = add_binding(guest, g, host, length_of(host), walked_host(host));
    if (r < 0 || f < 0) return r;
    if (f == 1) f = 0; /* "/": every binding is below it */
    for (int i = 0; i < n; i++) {
        const struct bind* b = &cfg.binds[i];
        if (b->guest_length <= f || memcmp(b->guest, from, f) != 0 || b->guest[f] != '/') continue;
        /* Not the new root's own bindings, when it is built inside the source
         * (bwrap's below /tmp, and Flatpak binds /tmp). */
        long d = 0;
        for (long k = 0; k < g && guest[k] == b->guest[k]; k++)
            if (k > 0 && guest[k] == '/') d = k;
        if (d > f) continue;
        if (g + b->guest_length - f >= (long) sizeof(below)) return -ENAMETOOLONG;
        memcpy(below, guest, g);
        memcpy(below + g, b->guest + f, b->guest_length - f + 1);
        r = add_binding(below, g + b->guest_length - f, b->host, b->host_length, b->walked);
        if (r < 0) return r;
    }
    return 0;
}

/* umount2(): a binding made by mount() goes; anything else pretends. */
static long do_umount(const char* target) {
    char guest[PATH_MAX];
    if (!has_cap(CAP_SYS_ADMIN)) return -EPERM;
    long g = mount_point(target, guest);
    /* The root pivot_root() left behind: bwrap goes back to it by its fd and unmounts ".", which is no path here anymore. */
    if (g == -ENOENT) return 0;
    if (g < 0) return g;
    /* With what is mounted below it, as the lazy umount bwrap asks for. */
    int kept = 0;
    for (int i = 0; i < cfg.bind_count; i++) {
        const struct bind* b = &cfg.binds[i];
        if (b->guest_length >= g && memcmp(b->guest, guest, g) == 0 && (b->guest[g] == 0 || b->guest[g] == '/')) continue;
        if (kept != i) memmove(&cfg.binds[kept], b, sizeof(*b));
        kept++;
    }
    cfg.bind_count = kept;
    bindings_changed();
    return 0;
}

/* mprotect() making the stack executable, as ld.so does for a library that
 * asks for it (PT_GNU_STACK): Android refuses it to apps, and the program
 * would stop before main. The stack stays as it is. */
static long do_mprotect(const uint64_t* x) {
    long r = sys(NR_mprotect, x[0], x[1], x[2], 0);
    return r == -EACCES ? 0 : r;
}

/* chroot(): the directory becomes the rootfs, the bindings below it stay.
 * SysV IPC stays in the first root (cfg.ipc), link2symlink's links of the
 * old one are followed by their host paths (path.c). */
static long do_chroot(const char* path) {
    char host[PATH_MAX], absolute[PATH_MAX], guest[PATH_MAX], root[sizeof(cfg.root)];
    if (!has_cap(CAP_SYS_CHROOT)) return -EPERM;
    if (path == 0) return -EFAULT;
    if (path[0] == 0) return -ENOENT;
    long r = guest_absolute(AT_FDCWD, path, absolute);
    if (r >= 0) r = to_host(absolute, 1, host, guest);
    if (r < 0) return r;
    long fd = sys(NR_openat, AT_FDCWD, host, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    long n = fd_path(fd, root, sizeof(root));
    sys(NR_close, fd, 0, 0, 0);
    if (n <= 0) return n < 0 ? n : -ENOENT;
    if (n == (long) sizeof(root) - 1) return -ENAMETOOLONG;
    long g = length_of(guest);
    if (g == 1) return 0; /* "/" */
    /* shortcut: other threads may resolve a path meanwhile; chroot() comes before them in practice. */
    int kept = 0;
    for (int i = 0; i < cfg.bind_count; i++) {
        struct bind* b = &cfg.binds[i];
        if (b->guest_length <= g || memcmp(b->guest, guest, g) != 0 || b->guest[g] != '/') continue;
        struct bind* k = &cfg.binds[kept++];
        memmove(k->host, b->host, b->host_length + 1);
        k->host_length = b->host_length;
        k->walked = b->walked;
        k->guest_length = b->guest_length - g;
        memmove(k->guest, b->guest + g, k->guest_length + 1);
    }
    cfg.bind_count = kept;
    bindings_changed();
    memcpy(cfg.root, root, n + 1);
    cfg.root_length = n;
    /* The kept paths (-k) are in the new root too, unless it mounted something there itself. */
    for (int i = 0; i < cfg.keep_count; i++) {
        const struct bind* k = &cfg.keeps[i];
        int there = 0;
        for (int b = 0; b < cfg.bind_count; b++) there |= same(cfg.binds[b].guest, k->guest);
        if (!there) add_binding(k->guest, k->guest_length, k->host, k->host_length, k->walked);
    }
    set_root_alias();
    record_root();
    return 0;
}

/* pivot_root(): @new_root becomes the root as with chroot(); the old root and
 * what was mounted on it stay visible at @put_old, when that is a directory of
 * the new one (bwrap binds its sandbox from /oldroot into /newroot, then
 * pivots into /newroot with the old root stacked out of sight). */
static long do_pivot_root(const char* new_root, const char* put_old) {
    char to[PATH_MAX], old[PATH_MAX], below[PATH_MAX], root[sizeof(cfg.root)];
    if (!has_cap(CAP_SYS_ADMIN)) return -EPERM;
    long n = mount_point(new_root, to);
    if (n < 0) return n;
    long o = mount_point(put_old, old);
    if (o < 0) return o;
    if (n == 1) return -16 /* EBUSY */;
    if (o < n || memcmp(old, to, n) != 0 || (old[n] != 0 && old[n] != '/')) return -EINVAL;
    if (o > n) {
        /* The mount at @new_root leaves its place and becomes the root: what
         * it covered there is the old root's again, the bindings below made
         * before it (the X sockets in /tmp, under bwrap's tmpfs) and the one
         * it was mounted over. */
        int count = cfg.bind_count, own = -1, moved = 0;
        static char gone[MAX_BINDS];
        for (int i = 0; i < count; i++)
            if (cfg.binds[i].guest_length == n && same(cfg.binds[i].guest, to)) own = i;
        for (int i = 0; i < count; i++) {
            struct bind* b = &cfg.binds[i];
            int inside = b->guest_length >= n && memcmp(b->guest, to, n) == 0 && (b->guest[n] == 0 || b->guest[n] == '/');
            gone[i] = 0;
            if (inside && (b->guest_length == n || i > own)) continue;
            if (o + b->guest_length >= (long) sizeof(below)) return -ENAMETOOLONG;
            memcpy(below, old, o);
            memcpy(below + o, b->guest, b->guest_length + 1);
            long r = add_binding(below, o + b->guest_length, b->host, b->host_length, b->walked);
            if (r < 0) return r;
            gone[i] = (char) inside; /* its place is below the old root now */
            moved += inside;
        }
        if (moved) {
            int kept = 0;
            for (int i = 0; i < cfg.bind_count; i++) {
                if (i < count && gone[i]) continue;
                if (kept != i) memmove(&cfg.binds[kept], &cfg.binds[i], sizeof(*cfg.binds));
                kept++;
            }
            cfg.bind_count = kept;
            bindings_changed();
        }
        if (own >= 0 && covered.guest_length == n && same(covered.guest, to)) {
            memcpy(below, old, o);
            memcpy(below + o, to, n + 1);
            long r = add_binding(below, o + n, covered.host, covered.host_length, covered.walked);
            if (r < 0) return r;
        }
        memcpy(root, cfg.root, cfg.root_length + 1);
        long r = add_binding(old, o, root, cfg.root_length, 1);
        if (r < 0) return r;
    }
    return do_chroot(to);
}

/* -- Dispatch ------------------------------------------------------------------------------- */

#define RESOLVE_NO_XDEV 0x01
#define RESOLVE_NO_MAGICLINKS 0x02
#define RESOLVE_BENEATH 0x08

/* Whether @path from @dirfd stays beneath it, as openat2()'s RESOLVE_BENEATH
 * (and RESOLVE_NO_SYMLINKS) would have the kernel check it on the guest's
 * tree: relative, no ".." above @dirfd, no absolute symlink, a relative one
 * followed in place. 0 when it does (or a component is missing: the open
 * says), -EXDEV or -ELOOP when not. GNU tar 1.35 opens every directory it
 * extracts into this way, and takes ENOSYS for a failure. */
static long beneath(long dirfd, const char* path, int follow, int no_symlinks) {
    char rest[PATH_MAX], done[PATH_MAX], target[PATH_MAX], host[PATH_MAX], final[PATH_MAX];
    if (path[0] == '/') return -EXDEV;
    long rest_length = copy(rest, PATH_MAX, path);
    if (rest_length < 0) return rest_length;
    long n = 0, at = 0, links = 0, depth = 0;
    done[0] = 0;
    for (;;) {
        while (rest[at] == '/') at++;
        if (rest[at] == 0) return 0;
        long start = at;
        while (rest[at] != 0 && rest[at] != '/') at++;
        long length = at - start;
        const char* c = rest + start;
        if (length == 1 && c[0] == '.') continue;
        if (length == 2 && c[0] == '.' && c[1] == '.') {
            if (depth == 0) return -EXDEV;
            while (n > 0 && done[n - 1] != '/') n--;
            if (n > 0) n--;
            done[n] = 0;
            depth--;
            continue;
        }
        long previous = n;
        if (n + 1 + length >= PATH_MAX) return -ENAMETOOLONG;
        if (n > 0) done[n++] = '/';
        memcpy(done + n, c, length);
        n += length;
        done[n] = 0;
        depth++;
        long after = at;
        while (rest[after] == '/') after++;
        int last = rest[after] == 0;
        if (last && !follow && rest[at] != '/') return 0; /* not followed: no trailing slash */
        if (host_path(dirfd, done, 0, host) < 0) return 0;
        struct kstat st;
        if (sys(NR_newfstatat, AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW) < 0) return 0;
        if ((st.mode & S_IFMT) != S_IFLNK || l2s_file(host, final)) continue; /* a faked hard link is a file */
        if (no_symlinks) return -ELOOP;
        if (++links > 40) return -ELOOP;
        long t = sys(NR_readlinkat, AT_FDCWD, host, target, PATH_MAX - 1);
        if (t < 0) return t;
        target[t] = 0;
        if (target[0] == '/') return -EXDEV;
        /* The link's directory, then its target, then what was left. */
        n = previous;
        done[n] = 0;
        depth--;
        long tail = rest_length - at;
        if (t + tail >= PATH_MAX) return -ENAMETOOLONG;
        memmove(rest + t, rest + at, tail + 1);
        memcpy(rest, target, t);
        rest_length = t + tail;
        at = 0;
    }
}

long rename_as_root(const char* from, const char* to, long flags) {
    long r = sys6(NR_renameat2, AT_FDCWD, (long) from, AT_FDCWD, (long) to, flags, 0);
    if (r != -EACCES) return r;
    /* Root renames out of and into read-only directories (dpkg's .dpkg-new into place). */
    char from_dir[PATH_MAX], to_dir[PATH_MAX];
    uint32_t from_mode, to_mode;
    int from_unlocked = unlock_dir(from, from_dir, &from_mode);
    int to_unlocked = unlock_dir(to, to_dir, &to_mode);
    if (from_unlocked || to_unlocked) r = sys6(NR_renameat2, AT_FDCWD, (long) from, AT_FDCWD, (long) to, flags, 0);
    if (to_unlocked) relock_dir(to_dir, to_mode);
    if (from_unlocked) relock_dir(from_dir, from_mode);
    return r;
}

static long emulate(long nr, const uint64_t* x) {
    long dirfd = (long) (int) x[0];
    const char* path = (const char*) x[1];
    switch (nr) {
    case NR_set_robust_list: case NR_get_robust_list:
        return robust_registration(nr, x);
    case 117 /* ptrace */:
        /* TRACEME, ATTACH, SEIZE: refused, as when --robust's supervisor traced every guest. A guest
         * tracer stops at our SIGSYS, and breakpad's dumper detaches with signal 0: the syscall
         * is lost, and ATTACH's SIGSTOP, still pending, freezes the process with no tracer. */
        if (x[0] == 0 || x[0] == 16 || x[0] == 0x4206) return -EPERM;
        return sys6(nr, x[0], x[1], x[2], x[3], 0, 0);
    case NR_mmap: case NR_munmap: case 216: case 233: return managed_vm_call(nr,x);
    case NR_openat: {
        long flags = (long) x[2];
        /* An O_TMPFILE file gets its name from linkat(), which Android
         * refuses: say it is unsupported, so programs (Qt's QTemporaryFile,
         * glibc's tmpfile()) fall back to a named file. */
        if (flags & 020000000 /* __O_TMPFILE */) return -95 /* EOPNOTSUPP */;
        char guest[PATH_MAX], host[PATH_MAX];
        if (!path) return -EFAULT;
        if (!*path) return -ENOENT;
        long r = guest_absolute(dirfd, path, guest);
        if (r < 0) return r;
        /* The phone's cameras: /dev/videoN is the session's camera service's, not a file of the phone's /dev. */
        int camera = video_node(guest);
        if (camera >= 0) return video_open(camera, flags);
        if (!may_inspect(guest)) return -EACCES;
        r = open_direct(guest, flags, (long) x[3]);
        if (r != -ELOOP && r != -EINVAL && r != -EACCES) return l2s_path_fd(r, flags);
        int follow = !(flags & O_NOFOLLOW) && (flags & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL);
        char resolved[PATH_MAX];
        /* The guest's own name of the path is note_opened()'s, and that is asked only where a
         * session reports its own mounts (a mount() of the guest's own, which the name it
         * was given has to say). Elsewhere the open is served by the path cache: it was, of
         * all the path calls, the one that never was, and it is the one build, git and apt
         * make most (18, 26 and 30% of their traps). */
        r = to_host(guest, follow, host, own_namespace ? resolved : 0);
        /* /proc/self/fd/N of a descriptor this process holds is left to the kernel, which refuses a memfd
         * (SELinux; a pipe or a regular file reopens).  A dup() of N would answer it, but not as the reopen: it
         * keeps the target's access mode, and a caller that reopens a *writable* memfd read-only (Chromium's
         * shared memory, base/memory/platform_shared_memory_region_posix.cc) then holds O_RDWR where it requires
         * O_RDONLY and dies.  Chrome copes with the refusal (POSIX shm in /dev/shm); see README. */
        if (r >= 0) r = l2s_path_fd(open_as_root(NR_openat, host, flags, flags, (long) x[3]), flags);
        if (r >= 0 && (flags & O_PATH)) note_opened(r, resolved);
        /* Android refuses an app opening /dev for reading, so a program that lists it (Chrome finds the cameras
         * there) gets the rootfs's own /dev, which Burrow fills with the nodes (video_dirents); a write or an
         * O_PATH open of it stays Android's answer. Any spelling of the directory is served alike: a shell's glob of
         * the nodes opens "/dev/". */
        if (r == -EACCES && video_dev(guest) && (flags & O_ACCMODE) == O_RDONLY && !(flags & (O_CREAT | O_PATH)))
            return video_dev_open(flags);
        return r;
    }
    case NR_openat2: {
        const struct open_how* how = (const struct open_how*) x[2];
        /* RESOLVE_BENEATH would apply to the host path (EXDEV for an absolute
         * one): checked on the guest's tree here (with RESOLVE_NO_SYMLINKS,
         * if asked), then opened as openat() would. Any other resolve: say
         * openat2 is missing, and callers (libglnx's, Flatpak's) confine the
         * path themselves. NO_XDEV and NO_MAGICLINKS are not checked. */
        if (how != 0 && how->resolve != 0) {
            if (!(how->resolve & RESOLVE_BENEATH) ||
                (how->resolve & ~(uint64_t) (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS)))
                return -ENOSYS;
            int last = !(how->flags & O_NOFOLLOW) && (how->flags & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL);
            long r = beneath(dirfd, path, last, (how->resolve & RESOLVE_NO_SYMLINKS) != 0);
            if (r < 0) return r;
            uint64_t y[4] = {x[0], x[1], how->flags, how->mode};
            return emulate(NR_openat, y);
        }
        /* No resolve: openat(), which Android lets apps call (openat2 it
         * traps, and GNU tar 1.35 opens the directories of the files it
         * archives this way, taking ENOSYS for a failure). */
        if (how == 0) return -EFAULT;
        uint64_t y[4] = {x[0], x[1], how->flags, how->mode};
        return emulate(NR_openat, y);
    }
    case NR_kcmp: return do_kcmp(x);
    case NR_getdents64: {
        long r;
        do r = sys(NR_getdents64, x[0], x[1], x[2], 0);
        while (r > 0 && (r = l2s_dirents(dirfd, (char*) x[1], r)) == 0); /* 0 would end the listing */
        return video_dirents((long) x[0], (char*) x[1], (long) x[2], r); /* /dev: the phone's cameras too */
    }
    case NR_newfstatat: return do_stat(dirfd, path, (struct kstat*) x[2], (long) x[3]);
    case NR_fstat: {
        long r = sys(NR_fstat, x[0], x[1], 0, 0);
        fd_links(dirfd, r, (struct kstat*) x[1]);
        fake_stat(r, (struct kstat*) x[1]);
        return r;
    }
    case NR_statx: return do_statx(dirfd, path, (long) x[2], (long) x[3], (struct kstatx*) x[4]);
    case NR_faccessat: return do_access(dirfd, path, (long) x[2], 0);
    case NR_faccessat2:
        if (empty(path) && (x[3] & AT_EMPTY_PATH)) return access_host(dirfd, path, (long) x[2], (long) x[3]);
        return do_access(dirfd, path, (long) x[2], (long) x[3]);
    case NR_readlinkat: return do_readlink(dirfd, path, (char*) x[2], (long) x[3]);
    case NR_getcwd: return do_getcwd((char*) x[0], (long) x[1]);
    case NR_chdir: {
        dirfd = AT_FDCWD;
        path = (const char*) x[0];
        ON_HOST(1, sys(NR_chdir, host, 0, 0, 0));
    }
    case NR_chroot: return do_chroot((const char*) x[0]);
    case NR_mount: return do_mount((const char*) x[0], (const char*) x[1], (const char*) x[2], (long) x[3]);
    case 41 /* pivot_root */: return do_pivot_root((const char*) x[0], (const char*) x[1]);
    case NR_umount2: return do_umount((const char*) x[0]);
    case NR_unshare: return do_unshare((long) x[0]);
    case NR_clone: return do_clone(x);
    case NR_mprotect:
        if (x[2]==EXEC_STACK) return managed_forget_all() ? do_mprotect(x) : -EAGAIN;
        {
            long r=managed_vm_call(nr,x);
            return r==-EACCES && (x[2]&PROT_EXEC) ? managed_exec_private(x) : r;
        }
    case NR_mkdirat: ON_HOST(0, IN_LOCKED_DIR(host, sys(NR_mkdirat, AT_FDCWD, host, x[2], 0)));
    case NR_mknodat: ON_HOST(0, IN_LOCKED_DIR(host, sys(NR_mknodat, AT_FDCWD, host, x[2], x[3])));
    case NR_unlinkat: {
        char host[PATH_MAX];
        long r = host_path(dirfd, path, 0, host);
        if (r < 0) return r;
        /* Root removes from read-only directories too (rm -rf of Go's module cache). */
        return IN_LOCKED_DIR(host, l2s_unlink(host, (int) x[2]));
    }
    case NR_symlinkat: {
        dirfd = (long) (int) x[1];
        path = (const char*) x[2];
        ON_HOST(0, IN_LOCKED_DIR(host, sys(NR_symlinkat, x[0], AT_FDCWD, host, 0)));
    }
    case NR_linkat: {
        char from[PATH_MAX], to[PATH_MAX];
        long flags = (int) x[4];
        if (flags & ~(AT_EMPTY_PATH | AT_SYMLINK_FOLLOW)) return -EINVAL;
        long r;
        if (empty(path) && (flags & AT_EMPTY_PATH)) {
            /* The file of descriptor @dirfd, by its host path: an unnamed one (O_TMPFILE) cannot get a name. */
            r = fd_path(dirfd, from, PATH_MAX);
            if (r < 0) return r == -ENOENT ? -EBADF : r;
            if (from[0] != '/' || (r > 10 && same(from + r - 10, " (deleted)"))) return -ENOENT;
            flags = 0;
        } else {
            r = host_path(dirfd, path, (flags & AT_SYMLINK_FOLLOW) != 0, from);
        }
        if (r < 0) return r;
        r = host_path((long) (int) x[2], (const char*) x[3], 0, to);
        if (r < 0) return r;
        struct kstat known;
        int skip = l2s_refused(from, to, &known);
        if (!skip) {
            r = sys6(NR_linkat, AT_FDCWD, (long) from, AT_FDCWD, (long) to, flags & AT_SYMLINK_FOLLOW, 0);
            if (r == 0) l2s_granted();
            if (r != -EACCES && r != -EPERM) return r;
        }
        r = l2s_link(from, to, known.dev ? &known : 0, !skip && r == -EPERM);
        if (r != -EACCES) return r;
        /* Root links in read-only directories (dpkg's backup link of a file it replaces): the
         * faked link renames the file and adds symlinks beside it and at @to. */
        char from_dir[PATH_MAX], to_dir[PATH_MAX];
        uint32_t from_mode, to_mode;
        int from_unlocked = unlock_dir(from, from_dir, &from_mode);
        int to_unlocked = unlock_dir(to, to_dir, &to_mode);
        if (from_unlocked || to_unlocked) r = l2s_link(from, to, 0, 0);
        if (to_unlocked) relock_dir(to_dir, to_mode);
        if (from_unlocked) relock_dir(from_dir, from_mode);
        return r;
    }
    case NR_renameat:
    case NR_renameat2: {
        char from[PATH_MAX];
        long r = host_path(dirfd, path, 0, from);
        if (r < 0) return r;
        char to[PATH_MAX];
        r = host_path((long) (int) x[2], (const char*) x[3], 0, to);
        if (r < 0) return r;
        long flags = nr == NR_renameat ? 0 : (long) x[4];
        return l2s_rename(from, to, flags);
    }
    case NR_fchmodat:
    case NR_fchmodat2: {
        if (nr == NR_fchmodat2 && empty(path) && (x[3] & AT_EMPTY_PATH)) return sys(NR_fchmodat2, x[0], path, x[2], x[3]);
        char host[PATH_MAX];
        long r = host_path(dirfd, path, nr == NR_fchmodat || !(x[3] & AT_SYMLINK_NOFOLLOW), host);
        if (r < 0) return r;
        r = nr == NR_fchmodat ? sys(NR_fchmodat, AT_FDCWD, host, x[2], 0)
                              : sys(NR_fchmodat2, AT_FDCWD, host, x[2], x[3] & ~AT_EMPTY_PATH);
        /* Android refuses an app any mode change on its own pseudo-terminals. Root's chmod there (sshd's
         * pty_setowner, 0620 for the tty group) succeeds, as chown does everywhere: sshd takes the
         * failure as fatal and closes every interactive login. */
        if ((r == -EACCES || r == -EPERM) && capable(CAP_FOWNER) && starts_with(host, "/dev/pts/")) return 0;
        return r;
    }
    case NR_fchownat: return do_chown(dirfd, path, (long) x[4]);
    case NR_fchown: {
        struct kstat st;
        return sys(NR_fstat, x[0], &st, 0, 0);
    }
    case NR_utimensat:
        if (path == 0) return sys(NR_utimensat, x[0], 0, x[2], x[3]);
        if (empty(path) && (x[3] & AT_EMPTY_PATH)) return sys(NR_utimensat, x[0], path, x[2], x[3]);
        ON_HOST(!(x[3] & AT_SYMLINK_NOFOLLOW), sys(NR_utimensat, AT_FDCWD, host, x[2], x[3]));
    case NR_statfs:
    case NR_fstatfs: return do_statfs(nr, x);
    case NR_ftruncate:
    case NR_fallocate: return shm_resize(nr, x);
    case NR_truncate: {
        const char* name = (const char*) x[0];
        char host[PATH_MAX];
        if (!name) return -EFAULT;
        long r = host_path(AT_FDCWD, name, 1, host);
        return r < 0 ? r : shm_truncate(host, (int64_t) x[1]);
    }
    case NR_setxattr:
    case NR_lsetxattr:
    case NR_getxattr:
    case NR_lgetxattr:
    case NR_listxattr:
    case NR_llistxattr:
    case NR_removexattr:
    case NR_lremovexattr: {
        int follow = nr != NR_lsetxattr && nr != NR_lgetxattr && nr != NR_llistxattr && nr != NR_lremovexattr;
        dirfd = AT_FDCWD;
        path = (const char*) x[0];
        ON_HOST(follow, sys6(nr, (long) host, (long) x[1], (long) x[2], (long) x[3], (long) x[4], 0));
    }
    case NR_inotify_add_watch:
        dirfd = AT_FDCWD;
        ON_HOST(!(x[2] & IN_DONT_FOLLOW), sys(NR_inotify_add_watch, x[0], host, x[2], 0));
    case NR_bind:
    case NR_connect: {
        if (nr == NR_connect && !cfg.allow_app_ports && app_loopback_port((const char*) x[1], (long) x[2]))
            return -ECONNREFUSED;
        long r = netlink_bind((long) x[0], do_socket_path(nr, (long) x[0], (const char*) x[1], (long) x[2]));
        /* A non-blocking connect answers EINPROGRESS: it is not finished, but it is a connection all
         * the same, with its local port and its peer's. Recording only the finished ones left every
         * asynchronous client out of /proc/net/tcp, and with them the peer lsof -i is asked about. */
        if (r >= 0 || (nr == NR_connect && r == -EINPROGRESS))
            record_socket((long) x[0], (const char*) x[1], (long) x[2], nr == NR_connect);
        return r;
    }
    case NR_accept4: {
        /* The other end of a connection: the kernel lists both, so every reader of the table (ss -t,
         * lsof -i, a program asking who connected to it) finds the accepted socket and its peer. */
        long r = waiting(nr, (long) x[0], (long) x[1], (long) x[2], (long) x[3], 0, 0);
        if (r >= 0 && x[1] != 0 && x[2] != 0) record_socket(r, (const char*) x[1], (long) *(const int*) x[2], 1);
        return r;
    }
    case NR_sendmsg: {
        const struct kmsghdr* m = (const struct kmsghdr*) x[1];
        long r = do_sendmsg((long) x[0], m, (long) x[2]);
        return r >= 0 || m == 0 ? r : netlink_sendmsg((long) x[0], m->iov, m->iovlen, r);
    }
    case NR_sendto: return netlink_send((long) x[0], (const void*) x[1], (long) x[2], do_sendto(x));
    case NR_recvfrom: return do_recvfrom(x);
    case NR_getsockname:
    case NR_getpeername: return do_sockname(nr, (long) x[0], (char*) x[1], (uint32_t*) x[2]);
    case NR_getsockopt: return do_peercred(x);
    case NR_ioctl:
        if ((uint32_t) x[1] == DRM_IOCTL_VERSION) return do_drm_version(x);
        if (((uint32_t) x[1] & 0xff00) == 0x5600) return video_ioctl((long) x[0], (uint32_t) x[1], (void*) x[2]);
        return (uint32_t) x[1] >= SIOCGIFNAME && (uint32_t) x[1] <= SIOCGIFCOUNT ? do_interface(x) : do_termios2(x);
    case NR_shmget:
    case NR_shmctl:
    case NR_shmat:
    case NR_shmdt:
        if (((nr==NR_shmat && x[1]) || nr==NR_shmdt) && !managed_forget_all()) return -EAGAIN;
        return emulate_sysv(nr,x);
    case NR_semget:
    case NR_semctl:
    case NR_semtimedop:
    case NR_semop:
    case NR_msgget:
    case NR_msgctl:
    case NR_msgrcv:
    case NR_msgsnd: return emulate_sysv(nr, x);
    case NR_execve:
        return emulate_execve(AT_FDCWD, (const char*) x[0], (char* const*) x[1], (char* const*) x[2], 0);
    case NR_execveat:
        return emulate_execve(dirfd, path, (char* const*) x[2], (char* const*) x[3], (long) x[4]);

    case NR_getuid: return id(RUID);
    case NR_geteuid: return id(EUID);
    case NR_getgid: return id(RGID);
    case NR_getegid: return id(EGID);
    case NR_getresuid: return get_ids(RUID, (uint32_t*) x[0], (uint32_t*) x[1], (uint32_t*) x[2]);
    case NR_getresgid: return get_ids(RGID, (uint32_t*) x[0], (uint32_t*) x[1], (uint32_t*) x[2]);
    case NR_setuid: return set_ids(RUID, (uint32_t) x[0], 0, 0, 1);
    case NR_setgid: return set_ids(RGID, (uint32_t) x[0], 0, 0, 1);
    case NR_setreuid: return set_ids(RUID, (uint32_t) x[0], (uint32_t) x[1], (uint32_t) -1, 2);
    case NR_setregid: return set_ids(RGID, (uint32_t) x[0], (uint32_t) x[1], (uint32_t) -1, 2);
    case NR_setresuid: return set_ids(RUID, (uint32_t) x[0], (uint32_t) x[1], (uint32_t) x[2], 3);
    case NR_setresgid: return set_ids(RGID, (uint32_t) x[0], (uint32_t) x[1], (uint32_t) x[2], 3);
    case NR_setfsuid: return set_fs_id(RUID, (uint32_t) x[0]);
    case NR_setfsgid: return set_fs_id(RGID, (uint32_t) x[0]);
    case NR_capget: return do_capget((struct cap_header*) x[0], (struct cap_data*) x[1]);
    case NR_capset: return do_capset((const struct cap_header*) x[0], (const struct cap_data*) x[1]);
    case NR_prctl: return do_prctl(x);
    case NR_getgroups: {
        long size = (long) (int) x[0];
        if (size == 0) return cfg.group_count;
        if (size < cfg.group_count) return -EINVAL;
        if (x[1] == 0) return -EFAULT;
        memcpy((uint32_t*) x[1], cfg.groups, cfg.group_count * sizeof(uint32_t));
        return cfg.group_count;
    }
    case NR_setgroups: {
        long size = (long) x[0];
        if (!has_cap(CAP_SETGID)) return -EPERM;
        /* shortcut: more groups than MAX_GROUPS fail; raise it if a program needs them. */
        if (size < 0 || size > MAX_GROUPS) return -EINVAL;
        if (size > 0 && x[1] == 0) return -EFAULT;
        /* Linux rejects an unmapped gid and sorts the list before publishing it. */
        uint32_t groups[MAX_GROUPS];
        for (long i = 0; i < size; i++) {
            uint32_t gid = ((const uint32_t*) x[1])[i];
            if (gid == (uint32_t) -1) return -EINVAL;
            long j = i;
            while (j > 0 && groups[j - 1] > gid) groups[j] = groups[j - 1], j--;
            groups[j] = gid;
        }
        memcpy(cfg.groups, groups, size * sizeof(uint32_t));
        cfg.group_count = (int) size;
        return 0;
    }

    case NR_uname: {
        /* Android's is "localhost": the guest's own name, as a system set up from /etc/hostname at boot. */
        long r = sys(NR_uname, x[0], 0, 0, 0);
        if (r == 0 && cfg.hostname[0]) memcpy((char*) x[0] + 65, cfg.hostname, sizeof(cfg.hostname));
        return r;
    }

    case NR_lseek:
        proc_rewind((long) x[0]);
        return sys(NR_lseek, x[0], x[1], x[2], 0);

    case NR_rt_sigaction:
        return do_sigaction((long) x[0], (const struct ksigaction*) x[1], (struct ksigaction*) x[2], (long) x[3]);
    }
    return -ENOSYS;
}

#define STACKS 32
#define STACK_SIZE (128 * 1024)
static char* stacks;

/* -- Statistics (-s) -------------------------------------------------------------------------- */

/* Per syscall, shared by all the guest's processes through a MAP_SHARED file:
 * traps, and ticks of the virtual counter in the whole handler (stack
 * switching included) and in the emulation alone. */
#define STATS_MAGIC 0x31737473776f7262ull /* "burwsts1" */
#define STATS_SYSCALLS 512
/* After the counters, a ring of the guest paths of every 16th trap of the
 * path-taking syscalls (sample_path()): head counts the slots taken, a slot
 * is whole when its seq is its index + 1 (one being written says 0). */
#define STATS_RING 1024
#define SAMPLE_PATH 104
struct sample {
    uint64_t seq;
    uint32_t nr, walk; /* walk: the slow walk was taken */
    uint64_t ticks;    /* in the emulation */
    char path[SAMPLE_PATH];
};
struct stats {
    uint64_t magic, frequency;
    uint64_t count[STATS_SYSCALLS], total[STATS_SYSCALLS], emulated[STATS_SYSCALLS];
    uint64_t head;
    struct sample ring[STATS_RING];
};
static struct stats* stats;

static inline uint64_t ticks(void) {
    uint64_t t;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(t));
    return t;
}

static void open_stats(void) {
    long fd = sys(NR_openat, AT_FDCWD, cfg.stats, 2 /* O_RDWR */ | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    struct kstat st;
    if (sys(NR_fstat, fd, &st, 0, 0) == 0 && st.size < (int64_t) sizeof(struct stats))
        sys(46 /* NR_ftruncate */, fd, sizeof(struct stats), 0, 0);
    long p = sys6(NR_mmap, 0, sizeof(struct stats), PROT_READ | PROT_WRITE, 1 /* MAP_SHARED */, fd, 0);
    sys(NR_close, fd, 0, 0, 0);
    if (p < 0 && p > -4096) return;
    stats = (struct stats*) p;
    if (stats->magic != STATS_MAGIC) {
        uint64_t frequency;
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
        stats->frequency = frequency;
        stats->magic = STATS_MAGIC;
    }
}

uint64_t stats_start(void) {
    return stats ? ticks() : 0;
}

static char walked[STACKS + 1]; /* per stack of ours (the last: none): the trap in progress took the walk */

static int stack_slot(void) {
    char* here = (char*) __builtin_frame_address(0);
    return stacks && here >= stacks && here < stacks + (long) STACKS * STACK_SIZE ? (int) ((here - stacks) / STACK_SIZE) : STACKS;
}

void stats_step(int step, uint64_t start) {
    if (stats == 0) return;
    uint64_t elapsed = ticks() - start;
    if (step == STATS_LEAF) { /* a subset of walks, including the initial probe */
        __atomic_fetch_add(&stats->count[step], 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&stats->total[step], elapsed, __ATOMIC_RELAXED);
        step = STATS_WALK;
    }
    if (step == STATS_WALK) walked[stack_slot()] = 1;
    __atomic_fetch_add(&stats->count[step], 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&stats->total[step], elapsed, __ATOMIC_RELAXED);
}

static void peak(uint64_t* value, uint64_t sample) {
    uint64_t old = __atomic_load_n(value, __ATOMIC_RELAXED);
    while (old < sample && !__atomic_compare_exchange_n(value, &old, sample, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

void stats_shm(int growth, uint64_t start, uint64_t entries) {
    if (!stats) return;
    int step = growth ? STATS_SHM_GROW : STATS_SHM_SPACE;
    uint64_t elapsed = ticks() - start;
    __atomic_fetch_add(&stats->count[step], 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&stats->total[step], elapsed, __ATOMIC_RELAXED);
    /* A reserved slot with count zero keeps older readers and the ring layout intact. */
    peak(&stats->total[STATS_SHM_PEAK], elapsed);
    peak(&stats->emulated[STATS_SHM_PEAK], entries);
}

static void count(const struct ksiginfo* info, uint64_t* sums, uint64_t start) {
    if (info->code != SYS_SECCOMP || info->errno_ != TRAP_DATA || (unsigned) info->syscall >= STATS_SYSCALLS) return;
    if (sums == stats->total) __atomic_fetch_add(&stats->count[info->syscall], 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&sums[info->syscall], ticks() - start, __ATOMIC_RELAXED);
}

/* The path of a trap to sample (one in 16 of its syscall), 0 if none. */
static const char* sampled_path(long nr, const uint64_t* x, long* dirfd) {
    *dirfd = (long) (int) x[0];
    switch (nr) {
    case NR_getxattr: case NR_lgetxattr: case NR_listxattr: case NR_llistxattr:
        *dirfd = AT_FDCWD;
        break;
    case NR_openat: case NR_openat2: case NR_newfstatat: case NR_statx: case NR_faccessat: case NR_faccessat2:
    case NR_unlinkat: case NR_linkat: case NR_readlinkat:
        x++;
        break;
    default:
        return 0;
    }
    return (__atomic_load_n(&stats->count[nr], __ATOMIC_RELAXED) & 15) == 0 ? (const char*) *x : 0;
}

/* Into the ring without a lock. The guest's string is read with
 * process_vm_readv (a bad pointer just ends it), made absolute if relative,
 * cut to its tail if long. */
static void sample_path(long nr, const char* guest, long dirfd, uint64_t spent, int walk) {
    char in[PATH_MAX], out[PATH_MAX];
    struct {
        void* base;
        size_t length;
    } local = {in, PATH_MAX - 1}, remote = {(void*) guest, PATH_MAX - 1};
    long n = sys6(NR_process_vm_readv, sys(NR_getpid, 0, 0, 0, 0), (long) &local, 1, (long) &remote, 1, 0);
    if (n <= 0) return;
    in[n] = 0;
    if (in[0] == 0 || (long) length_of(in) == n) return; /* empty, or no end within the readable bytes */
    const char* p = in;
    if (in[0] != '/' && guest_absolute(dirfd, in, out) == 0) p = out;
    uint64_t i = __atomic_fetch_add(&stats->head, 1, __ATOMIC_RELAXED);
    struct sample* s = &stats->ring[i % STATS_RING];
    __atomic_store_n(&s->seq, 0, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    s->nr = (uint32_t) nr;
    s->walk = (uint32_t) walk;
    s->ticks = spent;
    unsigned long len = length_of(p);
    if (len >= SAMPLE_PATH) {
        memcpy(s->path, "...", 3);
        memcpy(s->path + 3, p + len - (SAMPLE_PATH - 4), SAMPLE_PATH - 3);
    } else {
        memcpy(s->path, p, len + 1);
    }
    __atomic_store_n(&s->seq, i + 1, __ATOMIC_RELEASE);
}

/* -- Handler ------------------------------------------------------------------------------- */

static void on_trap(struct ksiginfo* info, struct kucontext* uc) {
    uint64_t* x = uc->mcontext.regs;
    if (info->syscall == NR_rt_sigprocmask) {
        x[0] = (uint64_t) do_sigprocmask(&uc->sigmask, (long) x[0], (const uint64_t*) x[1], (uint64_t*) x[2],
                                         (long) x[3]);
        return;
    }
    if (info->syscall == NR_rt_sigreturn) {
        /* The mask in the frame comes back with no rt_sigprocmask(): a handler
         * may have put SIGSYS there (FEX's, with the x86 guest's mask). The
         * frame (siginfo, then the ucontext) is at sp; the real call goes
         * from the gadget once this handler returns. */
        ((struct kucontext*) (uc->mcontext.sp + 128))->sigmask &= ~SIGSYS_BIT;
        uc->mcontext.pc = (uintptr_t) burrow_gadget;
        return;
    }
    if (info->syscall == NR_rt_sigsuspend || info->syscall == NR_ppoll || info->syscall == NR_pselect6 ||
        info->syscall == NR_epoll_pwait || info->syscall == NR_epoll_pwait2) {
        x[0] = (uint64_t) wait_masked(info->syscall, x);
        return;
    }
    /* A path-mutating call may answer another way for the paths path.c remembers; counted before
     * and after, so that a path another process proves meanwhile is not taken for current. */
    int mutates = path_mutates(info->syscall);
    if (mutates) paths_changed();
    x[0] = (uint64_t) emulate(info->syscall, x);
    if (mutates) paths_changed();
}

static __attribute__((noinline)) void on_sigsys(int sig, struct ksiginfo* info, struct kucontext* uc) {
    if (info->code != SYS_SECCOMP || info->errno_ != TRAP_DATA) {
        foreign(sig, info, uc);
        return;
    }
    if (stats == 0) {
        on_trap(info, uc);
        return;
    }
    uint64_t start = ticks();
    long dirfd;
    const char* path = sampled_path(info->syscall, uc->mcontext.regs, &dirfd); /* before x[0] is the result */
    int slot = stack_slot();
    walked[slot] = 0;
    on_trap(info, uc);
    count(info, stats->emulated, start);
    if (path) sample_path(info->syscall, path, dirfd, ticks() - start, walked[slot]);
}

/* The handler needs tens of KB, more than the signal stacks guests set up
 * (Firefox's threads: 20 KB, Go's: 32 KB), so it runs on one of these, owned
 * by a thread id. The stack is also the thread's sigaltstack meanwhile: a
 * nested signal (a trapped syscall in a guest SIGSYS handler) must go below
 * it, not at the top of the guest's sigaltstack, where the outer frame lives. */
static int stack_owner[STACKS];

struct kstack {
    void* sp;
    int flags;
    size_t size;
};
static struct kstack saved_stack[STACKS]; /* the guest's sigaltstack, per stack of ours in use */
static char stack_switched[STACKS];

extern void burrow_call_on_stack(long a, void* b, void* c, void* fn, char* top);

static int claim_stack(void) {
    int tid = (int) sys(NR_gettid, 0, 0, 0, 0);
    for (int pass = 0; stacks != 0 && pass < 2; pass++) {
        for (int i = 0; i < STACKS; i++) {
            int free_slot = 0;
            if (__atomic_compare_exchange_n(&stack_owner[i], &free_slot, tid, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return i;
        }
        /* Owners gone: the parent's threads after a fork, a vfork child that
         * exec'd. shortcut: a live CLONE_VM child of another process can lose
         * its stack here, only when all are taken. */
        long pid = sys(NR_getpid, 0, 0, 0, 0);
        for (int i = 0; i < STACKS; i++) {
            int owner = __atomic_load_n(&stack_owner[i], __ATOMIC_RELAXED);
            if (owner != 0 && sys(NR_tgkill, pid, owner, 0, 0) == -ESRCH)
                __atomic_compare_exchange_n(&stack_owner[i], &owner, 0, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        }
    }
    return -1;
}

#define FAULTS (1ull << (4 - 1) /* SIGILL */ | 1ull << (5 - 1) /* SIGTRAP */ | 1ull << (7 - 1) /* SIGBUS */ | \
                1ull << (8 - 1) /* SIGFPE */ | 1ull << (11 - 1) /* SIGSEGV */)

/* The calls that leave the mask to a new program or to a handler of the guest's. */
static int hands_over(const struct ksiginfo* info) {
    if (info->code != SYS_SECCOMP || info->errno_ != TRAP_DATA) return 1; /* foreign(): accept(), a guest handler */
    return info->syscall == NR_execve || info->syscall == NR_execveat;
}

/* The guest's signals stay blocked (sa_mask) through an emulated call, but the
 * faults it lets in: the kernel delivers what came meanwhile when our handler
 * returns, at the trapped syscall like a real one's. A handler run inside
 * ours sees our gadget and stack as the interrupted context, and Wine takes
 * a context that is neither its kernel stack nor ARM64EC code for emulated
 * x86-64 code: its SIGUSR1 (APCs, suspension) sent 64-bit Windows programs
 * into our gadget. Only a call that waits lets them in, for as long as it
 * waits (waiting()). */
static void open_signals(const struct ksiginfo* info, const struct kucontext* uc) {
    uint64_t mask = uc->sigmask;
    if (!hands_over(info)) mask |= ~(FAULTS | SIGSYS_BIT);
    sys(NR_rt_sigprocmask, SIG_SETMASK, &mask, 0, 8);
}

static struct kucontext* trapped_from[STACKS]; /* the frame of the trap handled on each stack of ours */

/* A syscall that may wait, with the guest's signals let in meanwhile so that
 * they interrupt it. shortcut: their handlers still see our context then;
 * the call would have to be made from the guest's own stack. */
long waiting(long nr, long a, long b, long c, long d, long e, long f) {
    char* here = (char*) __builtin_frame_address(0);
    if (stacks == 0 || here < stacks || here >= stacks + (long) STACKS * STACK_SIZE) return sys6(nr, a, b, c, d, e, f);
    const struct kucontext* uc = trapped_from[(here - stacks) / STACK_SIZE];
    if (uc == 0) return sys6(nr, a, b, c, d, e, f);
    uint64_t open = uc->sigmask & ~SIGSYS_BIT, closed = open | ~(FAULTS | SIGSYS_BIT);
    sys(NR_rt_sigprocmask, SIG_SETMASK, &open, 0, 8);
    long r = sys6(nr, a, b, c, d, e, f);
    sys(NR_rt_sigprocmask, SIG_SETMASK, &closed, 0, 8);
    return r;
}

/* On a stack of ours, which becomes the sigaltstack. Changed from here: the
 * kernel refuses to change it from the sigaltstack in use, where SA_ONSTACK
 * may have put the handler. Signals are blocked until then (sa_mask): one
 * would go at the top of the guest's sigaltstack, over our frame. */
static void on_our_stack(int sig, struct ksiginfo* info, struct kucontext* uc) {
    int slot = (int) (((char*) __builtin_frame_address(0) - stacks) / STACK_SIZE);
    struct kstack ours = {stacks + (long) slot * STACK_SIZE, 0, STACK_SIZE};
    /* No guest sigaltstack (the frame's uc_stack says SS_DISABLE): a nested
     * signal goes below sp, on our stack, and there is nothing to switch. */
    stack_switched[slot] = !(uc->stack.flags & 2 /* SS_DISABLE */) && sys(NR_sigaltstack, &ours, &saved_stack[slot], 0, 0) == 0;
    open_signals(info, uc);
    trapped_from[slot] = hands_over(info) ? 0 : uc;
    on_sigsys(sig, info, uc);
    trapped_from[slot] = 0;
}

static void on_sigsys_entry(int sig, struct ksiginfo* info, struct kucontext* uc) {
    uint64_t start = stats ? ticks() : 0;
    int slot = claim_stack();
    if (slot < 0) {
        sys(NR_rt_sigprocmask, SIG_SETMASK, &uc->sigmask, 0, 8); /* no frame for waiting(): open throughout */
        on_sigsys(sig, info, uc);
    } else {
        burrow_call_on_stack(sig, info, uc, (void*) on_our_stack, stacks + (long) (slot + 1) * STACK_SIZE);
        /* Back off our stack, where the kernel lets the guest's come back. */
        if (stack_switched[slot]) {
            saved_stack[slot].flags &= ~1; /* SS_ONSTACK, reported only */
            sys(NR_sigaltstack, &saved_stack[slot], 0, 0, 0);
        }
        __atomic_store_n(&stack_owner[slot], 0, __ATOMIC_RELEASE);
    }
    if (stats) count(info, stats->total, start);
}

void install_handler(void) {
    long p = sys6(NR_mmap, 0, (long) STACKS * STACK_SIZE, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    stacks = p < 0 && p > -4096 ? 0 : (char*) p;
    if (cfg.stats[0]) open_stats();
    /* SA_ONSTACK: the kernel's frame goes on the guest's sigaltstack if it has
     * one, not on the thread's stack, which may be a goroutine's few KB. The
     * handler itself moves to a stack of ours, all signals blocked meanwhile
     * but SIGSYS (a blocked trap would kill). */
    struct ksigaction act = {(uintptr_t) on_sigsys_entry, SA_SIGINFO | SA_NODEFER | SA_ONSTACK | SA_RESTORER,
                             (uintptr_t) burrow_sigreturn, ~(1ull << (SIGSYS - 1))};
    if (sys(NR_rt_sigaction, SIGSYS, &act, 0, 8) < 0) die("cannot install the SIGSYS handler", 0);
}
