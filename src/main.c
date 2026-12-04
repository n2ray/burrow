/*
 * Entry point: the loader of an emulated execve() when BURROW is in the
 * environment, the launcher otherwise:
 *
 *   burrow -r ROOTFS [-b HOST[:GUEST]]... [-w GUEST_DIR] [-d DNS_PORT] [-s STATS_FILE] [-x X86_INTERPRETER] [--] PROGRAM [ARG]...
 *
 * The launcher stays as the parent of the guest's process tree, like proot
 * with --kill-on-exit: when the program exits, or the launcher gets SIGTERM
 * (Process.destroy()), it kills what is left of the tree and exits with the
 * program's status.
 */

#include "burrow.h"

/* Removes envp[@index] from the stack the kernel built: the pointers after it,
 * up to the end of the auxiliary vector, move down one slot. */
static void remove_env(char** envp, long index) {
    long e = index;
    while (envp[e]) e++;
    uint64_t* auxv = (uint64_t*) (envp + e + 1);
    long a = 0;
    while (auxv[a] != 0) a += 2;
    char** end = (char**) (auxv + a + 2);
    memmove(envp + index, envp + index + 1, (char*) end - (char*) (envp + index + 1));
}

/* The host path of the open descriptor @fd, without symlinks. */
static long fd_path(long fd, char* out, long size) {
    char link[32] = "/proc/self/fd/";
    format_unsigned(link + 14, (unsigned long) fd);
    long n = sys(NR_readlinkat, AT_FDCWD, link, out, size - 1);
    if (n >= 0) out[n] = 0;
    return n;
}

static void add_bind(const char* spec) {
    if (cfg.bind_count == MAX_BINDS) die("too many bindings", 0);
    struct bind* b = &cfg.binds[cfg.bind_count++];
    long colon = 0;
    while (spec[colon] && spec[colon] != ':') colon++;
    if (colon >= (long) sizeof(b->host)) die("binding too long: ", spec);
    memcpy(b->host, spec, colon);
    b->host[colon] = 0;
    /* A relative host path is from the launcher's directory: made absolute, without symlinks. */
    if (b->host[0] != '/') {
        long fd = sys(NR_openat, AT_FDCWD, b->host, O_PATH | O_CLOEXEC, 0);
        if (fd < 0 || fd_path(fd, b->host, sizeof(b->host)) <= 0) die("cannot open the binding ", spec);
        sys(NR_close, fd, 0, 0, 0);
    }
    /* A relative guest path is from the guest's root. */
    const char* guest = spec[colon] ? spec + colon + 1 : spec;
    long slash = guest[0] != '/';
    if (slash) b->guest[0] = '/';
    long g = guest == spec ? colon : length_of(guest);
    if (slash + g >= (long) sizeof(b->guest)) die("binding too long: ", spec);
    memcpy(b->guest + slash, guest, g);
    b->guest[slash + g] = 0;
    b->host_length = length_of(b->host);
    b->guest_length = length_of(b->guest);
    /* "/dev/" and "/dev" are the same binding. */
    while (b->guest_length > 1 && b->guest[b->guest_length - 1] == '/') b->guest[--b->guest_length] = 0;
    while (b->host_length > 1 && b->host[b->host_length - 1] == '/') b->host[--b->host_length] = 0;
}

/* -- Supervisor ---------------------------------------------------------------- */

#define NR_kill 129
#define NR_clone 220
#define NR_wait4 260
#define SIGKILL 9
#define SIGCHLD 17
#define PR_SET_CHILD_SUBREAPER 36
#define MAX_PROCESSES 4096

static volatile int stop_requested;
static long main_child = -1;
static int main_status = -1; /* its wait status, once reaped */

/* Opt-in: observe only the child that we launch and descendants automatically
 * reported by the kernel. We never scan /proc for trace attachment targets. */
#define NR_ptrace 117
#define PTRACE_CONT 7
#define PTRACE_SEIZE 0x4206
#define PTRACE_LISTEN 0x4208
#define PTRACE_EVENT_EXIT 6
#define PTRACE_EVENT_STOP 128
#define WAIT_ALL 0x40000000
static int tracing;
extern void robust_supervisor_exit(long tid);
extern int managed_pool_init(void);
extern void managed_pool_guest(void);

/* Keep the procfs directory alive while its tracee can have a robust
 * registration. On Android the dentry can otherwise be reclaimed and
 * recreated with a different inode while the same thread is still alive.
 * Descriptors stay in the supervisor, outside the guest's fd table. */
static struct task_pin { long tid, fd; } pins[MAX_PROCESSES];
static unsigned pin_count;

static void pin_task(long tid) {
    for (unsigned i = 0; i < pin_count; i++)
        if (pins[i].tid == tid) return;
    if (pin_count == MAX_PROCESSES) return;
    char path[40] = "/proc/";
    format_unsigned(path + 6, (unsigned long)tid);
    long fd = sys(NR_openat, AT_FDCWD, path, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd >= 0) pins[pin_count++] = (struct task_pin){tid, fd};
}

static void unpin_task(long tid) {
    for (unsigned i = 0; i < pin_count; i++) {
        if (pins[i].tid != tid) continue;
        sys(NR_close, pins[i].fd, 0, 0, 0);
        pins[i] = pins[--pin_count];
        return;
    }
}

static void reaped(long pid, int status) {
    if (tracing && (status & 0xff) == 0x7f) {
        unsigned event = (unsigned)status >> 16;
        unsigned sig = ((unsigned)status >> 8) & 0xff;
        if (event == PTRACE_EVENT_STOP) pin_task(pid);
        if (event == 4 /* PTRACE_EVENT_EXEC */) {
            unsigned long former_tid = 0;
            if (sys(NR_ptrace, 0x4201 /* PTRACE_GETEVENTMSG */, pid, 0, (long)&former_tid) == 0 &&
                former_tid && former_tid != (unsigned long)pid) {
                unpin_task((long)former_tid);
                unpin_task(pid);
            }
            pin_task(pid);
        }
        if (event == PTRACE_EVENT_EXIT) robust_supervisor_exit(pid);
        /* SEIZE reports inherited job control stops separately from signal
         * delivery. LISTEN keeps the task stopped until SIGCONT. */
        if (event == PTRACE_EVENT_STOP && sig >= 19 && sig <= 22) {
            sys(NR_ptrace, PTRACE_LISTEN, pid, 0, 0);
        } else {
            sys(NR_ptrace, PTRACE_CONT, pid, 0, event ? 0 : sig);
        }
        return;
    }
    if (tracing) unpin_task(pid);
    if (pid == main_child) main_status = status;
}

static void on_stop(int sig) {
    (void) sig;
    stop_requested = 1;
}

/* The parent of process @pid, from /proc/<pid>/stat, or -1. */
static long parent_of(long pid) {
    char path[48] = "/proc/", buf[512];
    char* end = format_unsigned(path + 6, (unsigned long) pid);
    memcpy(end, "/stat", 6);
    long fd = sys(NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    long n = sys(NR_read, fd, buf, sizeof(buf) - 1, 0);
    sys(NR_close, fd, 0, 0, 0);
    if (n <= 0) return -1;
    buf[n] = 0;
    /* "pid (comm) state ppid ...": comm may hold anything, ")" included. */
    long close_paren = -1;
    for (long i = 0; i < n; i++)
        if (buf[i] == ')') close_paren = i;
    if (close_paren < 0 || close_paren + 4 >= n) return -1;
    const char* p = buf + close_paren + 4;
    return (long) parse_unsigned(&p);
}

/* Kills every process below this one. Orphans come back to us as their
 * subreaper, so each one's chain of parents ends here. */
static void kill_tree(void) {
    static int pids[MAX_PROCESSES], parents[MAX_PROCESSES];
    static unsigned char mine[MAX_PROCESSES];
    long self = sys(NR_getpid, 0, 0, 0, 0);
    for (int round = 0; round < 100; round++) {
        long dir = sys(NR_openat, AT_FDCWD, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dir < 0) return;
        int count = 0;
        char entries[4096];
        long n;
        while ((n = sys(NR_getdents64, dir, entries, sizeof(entries), 0)) > 0) {
            for (long at = 0; at < n;) {
                uint16_t length = *(uint16_t*) (entries + at + 16);
                const char* name = entries + at + 19;
                at += length;
                if (name[0] < '1' || name[0] > '9' || count == MAX_PROCESSES) continue;
                long pid = (long) parse_unsigned(&name);
                long parent = parent_of(pid);
                if (parent < 0) continue;
                pids[count] = (int) pid;
                parents[count] = (int) parent;
                mine[count] = 0;
                count++;
            }
        }
        sys(NR_close, dir, 0, 0, 0);
        for (int changed = 1; changed;) {
            changed = 0;
            for (int i = 0; i < count; i++) {
                if (mine[i]) continue;
                int below = parents[i] == self;
                for (int j = 0; j < count && !below; j++) below = mine[j] && pids[j] == parents[i];
                if (below) mine[i] = 1, changed = 1;
            }
        }
        int killed = 0;
        for (int i = 0; i < count; i++)
            if (mine[i] && sys(NR_kill, pids[i], SIGKILL, 0, 0) == 0) killed++;
        int status;
        long pid;
        while ((pid = sys(NR_wait4, -1, &status, (tracing ? WAIT_ALL : 0) | 1 /* WNOHANG */, 0)) > 0) reaped(pid, status);
        if (killed == 0) return;
    }
}

static __attribute__((noreturn)) void supervise(long child) {
    main_child = child;
    while (main_status < 0) {
        int status;
        long r = sys(NR_wait4, -1, &status, tracing ? WAIT_ALL : 0, 0);
        if (r > 0) reaped(r, status);
        else if (r == -EINTR && stop_requested) kill_tree();
        else if (r != -EINTR) break; /* ECHILD */
    }
    kill_tree();
    int s = main_status;
    int code = s < 0 ? 1 : (s & 0x7f) == 0 ? (s >> 8) & 0xff : 128 + (s & 0x7f);
    sys(NR_exit_group, code, 0, 0, 0);
    __builtin_unreachable();
}

static void launch(long argc, char** argv, char** envp) {
    const char* root = 0;
    const char* workdir = "/";
    int robust_requested = 0;
    long i = 1;
    const char* keep[MAX_KEEPS];
    int keep_count = 0;
    for (; i < argc; i++) {
        const char* a = argv[i];
        if (same(a, "--")) {
            i++;
            break;
        }
        if (a[0] != '-') break;
        if (same(a, "--robust")) { robust_requested = 1; continue; }
        if (i + 1 >= argc) die("missing value for ", a);
        if (same(a, "-r")) root = argv[++i];
        else if (same(a, "-b")) add_bind(argv[++i]);
        else if (same(a, "-B")) { add_bind(argv[++i]); cfg.binds[cfg.bind_count - 1].walked = 1; } /* local: symlinks in it are guest paths */
        else if (same(a, "-w")) workdir = argv[++i];
        else if (same(a, "-k")) {
            if (keep_count == MAX_KEEPS) die("too many kept paths", 0);
            keep[keep_count++] = argv[++i];
        }
        else if (same(a, "-d")) {
            const char* p = argv[++i];
            unsigned long port = parse_unsigned(&p);
            if (*p || port == 0 || port > 65535) die("bad DNS port ", argv[i]);
            cfg.dns_port = (uint16_t) port;
        }
        else if (same(a, "-s")) {
            const char* p = argv[++i];
            if (p[0] != '/' || copy(cfg.stats, sizeof(cfg.stats), p) < 0) die("bad statistics file ", p);
        }
        else if (same(a, "-x")) {
            const char* p = argv[++i];
            if (p[0] != '/' || copy(cfg.x86, sizeof(cfg.x86), p) < 0) die("bad x86 interpreter ", p);
        }
        else die("unknown option ", a);
    }
    if (root == 0 || i >= argc)
        die("usage: burrow -r ROOTFS [-b HOST[:GUEST]]... [-k GUEST]... [-w DIR] [-d DNS_PORT] [-s STATS_FILE] [-x X86_INTERPRETER] PROGRAM [ARG]...", 0);
    cfg.exec_fd = -1;

    long fd = sys(NR_openat, AT_FDCWD, root, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0 || (cfg.root_length = fd_path(fd, cfg.root, sizeof(cfg.root))) <= 1) die("cannot open the rootfs ", root);
    sys(NR_close, fd, 0, 0, 0);
    set_root_alias();
    if (cfg.root_length + 17 > (long) sizeof(cfg.ipc)) die("the rootfs path is too long: ", root);
    memcpy(cfg.ipc, cfg.root, cfg.root_length);
    memcpy(cfg.ipc + cfg.root_length, "/tmp/.burrow-ipc", 17);
    if (sys(NR_readlinkat, AT_FDCWD, "/proc/self/exe", cfg.self, sizeof(cfg.self) - 1) <= 0)
        die("cannot find Burrow's own binary", 0);
    cfg.real_uid = (uint32_t) sys(NR_getuid, 0, 0, 0, 0);
    cfg.real_gid = (uint32_t) sys(NR_getgid, 0, 0, 0, 0);
    /* ids[] start at 0: the guest is root, in group root only. */
    cfg.group_count = 1;

    /* Before any path: Android may trap a syscall of ours (openat2), and the
     * handler turns that into ENOSYS instead of a death by SIGSYS. */
    install_handler();
    /* -k: what the guest finds at these paths now (a binding, or a directory
     * of the rootfs) is bound there again in every root it chroot()s or
     * pivots into. A GPU driver that lives outside the sandbox's tree, with
     * the Android trees it loads from, then also works in bwrap's sandboxes:
     * the Steam Runtime shares neither /usr/local nor what it cannot stat. */
    for (int k = 0; k < keep_count; k++) {
        struct bind* b = &cfg.keeps[cfg.keep_count];
        char resolved[PATH_MAX], kept[PATH_MAX];
        if (keep[k][0] != '/') die("bad kept path ", keep[k]);
        if (to_host(keep[k], 1, kept, resolved) < 0) continue; /* not in this system: a phone without /odm */
        long g = copy(b->guest, sizeof(b->guest), resolved), h = copy(b->host, sizeof(b->host), kept);
        if (g <= 1 || h < 0) die("kept path too long: ", keep[k]);
        b->guest_length = g;
        b->host_length = h;
        b->walked = guest_walked(resolved);
        cfg.keep_count++;
    }

    char host[PATH_MAX];
    long r = host_path(AT_FDCWD, workdir, 1, host);
    if (r < 0 || sys(NR_chdir, host, 0, 0, 0) < 0) die("cannot enter ", workdir);

    sys(NR_prctl, PR_SET_CHILD_SUBREAPER, 1, 0, 0);
    struct ksigaction stop = {(uintptr_t) on_stop, 0, 0, 0};
    const int stop_signals[] = {1 /* SIGHUP */, 2 /* SIGINT */, 15 /* SIGTERM */};
    for (int s = 0; s < 3; s++) sys(NR_rt_sigaction, stop_signals[s], &stop, 0, 8);
    if (robust_requested && managed_pool_init() < 0) {
        say("robust mapping pool unavailable", "", 0);
        robust_requested = 0;
    }
    int gate[2];
    if (robust_requested && sys(59 /* pipe2 */, gate, O_CLOEXEC, 0, 0) < 0)
        die("cannot create robust supervision gate", 0);
    long child = sys6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (child < 0) die("cannot fork", 0);
    if (child > 0) {
        if (robust_requested) {
            sys(NR_close, gate[0], 0, 0, 0);
            /* FORK, VFORK, CLONE, EXEC (no synthetic SIGTRAP), EXIT. */
            unsigned options = 2 | 4 | 8 | 16 | 64;
            unsigned char enabled = sys(NR_ptrace, PTRACE_SEIZE, child, 0, options) == 0;
            tracing = enabled;
            if (enabled) pin_task(child);
            if (!enabled) say("robust supervision unavailable", "", 0);
            long written;
            do written = sys(NR_write, gate[1], &enabled, 1, 0); while (written == -EINTR);
            sys(NR_close, gate[1], 0, 0, 0);
        }
        supervise(child);
    }
    if (robust_requested) {
        sys(NR_close, gate[1], 0, 0, 0);
        unsigned char enabled = 0;
        long received;
        do received = sys(NR_read, gate[0], &enabled, 1, 0); while (received == -EINTR);
        sys(NR_close, gate[0], 0, 0, 0);
        if (received != 1) die("lost robust supervisor", 0);
        managed_pool_guest();
        cfg.robust = enabled;
    }
    struct ksigaction dfl = {0, 0, 0, 0};
    for (int s = 0; s < 3; s++) sys(NR_rt_sigaction, stop_signals[s], &dfl, 0, 8);
    /* The app's blocked signals (SIGQUIT, SIGUSR1, SIGPIPE, 32: glibc's SIGCANCEL) are not the guest's. */
    uint64_t none = 0;
    sys(NR_rt_sigprocmask, 2 /* SIG_SETMASK */, &none, 0, 8);
    /* Nor the app's umask (077): files made in the guest (apt's keyrings, /etc) must stay readable to its users. */
    sys(NR_umask, 022, 0, 0, 0);
    /* Nor the CPU affinity of the app thread that started us (xdesx pins its X server's threads: the guest
     * got 5 of 8 cores): every CPU, which the kernel narrows to what the app's cpuset allows. */
    uint64_t every_cpu[16];
    for (int c = 0; c < 16; c++) every_cpu[c] = ~0ull;
    sys(122 /* NR_sched_setaffinity */, 0, sizeof(every_cpu), (long) every_cpu, 0);

    r = install_filter();
    if (r < 0) die("cannot install the seccomp filter", 0);
    r = emulate_execve(AT_FDCWD, argv[i], argv + i, envp, 0);
    char number[24];
    format_unsigned(number, (unsigned long) -r);
    say("cannot execute ", argv[i], 0);
    die("errno ", number);
}

void burrow_main(long* sp) {
    long argc = sp[0];
    char** argv = (char**) (sp + 1);
    char** envp = argv + argc + 1;
    for (long e = 0; envp[e]; e++) {
        if (!starts_with(envp[e], "BURROW=")) continue;
        if (!decode_config(envp[e] + 7)) die("bad state in BURROW", 0);
        remove_env(envp, e);
        install_handler();
        load_and_run(sp);
    }
    launch(argc, argv, envp);
}
