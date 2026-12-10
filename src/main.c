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

/* The first line of the guest's /etc/hostname, as a boot would set it. */
static void read_hostname(void) {
    char host[PATH_MAX], buf[sizeof(cfg.hostname)];
    if (host_path(AT_FDCWD, "/etc/hostname", 1, host) < 0) return;
    long fd = sys(NR_openat, AT_FDCWD, host, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return;
    long n = sys(NR_read, fd, buf, sizeof(buf) - 1, 0);
    sys(NR_close, fd, 0, 0, 0);
    long length = 0;
    while (length < n && buf[length] != '\n' && buf[length] != ' ' && buf[length] != '\t') length++;
    memcpy(cfg.hostname, buf, length);
    cfg.hostname[length] = 0;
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

static void reaped(long pid, int status) {
    if (pid == main_child) main_status = status;
}

/* With --robust the supervisor sleeps on the gate page, not in wait4(): a signal
 * pokes it, so one that arrives before the futex wait is not lost. */
static void on_stop(int sig) {
    (void) sig;
    stop_requested = 1;
    if (cfg.robust) managed_poke();
}

static void on_child(int sig) {
    (void) sig;
    managed_poke();
}

/* The parent of process @pid, from /proc/<pid>/stat, or -1. */
static long parent_of(long pid) {
    char path[48] = "/proc/";
    memcpy(format_unsigned(path + 6, (unsigned long) pid), "/stat", 6);
    static const int ppid[] = {4};
    unsigned long parent;
    return stat_fields(path, 1, ppid, &parent) ? (long) parent : -1;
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
        while ((pid = sys(NR_wait4, -1, &status, 1 /* WNOHANG */, 0)) > 0) reaped(pid, status);
        if (killed == 0) return;
    }
}

static __attribute__((noreturn)) void supervise(long child) {
    main_child = child;
    if (cfg.robust) {
        struct ksigaction child_signal = {(uintptr_t) on_child, 0, 0, 0};
        sys(NR_rt_sigaction, SIGCHLD, &child_signal, 0, 8);
    }
    while (main_status < 0) {
        int status;
        unsigned seen = cfg.robust ? managed_wakes() : 0;
        long r = sys(NR_wait4, -1, &status, cfg.robust ? 1 /* WNOHANG */ : 0, 0);
        if (r > 0) reaped(r, status);
        else if (r == -EINTR && stop_requested) kill_tree();
        else if (r == 0 && stop_requested) stop_requested = 0, kill_tree();
        else if (r == 0) managed_wait(seen, managed_supervise());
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
        if (same(a, "--allow-app-ports")) { cfg.allow_app_ports = 1; continue; }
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
        /* The size /dev/shm may hold, in bytes (shm.c); without it, half the RAM up to 4 GiB. */
        else if (same(a, "--shm-cap")) {
            const char* p = argv[++i];
            unsigned long v = parse_unsigned(&p);
            if (*p || !v) die("bad shm cap ", argv[i]);
            cfg.shm_cap = v;
        }
        else die("unknown option ", a);
    }
    if (root == 0 || i >= argc)
        die("usage: burrow -r ROOTFS [-b HOST[:GUEST]]... [-k GUEST]... [-w DIR] [-d DNS_PORT] [-s STATS_FILE] [-x X86_INTERPRETER] [--shm-cap BYTES] [--robust] [--allow-app-ports] PROGRAM [ARG]...", 0);
    cfg.exec_fd = -1;
    cfg.prog_fd = -1;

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
    path_cache_switch(envp);
    dri_init();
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
    read_hostname();

    sys(NR_prctl, PR_SET_CHILD_SUBREAPER, 1, 0, 0);
    struct ksigaction stop = {(uintptr_t) on_stop, 0, 0, 0};
    const int stop_signals[] = {1 /* SIGHUP */, 2 /* SIGINT */, 15 /* SIGTERM */};
    for (int s = 0; s < 3; s++) sys(NR_rt_sigaction, stop_signals[s], &stop, 0, 8);
    /* With --robust, the mapping pool: the supervisor's references to what the guests share, so that it can
     * recover a dead thread's robust futexes. Without it nothing is tracked (managed-maps.c) and no mapping
     * call traps; if it cannot be made, say so and run the session as a plain one. */
    if (robust_requested && managed_pool_init() < 0) {
        say("robust mapping pool unavailable", "", 0);
        robust_requested = 0;
    }
    cfg.robust = robust_requested;
    shm_setup(); /* the size /dev/shm may hold: decided once, in the state every guest starts with */
    long child = sys6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (child < 0) die("cannot fork", 0);
    if (child > 0) supervise(child);
    if (robust_requested) managed_pool_guest();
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
        path_cache_switch(envp); /* execve() emptied it: its cache goes with the image */
        load_and_run(sp);
    }
    launch(argc, argv, envp);
}
