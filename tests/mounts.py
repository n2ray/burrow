# Mounts: bind mounts as bindings of the process (bwrap's sandboxes), unshare,
# the new mount API, an executable stack.
import ctypes
import errno
import os
import shutil
import sys
import tempfile

from lib import harness

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


harness.expire(60)  # the test takes 0.1 s; a mount or bwrap that never returns must not hold the suite


libc = ctypes.CDLL(None, use_errno=True)
MS_BIND, MS_REC, MS_REMOUNT, MS_RDONLY = 4096, 16384, 32, 1


def mount(source, target, fstype=None, flags=MS_BIND):
    r = libc.mount(source and source.encode(), target.encode(), fstype and fstype.encode(), flags, None)
    return 0 if r == 0 else ctypes.get_errno()


def in_child(f):
    """f() in a forked child; whether it returned true."""
    pid = harness.fork()
    if pid == 0:
        try:
            good = f()
        except Exception as e:
            print("     " + repr(e))
            good = False
        os._exit(0 if good else 1)
    return os.waitpid(pid, 0)[1] == 0


d = os.path.realpath(tempfile.mkdtemp(prefix="burrow-mounts."))
os.makedirs(d + "/src/sub")
with open(d + "/src/sub/file", "w") as out:
    out.write("bound")
os.symlink("/etc/debian_version", d + "/src/abs")  # a guest path, also through the binding
os.link(d + "/src/sub/file", d + "/src/hard")  # link2symlink's on Android
os.makedirs(d + "/root/mnt")
os.makedirs(d + "/root/etc")
os.makedirs(d + "/empty")
release = open("/etc/debian_version").read()


def bind():
    if mount(d + "/src", d + "/empty") != 0:
        return False
    return (sorted(os.listdir(d + "/empty")) == sorted(os.listdir(d + "/src"))
            and open(d + "/empty/sub/file").read() == "bound" and open(d + "/empty/abs").read() == release
            and open(d + "/empty/hard").read() == "bound")


ok(in_child(bind), "bind mount, its guest symlinks and hard links")
ok(os.listdir(d + "/empty") == [], "the parent has no such binding")

# A parent component after a binding is resolved in the guest.
ok(os.path.realpath("/proc/..") == "/" and os.path.samefile("/proc/..", "/"), "/proc/.. is /")
ok(os.path.samefile("/proc/self/../../etc", "/etc"), ".. out of a binding, deeper")


def sibling_shm():
    # XDesX binds /dev from the host and a separate directory at /dev/shm.
    if mount(d + "/src", "/dev/shm") != 0:
        return False
    return os.path.samefile("/dev/shm", d + "/src") and os.path.samefile("/dev/pts/../shm", "/dev/shm")


ok(in_child(sibling_shm), "/dev/pts/../shm and /dev/shm resolve to the separate shm binding")


def unmount():
    return mount(d + "/src", d + "/empty") == 0 and libc.umount2((d + "/empty").encode(), 0) == 0 \
        and os.listdir(d + "/empty") == []


ok(in_child(unmount), "umount2 drops the binding")


def child_sees():
    if mount(d + "/src", d + "/empty") != 0:
        return False
    pid = harness.fork()
    if pid == 0:
        os.execv("/bin/sh", ["sh", "-c", "test \"$(cat %s/empty/sub/file)\" = bound" % d])
    return os.waitpid(pid, 0)[1] == 0


ok(in_child(child_sees), "children and exec keep the binding")


def sandbox():
    """bwrap's way: binds into a new root in a tmpfs, then chroot."""
    t = d + "/empty"
    if mount("tmpfs", t, "tmpfs", 0) or os.listdir(t) != []:
        return False
    os.makedirs(t + "/root/mnt")
    os.mkdir(t + "/root/etc")
    if mount(d + "/src", t + "/root/mnt") or mount("/etc", t + "/root/etc"):
        return False
    if mount(None, t + "/root/etc", None, MS_REMOUNT | MS_BIND | MS_RDONLY):
        return False
    os.chroot(t + "/root")
    os.chdir("/")
    return (sorted(os.listdir("/")) == ["etc", "mnt"] and open("/mnt/sub/file").read() == "bound"
            and open("/mnt/abs").read() == release and open("/mnt/hard").read() == "bound"
            and os.path.realpath("/mnt/sub/file") == "/mnt/sub/file")


ok(in_child(sandbox), "bindings into a new root, then chroot")


def recursive():
    """A recursive bind takes the bindings below its source along (Flatpak's /dev and /dev/dri)."""
    os.makedirs(d + "/outer/inner")
    os.makedirs(d + "/root/dev")
    if mount(d + "/src", d + "/outer/inner") or mount(d + "/outer", d + "/root/dev", flags=MS_BIND | MS_REC):
        return False
    rec = open(d + "/root/dev/inner/sub/file").read() == "bound"
    if mount(d + "/outer", d + "/root/mnt"):
        return False
    plain = os.listdir(d + "/root/mnt/inner") == []
    # Into a new root built inside the source: the root's own bindings stay out.
    os.makedirs(d + "/root/up")
    if mount(d, d + "/root/up", flags=MS_BIND | MS_REC):
        return False
    return (rec and plain and open(d + "/root/up/outer/inner/sub/file").read() == "bound"
            and not os.path.exists(d + "/root/up/root/dev/inner"))


ok(in_child(recursive), "a recursive bind takes the bindings below, a plain one not")
# Flatpak shares /sys/dev and the others only if access() lets read them.
ok(all(os.access(p, os.R_OK | os.X_OK) for p in ("/sys/class", "/sys/dev", "/sys/devices") if os.path.isdir(p)),
   "the directories of /sys are readable")


def as_user(unshare):
    def f():
        os.setgid(1000)
        os.setuid(1000)
        if unshare:
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
        return mount(d + "/src", d + "/empty") == (0 if unshare else errno.EPERM)
    return f


if os.getuid() == 0:
    ok(in_child(as_user(False)), "a user may not mount")
    ok(in_child(as_user(True)), "a user may in a namespace of its own")

syscall = libc.syscall
syscall.restype = ctypes.c_long
ctypes.set_errno(0)
r = syscall(428, -100, b"/", 0)  # open_tree(AT_FDCWD, "/", 0)
ok(r == -1 and ctypes.get_errno() == errno.ENOSYS, "open_tree is ENOSYS")
how = (ctypes.c_uint64 * 3)(0, 0, 0x10)  # O_RDONLY, RESOLVE_IN_ROOT (RESOLVE_BENEATH is emulated: see paths.py)
ctypes.set_errno(0)
r = syscall(437, -100, b"etc", ctypes.byref(how), 24)
ok(r == -1 and ctypes.get_errno() == errno.ENOSYS, "openat2 with RESOLVE_IN_ROOT is ENOSYS")

# ld.so's request for an executable stack succeeds (the stack stays as it is on Android).
page = next(int(line.split("-")[0], 16) for line in open("/proc/self/maps") if line.rstrip().endswith("[stack]"))
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
ok(libc.mprotect(page, os.sysconf("SC_PAGE_SIZE"), 0x01000007) == 0, "mprotect of an executable stack")

# The guest's mounts: / first, each binding at its guest path, and the host's mounts below a binding
# (/dev/pts, /sys/fs/cgroup) - never one of the phone's own. A binding stands where Burrow was told to
# put it: one path component, on the phone's partition (a vendor session binds /system, /system_ext,
# /product, /vendor, /apex and /linkerconfig for Qualcomm's driver) or on the guest's own storage - the
# partition its rootfs is on, where /home/xdesk, /tmp and the session's directories come from. What the
# phone mounts deeper came from a binding's source tree instead: the overlay directories, the apex
# modules, the firmware partitions, the vfat it mounts under /dev. Its partitions and layering are the
# phone's, not the guest's filesystems, and must not be listed.
info = [line.split() for line in open("/proc/self/mountinfo")]
points = [fields[4] for fields in info]
ids = {fields[0] for fields in info}


def phone_partition(fields):
    """A mount of one of the phone's partitions or of its layering."""
    dash = fields.index("-")
    return fields[dash + 1] == "overlay" or (fields[dash + 2].startswith("/dev/block/") and fields[2] != info[0][2])


ok(points[0] == "/" and info[0][3] == "/", "mountinfo: / first, whole")
ok("/proc" in points and "/dev" in points
   and not any(phone_partition(f) for f in info[1:] if f[4].count("/") > 1),
   "mountinfo: the bindings, no partition of the phone below one")
# Under /dev: the host's own filesystems (pts, shm, mqueue, a bind of the session's), never
# Android's - its binder, USB gadgets and cgroup controllers are filesystems of Android's.
dev = {fields[fields.index("-") + 1] for fields in info if fields[4].startswith("/dev/")}
ok(not dev & {"binder", "functionfs", "cgroup"}, "mountinfo: under /dev, no Android filesystem")
ok(all(fields[1] in ids for fields in info[1:]), "mountinfo: every parent listed")
mounts = [line.split()[1] for line in open("/proc/mounts")]
ok(mounts == points, "mounts lists the same")
ok(os.path.ismount("/proc") and not os.path.ismount("/usr"), "ismount")
ok(os.stat("/proc/self/../../etc").st_ino == os.stat("/etc").st_ino, ".. out of a binding, deeper")

shutil.rmtree(d)

# bwrap itself, as the Steam Runtime and Flatpak start it: clone() into new
# namespaces, a tmpfs as the new root, pivot_root() twice, /proc/self/mountinfo.
import shutil
import subprocess

if shutil.which("bwrap"):
    base = ["bwrap", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
            "--ro-bind", "/etc", "/etc"]
    r = subprocess.run(base + ["/bin/sh", "-c", "ls /"], capture_output=True, text=True)
    ok(r.returncode == 0 and sorted(r.stdout.split()) == ["bin", "etc", "lib", "usr"],
       "bwrap: a new root of binds and symlinks" + (": " + r.stderr.strip() if r.returncode else ""))
    r = subprocess.run(base + ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "/bin/sh", "-c",
                               "test -r /proc/self/stat && test -c /dev/null && touch /tmp/x && ls /tmp"],
                       capture_output=True, text=True)
    ok(r.returncode == 0 and r.stdout.split() == ["x"],
       "bwrap: /proc, /dev and an empty tmpfs" + (": " + r.stderr.strip() if r.returncode else ""))
    # GTK's image loaders (Glycin) run in bwrap --unshare-all: with a network of its own bwrap looks up "lo" and
    # brings it up over a route netlink socket, and Android lets an app do neither.
    r = subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "/bin/sh", "-c", "echo in"],
                       capture_output=True, text=True)
    ok(r.returncode == 0 and r.stdout.strip() == "in",
       "bwrap: --unshare-all, with a loopback to bring up" + (": " + r.stderr.strip() if r.returncode else ""))
    # As Glycin starts them for a user who is not root: with --dev, bwrap maps the user a second time after its
    # pivot_root(), through the descriptor of /proc it kept, in a root that has no /proc.
    r = subprocess.run(["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups",
                        "bwrap", "--unshare-all", "--die-with-parent", "--chdir", "/", "--ro-bind", "/usr", "/usr",
                        "--dev", "/dev", "--tmpfs", "/tmp-home", "--symlink", "/usr/lib", "/lib", "--symlink", "/usr/bin",
                        "/bin", "/bin/sh", "-c", "echo in"], capture_output=True, text=True)
    if "setpriv" in r.stderr:  # no other user to become here
        print("skip bwrap: /dev for a user who is not root: " + r.stderr.strip())
    else:
        ok(r.returncode == 0 and r.stdout.strip() == "in",
           "bwrap: /dev for a user who is not root, in a root without /proc" + (": " + r.stderr.strip() if r.returncode else ""))
    # What is mounted below /tmp (the app binds the X sockets there) is under bwrap's own tmpfs on /tmp, and
    # the old root's again after pivot_root(): the Steam Runtime binds /tmp/.X11-unix/X0 from it.
    def below_tmp():
        source = tempfile.mkdtemp(prefix="burrow-mounts.")
        os.mkdir(source + "/sub")
        with open(source + "/sub/file", "w") as out:
            out.write("bound")
        os.makedirs("/tmp/burrow-below", exist_ok=True)
        if mount(source, "/tmp/burrow-below") != 0:
            return False
        return subprocess.run(base + ["--ro-bind", "/tmp/burrow-below/sub/file", "/file", "/bin/sh", "-c",
                                      'test "$(cat /file)" = bound']).returncode == 0

    ok(in_child(below_tmp), "bwrap: a file from a binding below /tmp")
    kept = os.environ.get("BURROW_TEST_KEPT")  # a directory given to burrow with -k (Makefile)
    if kept:
        r = subprocess.run(base + ["/bin/sh", "-c", "ls " + kept], capture_output=True, text=True)
        ok(r.returncode == 0 and "run.sh" in r.stdout.split(), "bwrap: a kept path (-k) is in the sandbox unasked")
    r = subprocess.run(["bwrap", "--bind", "/", "/", "/bin/true"], capture_output=True, text=True)
    ok(r.returncode == 0, "bwrap: the whole root bound" + (": " + r.stderr.strip() if r.returncode else ""))

sys.exit(1 if fails else 0)
