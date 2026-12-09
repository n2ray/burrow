# chroot: a directory of the rootfs becomes the root.
import ctypes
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


harness.expire(30)  # the test takes 0.1 s: a chroot()ed child that never answers must not hold the suite

d = os.path.realpath(tempfile.mkdtemp(prefix="burrow-chroot."))
os.makedirs(d + "/etc")
with open(d + "/etc/marker", "w") as out:
    out.write("inner")
os.symlink("/etc/marker", d + "/link")
pid = harness.fork()
if pid == 0:
    os.chroot(d)
    os.chdir("/")
    good = (sorted(os.listdir("/")) == ["etc", "link"] and open("/etc/marker").read() == "inner"
            and open("/link").read() == "inner" and os.listdir("/..") == os.listdir("/")
            and os.readlink("/link") == "/etc/marker")
    os._exit(0 if good else 1)
ok(os.waitpid(pid, 0)[1] == 0, "the new root, its symlinks and its ..")
ok(open("/etc/hostname").read() != "inner", "the parent keeps its root")
pid = harness.fork()
if pid == 0:
    os.chdir(os.path.dirname(d))
    os.chroot(d)
    try:
        os.getcwd()
        os._exit(1)
    except FileNotFoundError:
        os._exit(0)
ok(os.waitpid(pid, 0)[1] == 0, "a directory outside the new root has no path (getcwd ENOENT)")
ready_r, ready_w = os.pipe()
done_r, done_w = os.pipe()
pid = harness.fork()
if pid == 0:
    # Each process closes the ends it does not use, so that a parent that dies closes the done pipe
    # here: the child's read sees the end of the pipe, not a byte that will never come.
    os.close(ready_r)
    os.close(done_w)
    os.chroot(d)
    inner = harness.fork()  # its child, which did not call chroot() itself
    if inner == 0:
        os.write(ready_w, b"%d\n" % os.getpid())
        os.read(done_r, 1)
        os._exit(0)
    os.close(ready_w)
    os.waitpid(inner, 0)
    os._exit(0)
os.close(ready_w)
os.close(done_r)
try:
    inner = int(os.read(ready_r, 32))
    ok(open("/proc/%d/root/etc/marker" % pid).read() == "inner", "/proc/<pid>/root of a chroot()ed process")
    ok(open("/proc/%d/root/etc/marker" % inner).read() == "inner", "/proc/<pid>/root of its child")
    ok(os.path.exists("/proc/%d/root/etc/hostname" % os.getpid()), "/proc/<pid>/root of this one")
finally:
    # The child waits for this byte: whatever happened above, it is not left waiting for it.
    try:
        os.write(done_w, b"x")
    except OSError:
        pass
    os.close(done_w)
    os.waitpid(pid, 0)
os.close(ready_r)

# A chroot() into a directory of a binding, not of the rootfs: every session binds /dev, and the
# desktop's own sessions bind /tmp. Its root is outside this one, and /proc/<pid>/root shows it.
b = tempfile.mkdtemp(prefix="burrow-chroot.", dir="/dev/shm")
os.makedirs(b + "/etc")
with open(b + "/etc/marker", "w") as out:
    out.write("bound")
ready_r, ready_w = os.pipe()  # the child says it chrooted, and found its files
release_r, release_w = os.pipe()  # this process releases it once it has looked
pid = harness.fork()
if pid == 0:
    os.close(ready_r)
    os.close(release_w)
    os.chroot(b)
    os.chdir("/")
    good = sorted(os.listdir("/")) == ["etc"] and open("/etc/marker").read() == "bound"
    os.write(ready_w, b"x" if good else b"!")
    os.read(release_r, 1)  # this process is done with /proc/<pid>/root
    os._exit(0 if good else 1)
os.close(ready_w)
os.close(release_r)
try:
    started = os.read(ready_r, 1)
    ok(started == b"x", "a chroot() into a directory of a binding: the new root and its files")
    if started == b"x":
        try:
            found = open("/proc/%d/root/etc/marker" % pid).read()
        except OSError as e:
            found = str(e)
        ok(found == "bound", "/proc/<pid>/root of a process that chroot()ed into a binding"
                             + ("" if found == "bound" else ": " + found))
finally:
    # The child waits for this byte: whatever happened above, it is not left waiting for it.
    try:
        os.write(release_w, b"x")
    except OSError:
        pass
    os.close(release_w)
    os.close(ready_r)
ok(os.waitpid(pid, 0)[1] == 0, "a chroot() into a binding: the child ran its checks")
shutil.rmtree(b, ignore_errors=True)

libc = ctypes.CDLL(None, use_errno=True)
libc.shmat.restype = ctypes.c_void_p
segment = libc.shmget(0, 4096, 0o1600)  # IPC_PRIVATE, IPC_CREAT
ctypes.memmove(libc.shmat(segment, None, 0), b"shared", 6)
pid = harness.fork()
if pid == 0:
    os.chroot(d)
    at = libc.shmat(segment, None, 0)
    os._exit(0 if at not in (None, ctypes.c_void_p(-1).value) and ctypes.string_at(at, 6) == b"shared" else 1)
ok(os.waitpid(pid, 0)[1] == 0, "SysV shm of the first root after chroot")
libc.shmctl(segment, 0, None)  # IPC_RMID
shutil.rmtree(d)
sys.exit(1 if fails else 0)
