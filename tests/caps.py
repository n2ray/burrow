# Capabilities: the privilege Linux keeps across an id change. setpriv --reuid=1000
# --clear-groups calls setgroups() as uid 1000, because it set KEEPCAPS and raised the
# effective set before the drop; Burrow's ids alone used to answer that with EPERM.
import ctypes
import errno
import os
import subprocess
import sys
import tempfile

from lib import harness

fails = 0

CAP_VERSION_3 = 0x20080522
CAP_SETGID, CAP_SETUID, CAP_SETPCAP, CAP_SYS_CHROOT = 6, 7, 8, 18
CAP_ALL = (1 << 41) - 1  # CAP_LAST_CAP is 40
SECBIT_NO_SETUID_FIXUP = 1 << 2
PR_GET_SECUREBITS, PR_SET_SECUREBITS = 27, 28
PR_SET_KEEPCAPS = 8

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.prctl.restype = ctypes.c_int


class header(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class data(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def error_of(f):
    try:
        f()
    except OSError as e:
        return e.errno
    return 0


def call(nr, a, b=0):
    """syscall(nr, a, b) with the addresses kept 64 bits wide: ctypes' varargs would cut an
    int to 32 bits, and a cut address is what its EFAULT is about."""
    return libc.syscall(nr, ctypes.c_void_p(a), ctypes.c_void_p(b))


def caps():
    """(effective, permitted, inheritable) of this thread."""
    h = header(CAP_VERSION_3, 0)
    d = (data * 2)()
    if call(90, ctypes.addressof(h), ctypes.addressof(d)) < 0:
        raise OSError(ctypes.get_errno(), "capget")
    return (d[0].effective | d[1].effective << 32, d[0].permitted | d[1].permitted << 32,
            d[0].inheritable | d[1].inheritable << 32)


def set_caps(effective, permitted, inheritable):
    h = header(CAP_VERSION_3, 0)
    d = (data * 2)()
    d[0].effective, d[0].permitted, d[0].inheritable = effective & 0xFFFFFFFF, permitted & 0xFFFFFFFF, inheritable & 0xFFFFFFFF
    d[1].effective, d[1].permitted, d[1].inheritable = effective >> 32, permitted >> 32, inheritable >> 32
    if call(91, ctypes.addressof(h), ctypes.addressof(d)) < 0:
        raise OSError(ctypes.get_errno(), "capset")


def prctl(option, arg=0):
    return libc.prctl(option, arg, 0, 0, 0)


def in_child(checks):
    """Runs checks(out) in a forked child and prints its ok/FAIL lines here."""
    r, w = os.pipe()
    pid = harness.fork()
    if pid == 0:
        os.close(r)
        out = []

        def check(cond, what):
            out.append(("ok   " if cond else "FAIL ") + what)

        try:
            checks(check)
        finally:
            os.write(w, "\n".join(out).encode())
            os.close(w)
            os._exit(0)
    os.close(w)
    child = b""
    while True:
        b = os.read(r, 4096)
        if not b:
            break
        child += b
    os.close(r)
    for line in child.decode().splitlines():
        ok(line.startswith("ok"), line[5:])
    ok(os.waitpid(pid, 0)[1] == 0, "the child ran its checks")


harness.expire(60)

if len(sys.argv) > 1 and sys.argv[1] == "after-exec":
    # A new image: what did the exec give it? Printed for the parent's in_child().
    print("ok   the exec'd image has no capabilities" if caps() == (0, 0, 0) else "FAIL exec'd image caps=%x" % caps()[0])
    sys.exit(0)

# The guest's root holds every capability, as Linux's does.
ok(caps() == (CAP_ALL, CAP_ALL, 0), "root holds every capability")
status = open("/proc/self/status").read()
ok("CapEff:\t%016x\n" % CAP_ALL in status and "CapBnd:\t%016x\n" % CAP_ALL in status,
   "/proc/self/status has the capabilities")

# The version handshake libcap-ng starts with: the header names no version, the kernel puts
# version 3 in it, and with no data asked for it answers 0 (capget(2), sys_capget()).
h = header(0, 0)
r = call(90, ctypes.addressof(h), 0)
ok(r == 0 and h.version == CAP_VERSION_3, "capget(names no version) answers 0 and version 3")


def outside_permitted():
    set_caps(CAP_ALL, 0, 0)


ok(error_of(outside_permitted) == errno.EPERM, "capset: an effective set outside the permitted one")


def drop(check):
    """A plain drop to uid 1000: the sets go, and the calls that need them with them."""
    os.setresgid(1000, 1000, 1000)
    os.setresuid(1000, 1000, 1000)
    check(caps() == (0, 0, 0), "a drop out of root leaves no capability")
    check(error_of(lambda: os.setgroups([])) == errno.EPERM, "setgroups after it: EPERM")
    check(error_of(lambda: os.setresgid(2000, 2000, 2000)) == errno.EPERM, "setresgid to another gid after it: EPERM")
    check(error_of(lambda: os.setresuid(0, 0, 0)) == errno.EPERM, "back to root after it: EPERM")
    check(error_of(lambda: set_caps(CAP_ALL, CAP_ALL, 0)) == errno.EPERM, "capset back to all: EPERM")
    check(error_of(lambda: os.chroot("/")) == errno.EPERM, "chroot after it: EPERM")


in_child(drop)


def keepcaps(check):
    """setpriv's way: KEEPCAPS keeps the permitted set, a capset raises it, then the gid."""
    check(prctl(PR_SET_KEEPCAPS, 1) == 0, "prctl(PR_SET_KEEPCAPS)")
    check(prctl(7) == 1, "prctl(PR_GET_KEEPCAPS) says so")
    os.setresuid(1000, 1000, 1000)
    check(caps() == (0, CAP_ALL, 0), "KEEPCAPS keeps the permitted set, not the effective one")
    check(error_of(lambda: os.setgroups([])) == errno.EPERM, "setgroups before the capset: EPERM")
    check(error_of(lambda: set_caps(CAP_ALL, CAP_ALL, 0)) == 0, "capset(effective = permitted)")
    check(caps() == (CAP_ALL, CAP_ALL, 0), "the sets are what was asked for")
    check(error_of(lambda: os.setgroups([])) == 0, "setgroups as uid 1000: allowed")
    check(error_of(lambda: os.setresgid(1000, 1000, 1000)) == 0, "setresgid as uid 1000: allowed")
    os.setresuid(0, 0, 0)
    check(caps() == (CAP_ALL, CAP_ALL, 0), "back at euid 0 the effective set is the permitted one")


in_child(keepcaps)


def keepcaps_exec(check):
    """KEEPCAPS and a capset, then exec: a non-root image gets no capability."""
    prctl(PR_SET_KEEPCAPS, 1)
    os.setresuid(1000, 1000, 1000)
    set_caps(CAP_ALL, CAP_ALL, 0)
    os.execv(sys.executable, [sys.executable, os.path.abspath(__file__), "after-exec"])


in_child(keepcaps_exec)


def no_fixup(check):
    """SECBIT_NO_SETUID_FIXUP: the sets do not follow the ids at all."""
    check(prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP) == 0, "prctl(PR_SET_SECUREBITS, NO_SETUID_FIXUP)")
    check(prctl(PR_GET_SECUREBITS) == SECBIT_NO_SETUID_FIXUP, "prctl(PR_GET_SECUREBITS) says so")
    os.setresuid(1000, 1000, 1000)
    check(caps() == (CAP_ALL, CAP_ALL, 0), "the sets survive the drop")
    check(error_of(lambda: os.setgroups([])) == 0, "setgroups as uid 1000: allowed")


in_child(no_fixup)


def no_root(check):
    """The privilege is the model's, not the euid: a capset that drops SETUID takes the call
    away while the process is still root."""
    check(error_of(lambda: set_caps(CAP_ALL & ~(1 << CAP_SETUID), CAP_ALL, 0)) == 0,
          "capset without CAP_SETUID")
    check(os.geteuid() == 0, "still euid 0")
    check(error_of(lambda: os.setresuid(1000, 1000, 1000)) == errno.EPERM,
          "setresuid without CAP_SETUID: EPERM")


in_child(no_root)

def read_search(check):
    with tempfile.TemporaryDirectory() as d:
        path = d + "/mode-000"
        with open(path, "w") as f:
            f.write("data")
        os.chmod(path, 0)
        os.chmod(d, 0o555)
        set_caps(1 << 2, CAP_ALL, 0)  # CAP_DAC_READ_SEARCH
        read = error_of(lambda: os.close(os.open(path, os.O_RDONLY)))
        write = error_of(lambda: os.close(os.open(path, os.O_WRONLY)))
        create = error_of(lambda: os.mkdir(d + "/new"))
        check(read == 0 and os.access(path, os.R_OK, effective_ids=True), "DAC_READ_SEARCH allows a read")
        check(write == errno.EACCES and not os.access(path, os.W_OK, effective_ids=True),
              "DAC_READ_SEARCH alone does not grant writes")
        check(create == errno.EACCES, "DAC_READ_SEARCH alone does not unlock a directory for creation")
        os.chmod(d, 0o755)


in_child(read_search)

# Round 52's case itself: setpriv's own sequence, end to end.
setpriv = "/usr/bin/setpriv"
if os.path.exists(setpriv):
    r = subprocess.run([setpriv, "--reuid=1000", "--regid=1000", "--clear-groups", "/usr/bin/id", "-u"],
                       capture_output=True)
    ok(r.returncode == 0 and r.stdout.strip() == b"1000",
       "setpriv --reuid=1000 --regid=1000 --clear-groups runs: " +
       (r.stdout.strip().decode() or r.stderr.strip().decode()[:60] or "no output"))
else:
    print("ok   setpriv: not installed here")

sys.exit(1 if fails else 0)
