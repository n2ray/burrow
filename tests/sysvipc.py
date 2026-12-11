# SysV shared memory must be the kernel's own.  An X client hands the X server a window's pixels
# through shmget()/shmat() (MIT-SHM), and the server attaches that segment by id from outside the
# sandbox: an id of sysv.c's is a file of this rootfs, which no other process can attach, so every
# client falls back to sending whole images over the socket (a WeChat login page then never paints
# its QR, it keeps the loading skeleton).  The emulation is for Android, whose app policy refuses
# these calls; where the kernel answers, the guest gets the kernel's ids and another process can
# attach them.
import ctypes
import os
import sys

IPC_PRIVATE, IPC_CREAT, IPC_RMID = 0, 0o1000, 0
SIZE = 262144
fails = 0


def check(good, text):
    global fails
    print(("ok   " if good else "FAIL ") + text)
    fails += not good


# Where the caller says the kernel provides SysV IPC (a Linux host; Android's app policy does not),
# a made-up id is a FAIL.  Without that, an emulated id is only reported: nothing here can tell a
# host that refuses the calls from one that answers them without being told.  In check.sh's runs
# that tell is BURROW_TEST_SYSVIPC=kernel.
EXPECT_KERNEL = os.environ.get("BURROW_TEST_SYSVIPC") == "kernel"

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.shmget.restype = ctypes.c_int
libc.shmget.argtypes = (ctypes.c_int, ctypes.c_size_t, ctypes.c_int)
libc.shmat.restype = ctypes.c_void_p
libc.shmat.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
libc.shmdt.argtypes = (ctypes.c_void_p,)
libc.shmctl.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p)

# The kernel's own table lists the segments of its IPC namespace.  Without the file there is
# nothing to compare against.
try:
    open("/proc/sysvipc/shm").close()
except OSError:
    sys.stderr.write("no /proc/sysvipc/shm: the kernel's SysV IPC was not tested here\n")
    sys.exit(0)

id = libc.shmget(IPC_PRIVATE, SIZE, IPC_CREAT | 0o600)
check(id >= 0, "shmget() creates a segment (id %d)" % id)
if id < 0:
    sys.exit(1)

# The emulation keeps each object as a file of the rootfs, named by its id; the kernel does not.
if os.path.exists("/tmp/.burrow-ipc/%d" % id):
    libc.shmctl(id, IPC_RMID, None)
    if EXPECT_KERNEL:
        check(False, "the kernel provides SysV IPC here, yet shmget() answered an id of the emulation")
    else:
        sys.stderr.write("sysv.c's emulation answered (a file of the rootfs, not the kernel's id): "
                         "set BURROW_TEST_SYSVIPC=kernel where the kernel provides it\n")
        sys.exit(0)
else:
    after = open("/proc/sysvipc/shm").read().splitlines()[1:]
    row = [line.split() for line in after if line.split()[1:2] == [str(id)]]
    check(bool(row), "the segment is the kernel's: /proc/sysvipc/shm lists it")
    if row:
        check(int(row[0][3]) == SIZE, "with the size that was asked for (%s of %d)" % (row[0][3], SIZE))

p = libc.shmat(id, None, 0)
check(p is not None and p != ctypes.c_void_p(-1).value, "shmat() maps it")
if p:
    ctypes.memset(p, 0x5A, 4096)

    # What MIT-SHM needs: a second process attaching the same id, and seeing the first one's bytes.
    pid = os.fork()
    if pid == 0:
        q = libc.shmat(id, None, 0)
        os._exit(0 if q not in (None, ctypes.c_void_p(-1).value) and ctypes.string_at(q, 1) == b"\x5a" else 1)
    _, status = os.waitpid(pid, 0)
    check(status == 0, "a second process attaches the same id and reads what the first wrote")
    libc.shmdt(p)

libc.shmctl(id, IPC_RMID, None)
sys.exit(1 if fails else 0)
