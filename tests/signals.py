# Signals: SIGSYS, which Burrow's traps need, never ends up blocked.
import ctypes
import errno
import os
import signal
import sys
import time

from lib import harness

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


harness.expire(60)  # the test takes 1.3 s; a wait a signal never interrupts must not hold the suite


libc = ctypes.CDLL(None, use_errno=True)
SIGSYS_BIT = 1 << (signal.SIGSYS - 1)
SIGUSR2_BIT = 1 << (signal.SIGUSR2 - 1)


class Sigaction(ctypes.Structure):  # glibc's struct sigaction on arm64
    _fields_ = [("handler", ctypes.c_void_p), ("mask", ctypes.c_uint64 * 16), ("flags", ctypes.c_int),
                ("restorer", ctypes.c_void_p)]


HANDLER = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)


@HANDLER
def put_in_frame(sig, info, uc):
    # uc_sigmask follows uc_flags, uc_link and uc_stack: what FEX's handler does.
    ctypes.c_uint64.from_address(uc + 40).value |= SIGSYS_BIT | SIGUSR2_BIT


def frame_mask():
    act = Sigaction(ctypes.cast(put_in_frame, ctypes.c_void_p), flags=4)  # SA_SIGINFO
    if libc.sigaction(signal.SIGUSR1, ctypes.byref(act), None) != 0:
        os._exit(2)
    os.kill(os.getpid(), signal.SIGUSR1)
    os.getuid()  # trapped: a blocked SIGSYS would kill
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    os._exit(0 if signal.SIGUSR2 in blocked and signal.SIGSYS not in blocked else 1)


pid = harness.fork()
if pid == 0:
    frame_mask()
status = os.waitpid(pid, 0)[1]
ok(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
   "a mask with SIGSYS from a signal frame (FEX's handler) leaves SIGSYS unblocked, the rest blocked")


class Timespec(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("nsec", ctypes.c_long)]


def masked_wait(name):
    # The alarm handler must return through rt_sigreturn with SIGSYS still available.
    signal.signal(signal.SIGALRM, lambda *args: None)
    mask = ctypes.create_string_buffer(128)
    libc.sigfillset(mask)
    libc.sigdelset(mask, signal.SIGALRM)
    timeout = Timespec(5, 0)
    if name.startswith("epoll_"):
        fd = libc.epoll_create1(0)
        if fd < 0:
            os._exit(1)
        events = ctypes.create_string_buffer(16)
    # Repeat in case the child is descheduled between arming the timer and entering the wait.
    signal.setitimer(signal.ITIMER_REAL, 0.1, 0.1)
    if name == "sigsuspend":
        result = libc.sigsuspend(mask)
    elif name == "ppoll":
        result = libc.ppoll(None, 0, ctypes.byref(timeout), mask)
    elif name == "pselect":
        result = libc.pselect(0, None, None, None, ctypes.byref(timeout), mask)
    elif name == "epoll_pwait":
        result = libc.epoll_pwait(fd, events, 1, 5000, mask)
    else:
        # arm64 __NR_epoll_pwait2; exercise the syscall even on older glibc.
        result = libc.syscall(441, fd, events, 1, ctypes.byref(timeout), mask, 8)
    error = ctypes.get_errno()
    if name == "epoll_pwait2" and result == -1 and error == errno.ENOSYS:
        os._exit(77)
    os._exit(0 if result == -1 and error == errno.EINTR else 1)


def check_masked_wait(name):
    pid = harness.fork()
    if pid == 0:
        masked_wait(name)
    deadline = time.monotonic() + 8
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            code = os.waitstatus_to_exitcode(status)
            if name == "epoll_pwait2" and code == 77:
                print("SKIP epoll_pwait2 returned ENOSYS")
            else:
                ok(code == 0, name + " with SIGSYS in the wait mask returns EINTR"
                   + ("" if code == 0 else " (child status %d)" % code))
            return
        if time.monotonic() >= deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            ok(False, name + " timed out after 8 s")
            return
        time.sleep(0.02)


for name in ("sigsuspend", "ppoll", "pselect", "epoll_pwait", "epoll_pwait2"):
    check_masked_wait(name)

# The calls that wait are still interrupted by a signal: an open() of a FIFO, a recvfrom() on an empty socket.
import socket
import tempfile


def interrupted(wait):
    pid = harness.fork()
    if pid == 0:
        signal.signal(signal.SIGALRM, lambda *a: os._exit(0))
        signal.setitimer(signal.ITIMER_REAL, 0.3)
        wait()
        os._exit(1)
    return os.waitpid(pid, 0)[1] == 0


fifo = tempfile.mkdtemp() + "/fifo"
os.mkfifo(fifo)
ok(interrupted(lambda: open(fifo)), "a signal interrupts open() of a FIFO")
pair = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
ok(interrupted(lambda: pair[0].recvfrom(16)), "a signal interrupts recvfrom()")
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
a.sendmsg([b"hello ", b"world"])
ok(b.recv(32) == b"hello world", "sendmsg() of several buffers arrives whole")
a.send(b"abc")
b.setblocking(False)
ok(b.recv(3, socket.MSG_WAITALL) == b"abc", "recv(MSG_WAITALL) on a non-blocking socket reads what is there")
try:
    b.recv(3, socket.MSG_WAITALL)
    ok(False, "recv(MSG_WAITALL) on an empty non-blocking socket: EAGAIN")
except BlockingIOError:
    ok(True, "recv(MSG_WAITALL) on an empty non-blocking socket: EAGAIN")

signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGSYS])
ok(signal.SIGSYS not in signal.pthread_sigmask(signal.SIG_BLOCK, []), "sigprocmask does not block SIGSYS")
sys.exit(1 if fails else 0)
