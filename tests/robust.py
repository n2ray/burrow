# With --robust, a robust futex in a shared anonymous mapping is recovered when its owner dies
# (thread exit or SIGKILL): FUTEX_OWNER_DIED set, owner tid cleared. Skipped where the kernel
# interface is refused (Android without --robust).
import ctypes
import mmap
import os
import signal
import struct
import sys
import threading
import time

libc = ctypes.CDLL(None, use_errno=True)
SET_ROBUST_LIST, GETTID, OWNER_DIED = 99, 178, 0x40000000


class Head(ctypes.Structure):
    _fields_ = [("next", ctypes.c_void_p), ("futex_offset", ctypes.c_long), ("pending", ctypes.c_void_p)]


probe = Head()
probe.next = ctypes.addressof(probe)
if libc.syscall(SET_ROBUST_LIST, ctypes.byref(probe), ctypes.sizeof(probe)):
    print("skip set_robust_list refused")
    sys.exit(0)
got, size = ctypes.c_void_p(), ctypes.c_size_t()
libc.syscall(100, 0, ctypes.byref(got), ctypes.byref(size))  # get_robust_list: Steam checks its own head
print(("ok   " if got.value == ctypes.addressof(probe) else "FAIL ") + "get_robust_list returns the registered head")
m = mmap.mmap(-1, mmap.PAGESIZE)
base = ctypes.addressof(ctypes.c_char.from_buffer(m))
fails = int(got.value != ctypes.addressof(probe))

# A guest tracer must not attach: it stops at our SIGSYS, and breakpad's dumper detaches with
# signal 0, losing the syscall and leaving ATTACH's SIGSTOP to freeze Steam with no tracer.
child = os.fork()
if child == 0:
    time.sleep(5)
    os._exit(0)
r = libc.syscall(117, 16, child, 0, 0)  # PTRACE_ATTACH
e = ctypes.get_errno()
if r == 0:
    libc.syscall(117, 17, child, 0, 0)  # PTRACE_DETACH
os.kill(child, signal.SIGKILL)
os.waitpid(child, 0)
good = r == -1 and e == 1
print(("ok   " if good else "FAIL ") + "ptrace attach refused (r=%d errno=%d)" % (r, e))
fails += not good
heads = []


def owner(slot, ready, gate):
    # the list node sits at slot, its futex word 8 bytes after it
    head = Head()
    heads.append(head)  # the kernel walks it at thread exit, after this function returned
    head.next = ctypes.addressof(head)
    head.futex_offset = 8
    libc.syscall(SET_ROBUST_LIST, ctypes.byref(head), ctypes.sizeof(head))
    m[slot + 8:slot + 12] = struct.pack("I", libc.syscall(GETTID))
    m[slot:slot + 8] = struct.pack("Q", ctypes.addressof(head))
    head.next = base + slot
    os.write(ready, b"x")
    os.read(gate, 1)


def check(name, slot):
    global fails
    word = lambda: struct.unpack("I", m[slot + 8:slot + 12])[0]
    for _ in range(300):
        if word() & OWNER_DIED:
            break
        time.sleep(0.01)
    w = word()
    good = bool(w & OWNER_DIED) and not w & 0x3fffffff
    print(("ok   " if good else "FAIL ") + "robust futex recovered after owner %s (word %#x)" % (name, w))
    fails += not good


ready, gate = os.pipe(), os.pipe()
t = threading.Thread(target=owner, args=(0, ready[1], gate[0]))
t.start()
os.read(ready[0], 1)
os.write(gate[1], b"x")
t.join()
check("thread exit", 0)

pid = os.fork()
if pid == 0:
    owner(64, ready[1], gate[0])
    os._exit(0)
os.read(ready[0], 1)
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
check("SIGKILL", 64)

# glibc's own robust, process-shared mutexes: a forked owner is SIGKILLed while it holds one, and a
# forked waiter gets EOWNERDEAD. The owner is reaped only afterwards: recovery must not wait for that.
EOWNERDEAD, MUTEX = 130, 512


def mutex_at(offset):
    attr = ctypes.create_string_buffer(64)
    libc.pthread_mutexattr_init(attr)
    libc.pthread_mutexattr_setpshared(attr, 1)
    libc.pthread_mutexattr_setrobust(attr, 1)
    libc.pthread_mutex_init(ctypes.c_void_p(base + offset), attr)
    return ctypes.c_void_p(base + offset)


def owner_dies(name, cycles):
    global fails
    mutex = mutex_at(MUTEX)
    owner = os.fork()
    if owner == 0:
        for _ in range(cycles):
            libc.pthread_mutex_lock(mutex)
            libc.pthread_mutex_unlock(mutex)
        libc.pthread_mutex_lock(mutex)
        os.write(ready[1], b"x")
        time.sleep(60)
        os._exit(0)
    waiter = os.fork()
    if waiter == 0:
        signal.alarm(10)
        for i in range(cycles + 1):  # contended while the owner cycles, then blocked on the dead owner
            if i == cycles:
                os.read(gate[0], 1)
            r = libc.pthread_mutex_lock(mutex)
            if r == EOWNERDEAD:
                libc.pthread_mutex_consistent(mutex)
            libc.pthread_mutex_unlock(mutex)
            if r:
                os._exit(0 if r == EOWNERDEAD else 1)
        os._exit(1)
    os.read(ready[0], 1)
    os.kill(owner, signal.SIGKILL)
    os.write(gate[1], b"x")
    good = os.waitpid(waiter, 0)[1] == 0
    os.waitpid(owner, 0)
    print(("ok   " if good else "FAIL ") + "waiter gets EOWNERDEAD after owner SIGKILL (%s)" % name)
    fails += not good


owner_dies("pthread mutex", 0)
owner_dies("after 20000 contended lock/unlock cycles", 20000)


def result(good, what):
    global fails
    print(("ok   " if good else "FAIL ") + what)
    fails += not good


# The owner's leader thread exits first (a zombie, no memory) while another thread lives on, takes the
# lock rounds later and is killed: the process's views must still be watched.
mutex = mutex_at(MUTEX)
owner = os.fork()
if owner == 0:
    def late():
        time.sleep(0.2)
        libc.pthread_mutex_lock(mutex)
        os.write(ready[1], b"x")
        time.sleep(60)
    threading.Thread(target=late).start()
    libc.pthread_exit(None)
os.read(ready[0], 1)
os.kill(owner, signal.SIGKILL)
waiter = os.fork()
if waiter == 0:
    signal.alarm(10)
    os._exit(0 if libc.pthread_mutex_lock(mutex) == EOWNERDEAD else 1)
result(os.waitpid(waiter, 0)[1] == 0, "waiter gets EOWNERDEAD after a lone thread is killed, its leader gone")
os.waitpid(owner, 0)

# Priority inheritance: as the kernel, the lock is marked, a blocked waiter is not left hanging (the
# kernel hands the rt_mutex over at the owner's exit) and a later locker gets EOWNERDEAD.
attr = ctypes.create_string_buffer(64)
libc.pthread_mutexattr_init(attr)
libc.pthread_mutexattr_setpshared(attr, 1)
libc.pthread_mutexattr_setrobust(attr, 1)
if libc.pthread_mutexattr_setprotocol(attr, 1) == 0:  # PTHREAD_PRIO_INHERIT
    for waiting in (True, False):
        mutex = ctypes.c_void_p(base + MUTEX)
        libc.pthread_mutex_init(mutex, attr)
        owner = os.fork()
        if owner == 0:
            libc.pthread_mutex_lock(mutex)
            os.write(ready[1], b"x")
            time.sleep(60)
            os._exit(0)
        os.read(ready[0], 1)
        waiter = os.fork()
        if waiter == 0:
            signal.alarm(10)
            if not waiting:
                os.read(gate[0], 1)
            r = libc.pthread_mutex_lock(mutex)
            os._exit(0 if r == EOWNERDEAD or (waiting and r == 0) else 1)
        time.sleep(0.1)  # the waiter blocks in FUTEX_LOCK_PI
        os.kill(owner, signal.SIGKILL)
        os.waitpid(owner, 0)
        if not waiting:
            time.sleep(0.1)  # recovered by then
            os.write(gate[1], b"x")
        result(os.waitpid(waiter, 0)[1] == 0, "PI robust mutex after owner SIGKILL: %s" %
               ("blocked waiter released" if waiting else "later locker gets EOWNERDEAD"))
sys.exit(1 if fails else 0)
