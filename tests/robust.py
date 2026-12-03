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
m = mmap.mmap(-1, mmap.PAGESIZE)
base = ctypes.addressof(ctypes.c_char.from_buffer(m))
fails = 0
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
sys.exit(1 if fails else 0)
