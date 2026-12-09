# A shared anonymous mapping stays shared across fork, and mmap/mprotect/munmap/mremap/madvise
# behave as on Linux (without --robust they are not trapped at all).
import ctypes
import mmap
import os
import sys

from lib import harness

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mremap.restype = ctypes.c_void_p
libc.mremap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_int]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


harness.expire(30)  # the test takes 0.1 s
n = mmap.PAGESIZE
m = mmap.mmap(-1, n)
m[0:5] = b"hello"
ok(m[0:5] == b"hello", "a shared anonymous mapping reads back what was written")
pid = harness.fork()
if pid == 0:
    m[0:5] = b"child"
    os._exit(0)
os.waitpid(pid, 0)
ok(m[0:5] == b"child", "a child's write is seen by the parent")
r, w = os.pipe()
pid = harness.fork()
if pid == 0:
    os.close(w)  # the ends this process does not use
    os.read(r, 1)
    os._exit(0 if m[5:10] == b"later" else 1)
m[5:10] = b"later"
os.write(w, b"x")
os.close(w)  # so a child left waiting here reads the end of the pipe instead, not a byte that never comes
ok(os.waitpid(pid, 0)[1] == 0, "the parent's write is seen by a running child")
os.close(r)

p = libc.mmap(None, 2 * n, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
ctypes.memset(p, 7, 2 * n)
ok(libc.mprotect(p, 2 * n, mmap.PROT_READ | mmap.PROT_WRITE) == 0, "mprotect without PROT_EXEC")  # one VMA, for mremap
ok(libc.madvise(p, 2 * n, 0) == 0, "madvise")  # MADV_NORMAL
q = libc.mremap(p, 2 * n, 4 * n, 1)  # MREMAP_MAYMOVE
ok(q is not None and q != 2**64 - 1 and ctypes.string_at(q, 2 * n)[n:] == b"\x07" * n, "mremap grows and keeps the data")
ok(libc.munmap(q, 4 * n) == 0, "munmap")
m.close()
sys.exit(1 if fails else 0)
