# A private file mapping the process wrote to can be made executable (Android's
# SELinux refuses apps: execmod), as Wine does with the DLLs it relocates.
import ctypes
import mmap
import os
import sys
import tempfile

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


size = 4 * mmap.PAGESIZE
fd, path = tempfile.mkstemp()
os.write(fd, b"\x01" * size)
p = libc.mmap(None, size, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_PRIVATE, fd, 0)
ctypes.memset(p, 0x90, 16)
ok(libc.mprotect(p, size, mmap.PROT_READ | mmap.PROT_EXEC) == 0, "a written private file mapping becomes executable")
ok(ctypes.string_at(p, 17) == b"\x90" * 16 + b"\x01", "and keeps what was written and what was not")
ok(os.pread(fd, 16, 0) == b"\x01" * 16, "the file itself is untouched")
os.close(fd)
os.remove(path)
sys.exit(1 if fails else 0)
