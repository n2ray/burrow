# /proc/self/fd/N: reopening a descriptor the process holds, as a path.
#
# A memfd is the case a browser tests memfd support with: Firefox's HaveMemfd() creates one and reopens it read-only
# through /proc/self/fd (ipc/glue/SharedMemoryPlatform_posix.cpp, DupReadOnly); a session where that reopen is refused
# puts its parent process on POSIX shm while its content processes still expect seals, and every tab dies with
# "Shared memory PlatformHandle is not safe to map".  Android's SELinux refuses it for a memfd (a pipe and a regular
# file reopen fine), so Burrow answers it with dup() when the open is refused - the descriptor is already the
# process's own.
import os

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def pread_all(fd):
    out, off = b"", 0
    while True:
        chunk = os.pread(fd, 4096, off)
        if not chunk:
            return out
        out += chunk
        off += len(chunk)


base = b"memfd content"
mem = os.memfd_create("burrow-procfd", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
os.write(mem, base)

for prefix in ("/proc/self/fd/", "/dev/fd/"):
    path = prefix + str(mem)
    ok(os.readlink(path).startswith("/memfd:"), path + " names the memfd")
    try:
        ro = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError as e:
        ok(False, "open(%s, O_RDONLY): %s" % (path, e.strerror))
        continue
    ok(pread_all(ro) == base, "open(%s) reads the memfd's bytes" % path)
    ok(os.fstat(ro).st_size == len(base), "fstat of the reopened descriptor")
    # A second descriptor on the same file, not another file: a write through the original is visible.
    os.lseek(mem, 0, os.SEEK_END)
    os.write(mem, b"!")
    ok(pread_all(ro) == base + b"!", "the reopened descriptor sees the same file")
    os.ftruncate(mem, len(base))
    os.close(ro)

# A regular file and a pipe keep the kernel's answer (Burrow only steps in where the open was refused).
with open("/etc/hostname", "rb") as f:
    path = "/proc/self/fd/" + str(f.fileno())
    ok(os.readlink(path) == "/etc/hostname", "a regular file's entry")
    with open(path, "rb") as again:
        ok(again.read() == open("/etc/hostname", "rb").read(), "reading a regular file through its entry")

r, w = os.pipe()
os.write(w, b"pipe")
path = "/proc/self/fd/" + str(r)
ok(os.readlink(path).startswith("pipe:"), "a pipe's entry")
with open(path, "rb", buffering=0) as again:
    ok(again.read(4) == b"pipe", "reading a pipe through its entry")
os.close(w)
os.close(r)

# Not our descriptor, and not a descriptor at all: an error, not a dup of something else.
try:
    os.open("/proc/self/fd/4093", os.O_RDONLY)
    ok(False, "a closed descriptor number is refused")
except OSError:
    ok(True, "a closed descriptor number is refused")
try:
    fd = os.open("/proc/self/fd/notanumber", os.O_RDONLY)
    os.close(fd)
    ok(False, "a non-numeric entry is refused")
except OSError:
    ok(True, "a non-numeric entry is refused")

os.close(mem)
print("all passed" if not fails else "FAILED")
raise SystemExit(1 if fails else 0)
