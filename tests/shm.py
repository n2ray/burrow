# /dev/shm is a directory of the app's data volume, bound there so that the guest's programs share memory
# (Chromium's, glibc's shm_open()): statfs() of it would report the whole phone, and a program could fill it.
# Burrow gives it a cap -- half the RAM, at most 4 GiB -- reports that in statfs(), and refuses to size a
# file past it with ENOSPC, as a tmpfs at its limit does. The calls that size shared memory are ftruncate(),
# fallocate() and truncate(), which is how POSIX shared memory grows (shm_open + ftruncate + mmap); write()
# into /dev/shm is not weighed, and the check for that says so. Needs a binding and a cap small enough to
# write out:
#
#   burrow -r ROOTFS ... --shm-cap 8388608 -b /tmp/shm:/dev/shm ...
#   BURROW_TEST_SHM_CAP=8388608 (the same number, for this test)
import errno
import os
import sys

CAP = int(os.environ.get("BURROW_TEST_SHM_CAP", "0"))
DIR = "/dev/shm"
fails = 0


def check(good, text):
    global fails
    print(("ok   " if good else "FAIL ") + text)
    fails += not good


if not CAP or not os.path.isdir(DIR) or not os.access(DIR, os.W_OK | os.X_OK):
    sys.stderr.write("no /dev/shm binding with BURROW_TEST_SHM_CAP: the cap was not tested here\n")
    sys.exit(0)


def space():
    st = os.statvfs(DIR)
    return st.f_blocks * st.f_frsize, st.f_bfree * st.f_frsize


def unlink(name):
    try:
        os.unlink(DIR + "/" + name)
    except OSError:
        pass


for leftover in ("half", "over", "wide"):
    unlink(leftover)

total, free = space()
check(total == CAP, "statfs(/dev/shm) reports the cap %d, not the volume's size (it says %d)" % (CAP, total))
check(abs(free - CAP) <= 65536, "an empty /dev/shm has the whole cap free (%d of %d)" % (free, CAP))

# A file sized to half the cap: the size it declares is what the cap counts, no page touched yet.
half = os.open(DIR + "/half", os.O_RDWR | os.O_CREAT, 0o600)
os.ftruncate(half, CAP // 2)
total, free = space()
check(abs(free - (CAP - CAP // 2)) <= 65536, "half the cap sized leaves half free (%d of %d free)" % (free, CAP))

# The three calls that size shared memory stop at the cap: ENOSPC, as a full tmpfs answers.
over = os.open(DIR + "/over", os.O_RDWR | os.O_CREAT, 0o600)
try:
    os.ftruncate(over, CAP + 1)
    check(False, "a single request larger than the cap was allowed")
except OSError as e:
    check(e.errno == errno.ENOSPC and os.fstat(over).st_size == 0,
          "an oversized request fails before growth and leaves the file empty")
os.ftruncate(over, free)
check(space()[1] == 0, "a growth exactly equal to the remaining space fits")
os.ftruncate(over, 0)
check(space()[1] == free, "shrinking restores the space for the next scan")
try:
    os.ftruncate(over, CAP)
    check(False, "ftruncate past the cap was allowed")
except OSError as e:
    check(e.errno == errno.ENOSPC, "ftruncate past the cap is ENOSPC (%s)" % errno.errorcode.get(e.errno, e.errno))
try:
    os.posix_fallocate(over, 0, CAP)
    check(False, "fallocate past the cap was allowed")
except OSError as e:
    check(e.errno == errno.ENOSPC, "fallocate past the cap is ENOSPC (%s)" % errno.errorcode.get(e.errno, e.errno))
os.close(over)
try:
    os.truncate(DIR + "/over", CAP)
    check(False, "truncate past the cap was allowed")
except OSError as e:
    check(e.errno == errno.ENOSPC, "truncate past the cap is ENOSPC (%s)" % errno.errorcode.get(e.errno, e.errno))

# write() is not weighed -- nothing on the write path traps -- so a program that writes its way past the cap
# does. That is the documented limit: it fills the disk as it could through its home directory.
wide = os.open(DIR + "/wide", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
written = 0
while written < CAP + 65536:
    n = os.write(wide, b"x" * 65536)
    if not n:
        break
    written += n
os.close(wide)
check(written == CAP + 65536,
      "write() is not weighed: %d bytes written past the cap (documented, no trap on the write path)" % written)
total, free = space()
check(free == 0, "statfs() says nothing is free once the files are past the cap (%d of %d)" % (free, CAP))

# Nothing outside /dev/shm is capped: the same size there is a sparse file, and it is allowed.
outside = "/tmp/burrow-shm-check"
try:
    os.close(os.open(outside, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600))
    os.truncate(outside, CAP)
    check(True, "the same size in /tmp is allowed: only /dev/shm is capped")
except OSError as e:
    check(False, "a file of the cap's size in /tmp was refused (%s)" % errno.errorcode.get(e.errno, e.errno))
os.unlink(outside)

# What a program deletes is free again.
os.close(half)
for name in ("half", "over", "wide"):
    unlink(name)
total, free = space()
check(abs(free - CAP) <= 65536, "deleting the files frees the space again (%d of %d free)" % (free, CAP))

sys.exit(1 if fails else 0)
