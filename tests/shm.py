# /dev/shm is a directory of the app's data volume, bound there so that the guest's programs share memory
# (Chromium's, glibc's shm_open()): statfs() of it would report the whole phone, and a program could fill it.
# Burrow gives it a cap -- half the RAM, at most 4 GiB -- reports that in statfs(), and refuses growth past it
# with ENOSPC, as a tmpfs at its limit does. Needs a binding and a cap small enough to write out:
#
#   burrow -r ROOTFS ... --shm-cap 8388608 -b /tmp/shm:/dev/shm ...
#   BURROW_TEST_SHM_CAP=8388608 (the same number, for this test)
import errno
import os
import sys
import time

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


for leftover in ("half", "rest", "trunc", "kept"):
    unlink(leftover)
time.sleep(1.1)  # the sum is at most a second old

total, free = space()
check(total == CAP, "statfs(/dev/shm) reports the cap %d, not the volume's size (it says %d)" % (CAP, total))
check(abs(free - CAP) <= 65536, "an empty /dev/shm has the whole cap free (%d of %d)" % (free, CAP))

half = CAP // 2
with open(DIR + "/half", "wb") as f:
    f.write(b"x" * half)
total, free = space()
check(free <= CAP - half + 65536, "half the cap written leaves half free (%d of %d free)" % (free, CAP))

# A program that keeps writing stops at the cap, with ENOSPC.
written = 0
try:
    with open(DIR + "/rest", "wb") as f:
        while True:
            written += f.write(b"x" * 65536)
except OSError as e:
    check(e.errno == errno.ENOSPC, "a write past the cap is ENOSPC (%s)" % errno.errorcode.get(e.errno, e.errno))
else:
    check(False, "a program wrote past the cap without ENOSPC")
check(half + written <= CAP + 65536, "no more than the cap was held (%d of %d bytes)" % (half + written, CAP))

# ftruncate() and fallocate() are weighed the same way.
fd = os.open(DIR + "/trunc", os.O_RDWR | os.O_CREAT, 0o600)
try:
    os.ftruncate(fd, CAP)
    check(False, "ftruncate to the whole cap was allowed")
except OSError as e:
    check(e.errno == errno.ENOSPC, "ftruncate past the cap is ENOSPC (%s)" % errno.errorcode.get(e.errno, e.errno))
try:
    os.posix_fallocate(fd, 0, CAP)
    check(False, "fallocate of the whole cap was allowed")
except OSError as e:
    check(e.errno == errno.ENOSPC, "fallocate past the cap is ENOSPC (%s)" % errno.errorcode.get(e.errno, e.errno))
os.close(fd)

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
unlink("half")
unlink("rest")
time.sleep(1.1)
with open(DIR + "/kept", "wb") as f:
    f.write(b"x" * 65536)
total, free = space()
check(free >= CAP - 2 * 65536, "deleting the files frees the space again (%d of %d free)" % (free, CAP))
unlink("kept")
unlink("trunc")
sys.exit(1 if fails else 0)
