import ctypes as C
import errno
import fcntl
import os
import sys
import tempfile

libc = C.CDLL(None, use_errno=True)
libc.syscall.restype = C.c_long
fails = 0
unsupported = {errno.ENOSYS, errno.EPERM, errno.EACCES, errno.EINVAL}


def ok(condition, label):
    global fails
    print(('ok   ' if condition else 'FAIL ') + label, flush=True)
    fails += not condition


def compare(first, second, pid=None):
    C.set_errno(0)
    result = libc.syscall(*map(C.c_long, [272, os.getpid(), os.getpid() if pid is None else pid,
                                         0, first, second]))
    return result, C.get_errno()


with tempfile.TemporaryFile() as original:
    fd = original.fileno()
    dup = os.dup(fd)
    independent = os.open('/proc/self/fd/%d' % fd, os.O_RDWR)
    try:
        query = fcntl.fcntl(fd, 1027, dup)
        ok(query == 1, 'kernel F_DUPFD_QUERY recognizes dup')
        available = True
    except OSError as error:
        ok(error.errno in unsupported, 'F_DUPFD_QUERY unavailable with a supported error')
        available = False
    for other, equal, label in [(dup, True, 'dup'), (independent, False, 'independent open')]:
        result, error = compare(fd, other)
        ok((result == 0 if equal else result > 0) or
           (not available and result == -1 and error in unsupported), 'kcmp ' + label)
        print('kcmp %s: result=%d errno=%d' % (label, result, error))
    for first, second in [(fd, -1), (-1, fd), (fd, 0x100000000), (0x100000000, fd)]:
        result, error = compare(first, second)
        ok(result == -1 and error == errno.EBADF, 'kcmp invalid fd/index')
    os.close(dup)
    result, error = compare(fd, dup)
    ok(result == -1 and (error == errno.EBADF or (not available and error in unsupported)),
       'kcmp closed fd is an error')
    reused = os.dup2(independent, dup)
    result, error = compare(fd, reused)
    ok(result > 0 or (not available and result == -1 and error in unsupported), 'fd reuse is not equality')
    child = os.fork()
    if child == 0:
        result, error = compare(fd, independent)
        os._exit(0 if result > 0 or (not available and result == -1 and error in unsupported) else 1)
    ok(os.waitpid(child, 0)[1] == 0, 'fork keeps independent descriptions distinct')
    ready_r, ready_w = os.pipe()
    release_r, release_w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(release_w)
        os.write(ready_w, b'x')
        os.read(release_r, 1)
        os._exit(0)
    os.close(release_r)
    os.read(ready_r, 1)
    result, error = compare(fd, fd, child)
    ok(result == 0 or (result == -1 and error in unsupported), 'cross-process kcmp uses host or reports error')
    os.close(release_w)
    os.waitpid(child, 0)
    os.close(ready_r)
    os.close(ready_w)
    os.close(reused)
    os.close(independent)
sys.exit(bool(fails))
