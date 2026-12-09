import array
import ctypes as C
import fcntl
import os
import socket
import stat
import struct
import subprocess
import sys
import tempfile

from lib import harness

if not os.path.exists('/dev/dri/renderD128') or not os.path.exists('/dev/kgsl-3d0'):
    print('SKIP DRI: run tools/check-dri.sh with the KGSL fixture')
    sys.exit(0)

libc = C.CDLL(None, use_errno=True)
libc.syscall.restype = C.c_long
fails = 0
harness.expire(30)  # the test takes 0.1 s


def ok(condition, label):
    global fails
    print(('ok   ' if condition else 'FAIL ') + label, flush=True)
    fails += not condition


def identity(st):
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == os.makedev(226, 128)


def statx(path, fd=-100, flags=0, mask=0):
    buf = C.create_string_buffer(256)
    result = libc.syscall(C.c_long(291), C.c_int(fd), C.c_char_p(os.fsencode(path)),
                          C.c_int(flags), C.c_uint(mask), buf)
    ok(result == 0, 'statx succeeds: ' + path)
    mode = struct.unpack_from('H', buf.raw, 28)[0]
    major, minor = struct.unpack_from('II', buf.raw, 128)
    ok(stat.S_ISCHR(mode) and (major, minor) == (226, 128), 'statx identity: ' + path)


ok('renderD128' in os.listdir('/dev/dri'), 'getdents64 enumerates renderD128')
with tempfile.TemporaryDirectory(prefix='burrow-dri.') as tmp:
    os.symlink('/dev/kgsl-3d0', tmp + '/alias')
    for path in ['/dev/dri/renderD128', '/dev/kgsl-3d0', tmp + '/alias']:
        ok(identity(os.stat(path)), 'stat identity: ' + path)
        statx(path)
    ok(stat.S_ISLNK(os.lstat(tmp + '/alias').st_mode), 'lstat preserves a symlink')
    with open(tmp + '/regular', 'w'):
        pass
    ok(stat.S_ISREG(os.stat(tmp + '/regular').st_mode), 'regular file stays regular')

fd = os.open('/dev/dri/renderD128', os.O_RDWR | os.O_CLOEXEC)
ok(identity(os.fstat(fd)), 'fstat render node')
statx('', fd, 0x1000)
buf = C.create_string_buffer(128)
ok(libc.syscall(C.c_long(79), C.c_int(fd), C.c_char_p(b''), buf, C.c_int(0x1000)) == 0
   and struct.unpack_from('Q', buf.raw, 32)[0] == os.makedev(226, 128), 'fstatat AT_EMPTY_PATH identity')
duplicate = os.dup(fd)
ok(identity(os.fstat(duplicate)), 'dup preserves identity')
ok(identity(os.stat('/proc/self/fd/%d' % fd)), 'proc fd alias identity')
parent = os.open('/dev/dri', os.O_RDONLY | os.O_DIRECTORY)
for path in ['renderD128', './renderD128', '../kgsl-3d0']:
    relative = os.open(path, os.O_RDWR, dir_fd=parent)
    ok(identity(os.fstat(relative)), 'openat dirfd: ' + path)
    os.close(relative)
os.close(parent)
old = os.getcwd()
os.chdir('/dev/dri')
ok(identity(os.stat('renderD128')), 'relative cwd stat')
os.chdir(old)
pid = harness.fork()
if pid == 0:
    os._exit(0 if identity(os.fstat(fd)) else 1)
ok(os.waitpid(pid, 0)[1] == 0, 'fork preserves identity')
child = subprocess.run([sys.executable, '-c',
    'import os,stat,sys; s=os.fstat(int(sys.argv[1])); '
    'sys.exit(not(stat.S_ISCHR(s.st_mode) and s.st_rdev==os.makedev(226,128)))', str(fd)], pass_fds=(fd,))
ok(child.returncode == 0, 'exec preserves identity on inherited fd')
left, right = socket.socketpair()
left.sendmsg([b'x'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
_, ancillary, _, _ = right.recvmsg(1, socket.CMSG_SPACE(4))
received = array.array('i')
received.frombytes(ancillary[0][2][:4])
ok(identity(os.fstat(received[0])), 'SCM_RIGHTS preserves identity')
os.close(received[0])
left.close()
right.close()

base = '/sys/dev/char/226:128'
device = base + '/device'
ok(os.path.realpath(device + '/subsystem') == '/sys/bus/pci', 'PCI subsystem resolves')
ok(os.path.realpath(base + '/subsystem') == '/sys/class/drm', 'DRM subsystem resolves')
ok(os.path.realpath('/sys/class/drm/renderD128') == os.path.realpath(base), 'class and char links agree')
ok(os.path.realpath('/sys/bus/pci/devices/0000:00:00.0') == os.path.realpath(device), 'PCI link resolves')
ok('renderD128' in os.listdir(device + '/drm'), 'fd lookup enumerates device/drm')
ok(open(base + '/dev').read() == '226:128\n', 'sysfs dev number')
ok('PCI_SLOT_NAME=0000:00:00.0\n' in open(device + '/uevent').read(), 'PCI slot name')
for attribute in ['vendor', 'device', 'subsystem_vendor', 'subsystem_device', 'revision', 'class']:
    value = int(open(device + '/' + attribute).read(), 16)
    if attribute in ('vendor', 'device') and os.environ.get('DRI_' + attribute.upper()):
        ok(value == int(os.environ['DRI_' + attribute.upper()], 16), 'PCI ' + attribute)
    else:
        ok(0 <= value <= (0xffffff if attribute == 'class' else 0xffff), 'PCI ' + attribute)

name = C.create_string_buffer(16)
version = struct.pack('iii4xQPQPQP', 0, 0, 0, 16, C.addressof(name), 0, 0, 0, 0)
try:
    fcntl.ioctl(fd, 0xc0406400, version)
    ok(name.value == b'kgsl', 'DRM_IOCTL_VERSION selects KGSL')
except OSError as error:
    ok(False, 'DRM_IOCTL_VERSION: ' + str(error))
os.close(duplicate)
os.close(fd)
sys.exit(bool(fails))
