import ctypes as C
import os
import sys

if not os.path.exists('/dev/dri/renderD128') or not os.path.exists('/dev/kgsl-3d0'):
    print('SKIP stock libdrm: no KGSL render fixture')
    sys.exit(0)
library = '/usr/lib/aarch64-linux-gnu/libdrm.so.2'
if not os.path.exists(library):
    if os.environ.get('DRI_REQUIRE_LIBDRM'):
        sys.exit('FAIL stock libdrm missing: ' + library)
    print('SKIP stock libdrm: distribution library is not installed')
    sys.exit(0)
drm = C.CDLL(library)


class Device(C.Structure):
    _fields_ = [('nodes', C.POINTER(C.c_char_p)), ('available', C.c_int), ('bus', C.c_int),
                ('businfo', C.c_void_p), ('deviceinfo', C.c_void_p)]


class PCI(C.Structure):
    _fields_ = [('vendor', C.c_uint16), ('device', C.c_uint16),
                ('subvendor', C.c_uint16), ('subdevice', C.c_uint16), ('revision', C.c_uint8)]


class Version(C.Structure):
    # drmVersion (xf86drm.h), not the kernel's drm_version: the public struct's lengths are int.
    _fields_ = [('major', C.c_int), ('minor', C.c_int), ('patch', C.c_int),
                ('name_len', C.c_int), ('name', C.c_char_p),
                ('date_len', C.c_int), ('date', C.c_char_p),
                ('desc_len', C.c_int), ('desc', C.c_char_p)]


P = C.POINTER(Device)
drm.drmGetDevices2.argtypes = [C.c_uint32, C.POINTER(P), C.c_int]
drm.drmFreeDevices.argtypes = [C.POINTER(P), C.c_int]
drm.drmGetDevice2.argtypes = [C.c_int, C.c_uint32, C.POINTER(P)]
drm.drmFreeDevice.argtypes = [C.POINTER(P)]
drm.drmGetNodeTypeFromFd.argtypes = [C.c_int]
drm.drmGetVersion.argtypes = [C.c_int]
drm.drmGetVersion.restype = C.POINTER(Version)
drm.drmFreeVersion.argtypes = [C.POINTER(Version)]
for flags in [0, 1]:
    n = drm.drmGetDevices2(flags, None, 0)
    assert n > 0, ('drmGetDevices2 count', flags, n)
    devices = (P * n)()
    count = drm.drmGetDevices2(flags, devices, n)
    assert 0 < count <= n, count
    found = []
    for i in range(count):
        dev = devices[i].contents
        if dev.available & 4 and dev.nodes[2] == b'/dev/dri/renderD128':
            assert dev.bus == 0, dev.bus
            pci = C.cast(dev.deviceinfo, C.POINTER(PCI)).contents
            assert pci.vendor == int(open('/sys/dev/char/226:128/device/vendor').read(), 16)
            assert pci.device == int(open('/sys/dev/char/226:128/device/device').read(), 16)
            if flags:
                assert pci.revision == 0
            found.append(dev.nodes[2])
    assert found == [b'/dev/dri/renderD128'], found
    drm.drmFreeDevices(devices, count)
    print('ok   stock libdrm enumeration flags=%d' % flags)
fd = os.open('/dev/dri/renderD128', os.O_RDWR | os.O_CLOEXEC)
assert drm.drmGetNodeTypeFromFd(fd) == 2
dev = P()
assert drm.drmGetDevice2(fd, 0, C.byref(dev)) == 0
assert dev.contents.nodes[2] == b'/dev/dri/renderD128'
drm.drmFreeDevice(C.byref(dev))
version = drm.drmGetVersion(fd)
assert version and version.contents.name_len == 4 and version.contents.name == b'kgsl'
drm.drmFreeVersion(version)
os.close(fd)
print('ok   stock libdrm FD lookup, render classification and KGSL version')
