# KGSL render-node discovery

Burrow rewrites guest character-device stat results matching the host device
behind `/dev/kgsl-3d0` to `226:128`. It captures the host device once before the
guest starts and carries it across exec in config version 9. Pathname aliases,
FDs, dup, fork and received FDs therefore agree. Burrow's own syscalls continue
to see the host numbers. DRM VERSION uses this same identity and returns `kgsl`.
No GET_CAP claims or GEM/PRIME operations are added: discovery does not prove
those buffer operations work.

## Backing files and bindings

The app owns ordinary, immutable backing directories outside the rootfs. This
keeps filesystem generation out of Burrow's freestanding runtime, lets several
launches share the files, and avoids changing the phone's real `/dev` or `/sys`.
`tools/prepare-dri.sh NEW_DIRECTORY VENDOR_HEX DEVICE_HEX` creates a fresh tree;
existing targets and malformed four-digit IDs are rejected. The app packages
this script, generates in a private staging directory, then renames it into
place before starting Burrow. The render entry is a placeholder for readdir;
the more-specific binding opens the real device:

```sh
-b /dev -b /proc -b /sys
-b TREE/dev/dri:/dev/dri
-b /dev/kgsl-3d0:/dev/dri/renderD128
-B TREE/sys/bus/pci:/sys/bus/pci
-B TREE/sys/dev/char:/sys/dev/char
-B TREE/sys/class/drm:/sys/class/drm
```

**A binding's guest path cannot hold `:`**, because `-b HOST:GUEST` is split at
the first one. The device's own names do (`/sys/dev/char/226:128`,
`/sys/bus/pci/devices/0000:00:00.0`), so binding them directly silently produced
a guest path cut in the middle - four of the tests here failed on exactly that,
and the guest was seeing Android's own sysfs. The tree therefore keeps the
device in the PCI bus tree (`sys/bus/pci/devices/0000:00:00.0/`, a directory)
and makes the two other names absolute *guest* links to it:

```
sys/dev/char/226:128               -> /sys/bus/pci/devices/0000:00:00.0/drm/renderD128
sys/class/drm/renderD128           -> /sys/bus/pci/devices/0000:00:00.0/drm/renderD128
sys/bus/pci/devices/0000:00:00.0/drm/renderD128/device  -> /sys/bus/pci/devices/0000:00:00.0
```

Only the three colon-free roots are bound, and every link names a path that is
bound, so the three names join up inside the guest. Use `-B` for sysfs: the
links are guest paths. They are absolute because that directory is reached
through several aliases, including a binding root the no-openat2 walker trusts;
relative `../..` there would depend on the alias used to reach it. The actual
backing entries make enumeration work without getdents emulation, including on
the no-openat2 walker. This is a single-GPU facade: those bindings replace the
DRM class and PCI bus views. Do not enable it on a machine with a real render
node or when preserving an existing PCI inventory is required.

The xdesx patch uses synthetic PCI ID `5143:0001`, display class `030000`, revision
zero, and the same subsystem IDs. These are discovery identifiers, not a claim
about a physical PCI function. Both libdrm and Chrome's Linux PCI scan read this
one identity. ANGLE's Linux collector tries PCI before its Vulkan fallback:
https://raw.githubusercontent.com/google/angle/main/src/gpu_info_util/SystemInfo_linux.cpp
The PCI collector needs a display class and nonzero vendor/device IDs:
https://raw.githubusercontent.com/google/angle/main/src/gpu_info_util/SystemInfo_libpci.cpp

The phone's installed Chrome has not been observed. Confirm its **active** GPU
IDs in `chrome://gpu`; if that build selects IDs from another source, supply
the measured `VVVV:DDDD` in `~/.config/burrow/dri-pci-id` and restart the session.
An ID outside the 16-bit PCI range cannot be represented by this facade and
needs a separate integration decision. Do not truncate it. This is shared
session configuration, not a Chrome device-path override.

The accompanying xdesx patch also makes its old libdrm overlay defer KGSL to
stock libdrm when this facade is present; otherwise it would append a duplicate
zero-ID device and override FD lookups. Its legacy behavior remains for older
Burrow launches. It also frees the date/description returned by Burrow's real
VERSION path. Ship the rebuilt Burrow binary and rebuilt overlay with the app
patch; changing only the Java bindings is insufficient.

## Tests

On the Mac (no GPU or Linux kernel required):

```sh
bash tests/dri-tree.sh
cc -O2 -Wall -Wextra -Werror tests/dri-unit.c -o /tmp/dri-unit && /tmp/dri-unit
cc -O2 -Wall -Wextra -Werror tests/kcmp-unit.c -o /tmp/kcmp-unit && /tmp/kcmp-unit
```

The C unit tests substitute only the syscall boundary. They exercise the
production device-identity and kcmp code, including unsupported-kernel results;
they do not replace kernel integration tests.

With the arm64 Lima `burrow` instance available:

```sh
bash tools/check-dri.sh
bash /Volumes/T2/Projects/burrow-lab/check.sh "$PWD"
```

Both build and run the same three tests. `check-dri.sh` is the focused runner:
android, linux and robust modes, and the two C unit tests outside the guest.
`burrow-lab/check.sh` is the whole suite, and it now carries the same fixture -
the prepared tree, `/dev/null` as `/dev/kgsl-3d0`, and stock libdrm copied into
its rootfs copy - so `dri.py`, `kcmp.py` and `dri-libdrm.py` run there in all
three modes instead of skipping. Android mode blocks host openat2. The tests
exercise enumeration, stat/fstat/statx, AT_EMPTY_PATH, relative opens, proc-fd
aliases, dup/fork/exec/SCM_RIGHTS, sysfs links, VERSION, and stock libdrm's
count/fill and FD lookup APIs. No lab file or pristine rootfs is modified. With
this fixture all aliases of host `/dev/null` intentionally acquire the render
identity.

`dri-libdrm.py` declares `drmVersion` (xf86drm.h, the public struct) and not the
kernel's `drm_version`: their length fields are `int` and `size_t` respectively,
and reading one as the other segfaults in the name pointer. libdrm is loaded
from its absolute distribution path, and `DRI_REQUIRE_LIBDRM=1` makes its
absence a failure rather than a skip.
The regular lab suite runs kcmp on actual FDs. The dedicated runner also runs
both C unit tests outside the guest, where their production sources are visible.

`kcmp.py` requires correct equality/inequality when F_DUPFD_QUERY exists. With
neither kernel primitive permitted, it accepts explicit unsupported/permission
errors and prints them; it never accepts guessed equality for independent opens.
Cross-process comparisons always go through host kcmp.

Copy `tests/dri-check.sh`, `dri.py`, `dri-libdrm.py`, and `kcmp.py` together to the
phone's Ubuntu, then run `bash dri-check.sh` over SSH as the desktop user. The
acceptance script requires distribution libdrm by absolute path, runs vainfo,
and records Chrome initialization without a device override. Keep the printed
Chrome log directory. Hardware decode of a known video, active GPU ID matching,
X11 playback, dma-buf/fence exchange and absence of CPU-copy fallback remain
separate phone checks; headless startup is not evidence of zero-copy rendering.
