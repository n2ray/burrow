#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
test -c /dev/dri/renderD128
test -c /dev/kgsl-3d0
env -u LD_PRELOAD DRI_REQUIRE_LIBDRM=1 python3 dri.py
env -u LD_PRELOAD DRI_REQUIRE_LIBDRM=1 python3 dri-libdrm.py
env -u LD_PRELOAD python3 kcmp.py
env -u LD_PRELOAD python3 - <<'PY'
import array
import fcntl
import os

fd = os.open('/dev/dri/renderD128', os.O_RDWR | os.O_CLOEXEC)
try:
    for capability, name in [(5, 'PRIME'), (6, 'TIMESTAMP_MONOTONIC'), (16, 'ADDFB2_MODIFIERS')]:
        value = array.array('Q', [capability, 0])
        try:
            fcntl.ioctl(fd, 0xc010640c, value, True)
            print('raw GET_CAP %s: %d (buffer operations still need separate validation)' % (name, value[1]))
        except OSError as error:
            print('raw GET_CAP %s: errno=%d' % (name, error.errno))
finally:
    os.close(fd)
PY
env -u LD_PRELOAD -u LIBVA_DRIVER_NAME vainfo --display drm --device /dev/dri/renderD128
logs=$(mktemp -d /tmp/dri-check.XXXXXX)
echo "Chrome diagnostics: $logs"
env -u LD_PRELOAD timeout 60 google-chrome --headless --enable-gpu --enable-logging=stderr \
    --user-data-dir="$logs/profile" --vmodule='vaapi_wrapper=2,platform_video_frame_utils=2' \
    --dump-dom about:blank >"$logs/chrome.html" 2>"$logs/chrome.log"
if grep -F 'drmGetDevices2() has not found any devices' "$logs/chrome.log"; then
    exit 1
fi
echo 'Filesystem and libdrm checks passed; inspect Chrome logs for selected GPU and driver.'
echo 'Still required: chrome://gpu IDs match sysfs, known-video hardware decode, X11 frame correctness,'
echo 'dma-buf export/import and no CPU-copy fallback. Headless initialization cannot prove these.'
