#!/bin/sh
# The phone's arrangement, not the lab's: /tmp is a bind of a host directory (-B, as BuiltinLinux passes it),
# and the camera service runs INSIDE the guest (as xdesk-session starts it), not on the host.
#   phone-like.sh BURROW ROOTFS XDESK_CAMERA_SOURCE [TESTS_DIRECTORY]
set -u
burrow=$1
rootfs=$2
source=$3
tests=$(cd "${4:-$(dirname "$0")}" && pwd)
work=$(mktemp -d /tmp/burrow-phone.XXXXXX)
app=
failures=0
cleanup() { [ -n "$app" ] && kill "$app" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT INT TERM

cp -a "$rootfs" "$work/guest" || exit 1
cc -O2 -Wall -Wextra -Werror -o "$work/xdesk-camera" "$source" || { echo "FAIL build the camera service"; exit 1; }
cc -O2 -Wall -Wextra -Werror -o "$work/client" "$tests/client.c" || { echo "FAIL build the client"; exit 1; }
cp "$tests/phone.py" "$work/" || exit 1
mkdir -p "$work/desk/linux-tmp" "$work/desk/tmp/.X11-unix" "$work/tools"
cp "$work/xdesk-camera" "$work/client" "$work/tools/"

guest() {
    "$burrow" -r "$work/guest" -b /dev -b /proc -b /sys \
        -B "$work/desk/linux-tmp:/tmp" -b "$work/desk/tmp/.X11-unix:/tmp/.X11-unix" \
        -b "$work/tools:/opt/tools" -w /root -- "$@"
}

# the service, started the way xdesk-session starts it: inside the guest, sockets in the guest's /tmp
guest /opt/tools/xdesk-camera >"$work/service.log" 2>&1 &
python3 "$work/phone.py" "$work/desk/linux-tmp/xdesk-camera.sock" packed >"$work/phone.log" 2>&1 &
app=$!
sleep 1
echo "-- sockets in the host directory the guest's /tmp is:"
ls -l "$work/desk/linux-tmp" | sed 's/^/   /'
echo "-- the guest's /dev, as the guest lists it:"
guest /opt/tools/client packed 640 480
rc=$?
[ $rc -eq 0 ] || failures=$((failures + 1))
echo "-- service log"; sed 's/^/   /' "$work/service.log" | tail -20
echo "-- phone log"; sed 's/^/   /' "$work/phone.log" | tail -5
if [ $failures -ne 0 ]; then echo "FAILED $failures"; exit 1; fi
echo "all passed"
