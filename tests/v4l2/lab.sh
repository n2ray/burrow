#!/bin/sh
# The phone's cameras as /dev/video*, through Burrow, against a fake phone (phone.py): no Android, no app. Runs on
# the arm64 Linux VM "burrow", where the guest rootfs and a compiler are.
#
#   lab.sh BURROW_BINARY PRISTINE_ROOTFS XDESK_CAMERA_SOURCE [DIRECTORY_OF_THIS_FILE]
#
# Prints one ok/FAIL line per check - those of client.c, run inside the guest - and exits non-zero if any failed:
# the nodes in /dev's listing, stat() as a character device, every V4L2 call Chrome makes in mmap mode, frames both
# ways the app sends them (packed NV12, and its own planes turned), a second streamer refused, a camera plugged in
# while the session runs, a /dev that refuses both a listing and a lookup as Android's does, and no node at all
# without the service.
set -u
burrow=$1
rootfs=$2
source=$3
tests=$(cd "${4:-$(dirname "$0")}" && pwd)
work=$(mktemp -d /tmp/burrow-v4l2.XXXXXX)
daemon=
phone=
failures=0

cleanup() {
    [ -n "$daemon" ] && kill "$daemon" 2>/dev/null
    [ -n "$phone" ] && kill "$phone" 2>/dev/null
    rm -rf "$work" 2>/dev/null || sudo rm -rf "$work" 2>/dev/null
}
trap cleanup EXIT INT TERM

cp -a "$rootfs" "$work/guest" || exit 1
mkdir -p "$work/guest/tmp"
cc -O2 -Wall -Wextra -Werror -o "$work/xdesk-camera" "$source" || { echo "FAIL build the camera service"; exit 1; }
cc -O2 -Wall -Wextra -Werror -o "$work/client" "$tests/client.c" || { echo "FAIL build the client"; exit 1; }
cp "$tests/phone.py" "$work/" || exit 1

dev=/dev
guest() {
    "$burrow" -r "$work/guest" -b "$dev:/dev" -b /proc -b /sys -b "$work:/tmp/v4l2" -w /root -- "$@"
}

# One camera streaming to one program: the service, the fake phone, and the client inside Burrow.
case_run() {  # case_run MODE WIDTH HEIGHT [HOTPLUG] [DEV]
    mode=$1 width=$2 height=$3 hotplug=${4:-no} dev=${5:-/dev}
    "$work/xdesk-camera" "$work/guest/tmp" & daemon=$!
    python3 "$work/phone.py" "$work/guest/tmp/xdesk-camera.sock" "$mode" "$hotplug" & phone=$!
    sleep 0.5
    guest /tmp/v4l2/client "$mode" "$width" "$height"
    rc=$?
    kill "$daemon" "$phone" 2>/dev/null
    wait "$daemon" "$phone" 2>/dev/null
    daemon= phone=
    [ $rc -eq 0 ] || failures=$((failures + 1))
    echo "-- $mode $width x $height$( [ "$dev" = /dev ] || echo ", with /dev $dev" ): $( [ $rc -eq 0 ] && echo passed || echo FAILED )"
}

case_run packed 1280 720
case_run planes 640 480
case_run rotated 640 480
case_run live 640 480   # the mode desk.sh uses on the phone: a picture that varies, from the app's own planes
case_run silent 640 480

# A camera plugged in while the session runs: the app announces one more, and the node is there at once.
case_run usb 640 480 hotplug

# /dev as Android hands it to an app: a directory that answers neither a listing nor the lookup of what is in it
# (SELinux refuses both), and the phone's cameras are there all the same: Burrow serves the listing and the nodes.
sudo install -d -m 700 -o root -g root "$work/refused" || exit 1
case_run packed 640 480 no "$work/refused"
dev=/dev

# No service: no /dev/video0, as on a phone without a camera.
out=$(guest /bin/sh -c 'test -e /dev/video0 && echo yes || echo no')
if [ "$out" = no ]; then
    echo "ok no camera service, no /dev/video0"
else
    echo "FAIL no camera service, no /dev/video0: $out"
    failures=$((failures + 1))
fi

# A session that is over: the app clears the guest's /tmp, and the service it started ends
sh "$tests/exit.sh" || failures=$((failures + 1))

if [ $failures -ne 0 ]; then
    echo "FAILED $failures"
    exit 1
fi
echo "all passed"
