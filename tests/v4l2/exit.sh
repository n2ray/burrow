#!/bin/sh
# The service of a session that is over ends: its socket is cleared (the app clears the guest's /tmp at every start)
set -u
work=$(mktemp -d /tmp/bv4l2-exit.XXXXXX)
cc -O2 -o "$work/xdesk-camera" /Volumes/T2/Projects/xdesx-wt/s-v4l2/linux/camera/xdesk-camera.c || exit 1
"$work/xdesk-camera" "$work" & pid=$!
sleep 0.5
if [ ! -S "$work/xdesk-camera.sock" ]; then echo "FAIL no socket"; kill $pid; exit 1; fi
rm -f "$work/xdesk-camera.sock"
i=0
while [ $i -lt 20 ] && kill -0 $pid 2>/dev/null; do sleep 0.5; i=$((i+1)); done
if kill -0 $pid 2>/dev/null; then
    echo "FAIL still running after its socket was removed"
    kill $pid
    exit 1
fi
echo "ok the service ended once its socket was gone"
rm -rf "$work"
