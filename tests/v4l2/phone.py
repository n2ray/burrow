#!/usr/bin/env python3
"""Stands in for XDesk (LinuxCamera.java): connects to the camera service's socket, announces the cameras the
phone has, and streams a fixed pattern into the ring while a node is started.

    v4l2-phone.py SOCKET [packed|planes|rotated]

packed: frames as the guest wants them ("p"), in the format the guest asked for (NV12 or YUYV): luma 0x40 and
        chroma 0x80 everywhere.
planes: the camera's own YUV planes ("f"), upright: luma 0x20 over the first eighth of each side, 0xc0 elsewhere.
rotated: the same, turned 180 degrees (the app says rotation=180 and the guest turns it).
"""
import os
import socket
import struct
import sys
import threading
import time

SLOTS = 3
SOCK = sys.argv[1]
MODE = sys.argv[2] if len(sys.argv) > 2 else "packed"
SIZES = "1280x720,640x480,320x240"


class Camera:
    def __init__(self, index):
        self.index = index
        self.thread = None
        self.stop = threading.Event()
        self.ring = None
        self.slot = 0

    def start(self, sock, width, height, fmt):
        self.stop.set()
        if self.thread:
            self.thread.join()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.stream, args=(sock, width, height, fmt), daemon=True)
        self.thread.start()

    def stream(self, sock, width, height, fmt):
        # The frame's size in the format the guest asked for: a camera sends what it was told to, and the service
        # drops the frames that are not the stream's format.
        yuyv = fmt.upper().startswith("YUY")
        size = width * height * 2 if yuyv else width * height * 3 // 2
        size = (size + 4095) & ~4095
        if self.ring is not None:
            os.close(self.ring)
        self.ring = os.memfd_create("fake-phone", 0)
        os.ftruncate(self.ring, SLOTS * size)
        sock.sendmsg([b"buf %d %d\n" % (self.index, SLOTS * size)],
                     [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", self.ring))])
        if MODE == "silent":
            # a camera that sends nothing: the guest's DQBUF has to wait, and be woken by STREAMOFF
            self.stop.wait()
            return
        slot = 0
        for n in range(300):
            if self.stop.is_set():
                return
            data = self.frame(width, height, fmt)
            os.pwrite(self.ring, data, slot * size)
            if MODE == "packed":
                line = b"p %d %d %d %d %s\n" % (self.index, slot * size, width, height, fmt.encode())
            else:
                rotation = 180 if MODE == "rotated" else 0
                line = b"f %d %d %d %d %d %d %d %d %d %d\n" % (
                    self.index, slot * size, width, height, rotation,
                    width,                    # luma stride
                    width * height,           # u offset
                    width * height + width * height // 4,  # v offset
                    width // 2,               # chroma stride
                    1)                        # chroma pixel stride
            try:
                sock.sendall(line)
            except OSError:
                return
            slot = (slot + 1) % SLOTS
            time.sleep(0.02)

    def frame(self, width, height, fmt):
        if fmt.upper().startswith("YUY"):
            # the guest's own packing: two pixels to a four-byte pair, flat luma and chroma
            return bytes([0x40, 0x80, 0x40, 0x80]) * (width * height // 2)
        if MODE == "packed":
            y = bytes([0x40]) * (width * height)
            uv = bytes([0x80]) * (width * height // 2)
            return y + uv
        # the mark over the first eighth of each side, and the rest
        mark_w, mark_h = width // 8, height // 8
        rows = []
        for y in range(height):
            if y < mark_h:
                rows.append(bytes([0x20]) * mark_w + bytes([0xc0]) * (width - mark_w))
            else:
                rows.append(bytes([0xc0]) * width)
        y_plane = b"".join(rows)
        c = bytes([0x80]) * (width // 2 * height // 2)
        return y_plane + c + c


def main():
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    for _ in range(50):
        try:
            sock.connect(SOCK)
            break
        except OSError:
            time.sleep(0.1)
    else:
        print("no camera service at %s" % SOCK, file=sys.stderr)
        return 1
    cameras = [Camera(0), Camera(1)]
    # The whole inventory in one message, as the app sends it (LinuxCamera.sendInventory(): "cameras N" and its "cam"
    # lines in one write): a reader that gets the count first and the names later sees a camera with no name and no
    # sizes for a moment, and the device then answers with neither.
    sock.sendall(b"cameras 2\ncam 0 " + SIZES.encode() + b" Phone back camera\n"
                 b"cam 1 " + SIZES.encode() + b" Phone front camera\n")
    if len(sys.argv) > 3 and sys.argv[3] == "hotplug":
        # a USB camera plugged in while the session runs: the inventory again, one camera more
        threading.Timer(3.0, lambda: sock.sendall(
            b"cameras 3\ncam 2 " + SIZES.encode() + b" USB camera\n")).start()
    buf = b""
    while True:
        data = sock.recv(4096)
        if not data:
            return 0
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            word = line.split(b" ")
            if word[0] == b"start" and len(word) >= 5:
                cameras[int(word[1])].start(sock, int(word[2]), int(word[3]), word[4].decode())
            elif word[0] == b"stop" and len(word) >= 2:
                cameras[int(word[1])].stop.set()


if __name__ == "__main__":
    sys.exit(main())
