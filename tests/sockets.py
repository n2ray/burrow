# Unix sockets: guest paths in bind, connect and the socket names.
import ctypes
import os
import shutil
import socket
import stat
import struct
import sys
import tempfile
import threading

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


d = os.path.realpath(tempfile.mkdtemp(prefix="burrow-sock."))
path = d + "/s"
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
server.listen(1)
ok(stat.S_ISSOCK(os.stat(path).st_mode), "bind makes a socket at the guest path")
try:
    index = socket.if_nametoindex("lo")  # glibc asks on a Unix socket, where Android's SELinux refuses the ioctl
except OSError as e:
    index = -e.errno
ok(index > 0, "if_nametoindex(lo): %d" % index)
ok(server.getsockname() == path, "getsockname")
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(path)
ok(client.getpeername() == path, "getpeername")
conn, _ = server.accept()
client.sendall(b"ping")
ok(conn.recv(4) == b"ping", "data")
ok(conn.getpeername() in ("", None, b""), "an unnamed peer")
for s in (conn, client, server):
    s.close()

os.chdir(d)
rel = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
rel.bind("r")
ok(os.path.exists(d + "/r"), "bind on a relative path")
sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sender.sendto(b"dgram", d + "/r")
ok(rel.recv(5) == b"dgram", "sendto a guest path")
rel.close()
sender.close()

# send() on a connected socket has no destination: not trapped
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    x, y = socket.socketpair(socket.AF_UNIX, kind)
    ok(x.send(b"conn") == 4 and y.recv(4) == b"conn", "send on a connected socket, type %d" % kind)
    x.close(), y.close()
srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
srv.bind(d + "/n")
cli = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
cli.connect(d + "/n")
ok(cli.send(b"named") == 5 and srv.recv(5) == b"named", "send on a datagram socket connected to a path")
cli.sendto(b"again", d + "/n")
ok(srv.recv(5) == b"again", "sendto a named path")
srv.close(), cli.close()

abstract = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
abstract.bind("\0burrow-test-%d" % os.getpid())
ok(abstract.getsockname() == b"\0burrow-test-%d" % os.getpid(), "abstract name")
abstract.close()

a, b = socket.socketpair()
a.sendall(b"pair")
ok(b.recv(4) == b"pair", "socketpair")

# Netlink route sockets: Android refuses bind() and RTM_GETLINK, Burrow answers.
ok(any(name == "lo" for _, name in socket.if_nameindex()), "if_nameindex (RTM_GETLINK)")
nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
nl.bind((0, 0))
pid = nl.getsockname()[0]
ok(pid != 0, "netlink bind and getsockname")
nl.sendto(struct.pack("=LHHLLBBHiII", 32, 18, 0x301, 7, 0, 0, 0, 0, 0, 0, 0), (0, 0))  # RTM_GETLINK dump
names, done = [], False
while not done:
    data, at = nl.recv(65536), 0
    while at + 16 <= len(data):
        length, kind, _, seq, to = struct.unpack_from("=LHHLL", data, at)
        done |= kind == 3  # NLMSG_DONE
        if kind == 16 and seq == 7 and to == pid:  # RTM_NEWLINK
            a = at + 32
            while a + 4 <= at + length:
                n, t = struct.unpack_from("=HH", data, a)
                if t == 3:  # IFLA_IFNAME
                    names.append(data[a + 4:a + n].rstrip(b"\0"))
                a += (n + 3) & ~3
        at += (length + 3) & ~3
ok(b"lo" in names, "RTM_GETLINK dump")
# iproute2 sends its request structure whole: the message, then zeros (taken, as the kernel does).
nl.sendto(struct.pack("=LHHLLBBBBI", 24, 22, 0x301, 8, 0, 2, 0, 0, 0, 0) + bytes(128), (0, 0))  # RTM_GETADDR dump, IPv4
done, addresses = False, 0
while not done:
    data, at = nl.recv(65536), 0
    while at + 16 <= len(data):
        length, kind = struct.unpack_from("=LH", data, at)
        done |= kind in (2, 3)  # NLMSG_ERROR, NLMSG_DONE
        addresses += kind == 20  # RTM_NEWADDR
        at += (length + 3) & ~3
ok(addresses > 0, "RTM_GETADDR dump with padding after the message")
nl.close()
os.chdir("/")

# A directory bound at two places has two guest names there, and the name a descriptor of
# it says is the one it was opened by (path.c's notes, which a mount of the guest's writes).
# Threads read it while another mounts: a name read while it is written is one of the two
# whole names, never a mix of them.
libc = ctypes.CDLL(None, use_errno=True)
try:
    libc.unshare(0x00020000)  # CLONE_NEWNS: a session that mounts, whose mounts' names are noted
except (AttributeError, OSError) as e:
    ok(False, "unshare, so that a mount's names are noted: %r" % (e,))
MS_BIND = 4096
os.makedirs(d + "/src")
long_name, short_name = d + "/mount-long-name", d + "/m"
for name in (long_name, short_name):
    os.makedirs(name)
    if libc.mount((d + "/src").encode(), name.encode(), None, MS_BIND, None) != 0:
        ok(False, "mount --bind on a directory with two names")
        break
else:
    names = (long_name, short_name)
    seen, stop = [], []

    def mount_name():
        fd = os.open(long_name, os.O_PATH | os.O_DIRECTORY)
        try:
            return os.readlink("/proc/self/fd/%d" % fd)
        finally:
            os.close(fd)

    def churn():
        while not stop:
            for name in names:
                os.close(os.open(name, os.O_PATH | os.O_DIRECTORY))

    def read():
        for _ in range(200):
            seen.append(mount_name())

    threading.Thread(target=churn, daemon=True).start()
    readers = [threading.Thread(target=read) for _ in range(8)]
    for t in readers:
        t.start()
    for t in readers:
        t.join()
    stop.append(1)
    wrong = sorted({n for n in seen if n not in names})
    ok(not wrong, "a mount's name read while it is written: %d reads, %s" % (len(seen), wrong[:3] or "all whole"))
    for name in names:
        libc.umount2(name.encode(), 0)  # or the tree below is walked through both of them

shutil.rmtree(d)
sys.exit(1 if fails else 0)
