# Unix sockets: guest paths in bind, connect and the socket names.
import os
import shutil
import socket
import stat
import sys
import tempfile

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
os.chdir("/")
shutil.rmtree(d)
sys.exit(1 if fails else 0)
