# /proc/net as the guest sees it: Android's SELinux refuses an app every file of it, so Burrow makes them up.
# They have to answer stat(), access() and open() alike (ss, netstat and ifconfig ask all three), and their socket
# rows have to be in the kernel's own byte order: ss reads 0100007F as 127.0.0.1.
import os
import socket
import stat
import sys

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def rows():
    with open("/proc/net/tcp") as f:
        return [line.split() for line in f.read().splitlines()[1:]]


def row_for(port, peer=None):
    """The rows whose local address is 127.0.0.1:@port, and whose peer's is @peer when asked."""
    mine = "0100007F:%04X" % port
    found = [r for r in rows() if len(r) > 9 and r[1] == mine]
    if peer is not None:
        theirs = "0100007F:%04X" % peer
        found = [r for r in found if r[2] == theirs]
    return found


def socket_inode(fd):
    link = os.readlink("/proc/self/fd/%d" % fd)
    return link[len("socket:["):-1] if link.startswith("socket:[") else ""


info = os.stat("/proc/net/dev")
ok(stat.S_ISREG(info.st_mode) and (info.st_mode & 0o222) == 0,
   "/proc/net/dev is a read-only regular file (mode %o)" % (info.st_mode & 0o777))
ok(os.access("/proc/net/dev", os.R_OK), "/proc/net/dev is readable to access()")
with open("/proc/net/dev") as f:
    dev = f.read()
ok(any(line.split(":")[0].strip() == "lo" for line in dev.splitlines()), "/proc/net/dev lists lo")

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.bind(("127.0.0.1", 0))
listener.listen(1)
port = listener.getsockname()[1]
row = row_for(port)
ok(row and row[0][3] == "0A", "/proc/net/tcp's row for a listener on 127.0.0.1:%d: %s"
   % (port, " ".join(row[0][:4]) if row else "none"))

# A connection is two sockets, and the kernel's table lists both: the one that called connect() (with
# its peer's endpoint) and the one accept() returned. Most programs connect asynchronously and get
# EINPROGRESS, Chrome, Firefox and Steam's webhelper among them, so a table that only takes finished
# connects leaves their connections out - and with them the socket lsof -i is asked to name.
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.setblocking(False)
try:
    client.connect(("127.0.0.1", port))  # EINPROGRESS: the connection finishes while we go on
except BlockingIOError:
    pass
peer = client.getsockname()[1]
conn, _ = listener.accept()
row = row_for(peer, port)
ok(row and row[0][3] == "01", "a non-blocking connect() is a row: 127.0.0.1:%d -> :%d %s"
   % (peer, port, " ".join(row[0][:4]) if row else "none"))
row = row_for(port, peer)
ok(row and row[0][3] == "01", "the accepted socket is the row of the other end: %s"
   % (" ".join(row[0][:4]) if row else "none"))

# The inode is how a reader ties a row to a process: lsof reads the table, then looks for
# socket:[inode] in /proc/<pid>/fd. A row whose inode is not the socket's names nobody.
inode = socket_inode(conn.fileno())
ok(inode and any(len(r) > 9 and r[9] == inode for r in rows()),
   "the accepted socket's row carries its inode (%s), so a reader can name its process" % (inode or "none"))
inode = socket_inode(client.fileno())
ok(inode and any(len(r) > 9 and r[9] == inode for r in rows()),
   "the connecting socket's row carries its inode (%s)" % (inode or "none"))

conn.close()
client.close()
listener.close()
sys.exit(1 if fails else 0)
