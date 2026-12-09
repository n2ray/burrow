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
with open("/proc/net/tcp") as f:
    rows = [line.split() for line in f.read().splitlines()[1:]]
row = [r for r in rows if len(r) > 3 and r[1] == "0100007F:%04X" % port]
ok(row and row[0][3] == "0A", "/proc/net/tcp's row for a listener on 127.0.0.1:%d: %s"
   % (port, " ".join(row[0][:4]) if row else "none"))
listener.close()
sys.exit(1 if fails else 0)
