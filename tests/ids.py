# Ids: the guest runs as root and can become another user.
import ctypes
import errno
import fcntl
import os
import re
import shutil
import subprocess
import sys
import tempfile

from lib import harness

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def error_of(f):
    try:
        f()
    except OSError as e:
        return e.errno
    return 0


harness.expire(30)  # the test takes 0.1 s
libc = ctypes.CDLL(None, use_errno=True)
d = tempfile.mkdtemp(prefix="burrow-ids.")
os.chmod(d, 0o777)
ok(os.getuid() == 0 and os.geteuid() == 0 and os.getgid() == 0, "root")
with open(d + "/root-file", "w"):
    pass
ok(os.stat(d + "/root-file").st_uid == 0, "a new file is root's")
ok("Uid:\t0\t0\t0\t0\n" in open("/proc/%d/status" % os.getpid()).read(), "/proc/<pid>/status has root's uid")
fd = os.open("/proc/%d/status" % os.getpid(), os.O_RDONLY)
ok(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY, "/proc/<pid>/status opens read-only (Electron)")
os.close(fd)
ok(open("/proc/sys/kernel/overflowuid").read() == open("/proc/sys/kernel/overflowgid").read() == "65534\n",
   "overflowuid and overflowgid (bwrap)")
ok(error_of(lambda: os.chown(d + "/root-file", 1000, 1000)) == 0, "chown")
ok(libc.prctl(8, 1, 0, 0, 0) == 0, "prctl(PR_SET_KEEPCAPS)")

# A query with -1 must not become an id change or drop the file-system capabilities.
pid = harness.fork()
if pid == 0:
    before = open("/proc/self/status").read().split("CapEff:")[1].splitlines()[0]
    queries = [libc.setfsuid(-1), libc.setfsgid(-1), libc.setfsuid(-1), libc.setfsgid(-1)]
    after = open("/proc/self/status").read().split("CapEff:")[1].splitlines()[0]
    os._exit(0 if queries == [0] * 4 and before == after else 1)
ok(os.waitpid(pid, 0)[1] == 0, "setfsuid(-1) and setfsgid(-1) leave ids and capabilities alone")

pid = harness.fork()
if pid == 0:
    bad = (ctypes.c_uint32 * 2)(32, 0xffffffff)
    os.setgroups([24])
    for call in (lambda: libc.setgroups(2, bad), lambda: libc.setgid(-1), lambda: libc.setuid(-1)):
        if call() != -1 or ctypes.get_errno() != errno.EINVAL:
            os._exit(1)
    os._exit(0 if os.getgroups() == [24] and os.getuid() == os.getgid() == 0 else 1)
ok(os.waitpid(pid, 0)[1] == 0, "setuid, setgid and setgroups reject -1 without changing ids")

locked = d + "/mode-000"
with open(locked, "w") as f:
    f.write("data")
os.chmod(locked, 0)
ok(os.access(locked, os.R_OK | os.W_OK) and not os.access(locked, os.X_OK),
   "root's access() permits reading and writing a mode 000 file, not execution")
with open(locked, "r+") as f:
    ok(f.read() == "data" and os.stat(locked).st_mode & 0o777 == 0, "open() agrees and restores the mode")

r, w = os.pipe()
ack, release = os.pipe()
pid = harness.fork()
if pid == 0:
    # The ends this process does not use: the read end of the pipe its checks go to.
    os.close(r)
    os.close(release)
    out = []

    def check(cond, what):
        out.append(("ok   " if cond else "FAIL ") + what)

    os.setgroups([1000, 24])
    os.setresgid(1000, 1000, 1000)
    os.setresuid(1000, 1000, 1000)
    check(os.getresuid() == (1000, 1000, 1000), "setresuid")
    check(os.getresgid() == (1000, 1000, 1000), "setresgid")
    check(os.getgroups() == [24, 1000], "setgroups sorts the supplementary groups")
    with open(d + "/user-file", "w"):
        pass
    check(os.stat(d + "/user-file").st_uid == 1000, "a new file is the user's")
    status = open("/proc/self/status").read()
    check("Uid:\t1000\t1000\t1000\t1000\n" in status, "/proc/self/status has the user's uid")
    check("Gid:\t1000\t1000\t1000\t1000\n" in status, "/proc/self/status has the user's gid")
    check("Groups:\t24 1000 \n" in status, "/proc/self/status agrees with getgroups")
    check("Groups:\t24 1000 \n" in open("/proc/thread-self/status").read(), "thread-self agrees")
    check(error_of(lambda: os.setuid(0)) == errno.EPERM, "back to root: EPERM")
    check(error_of(lambda: os.chroot("/")) == errno.EPERM, "chroot as a user: EPERM")
    os.write(w, b".")
    os.read(ack, 1)  # keep the child alive until the parent reads its credentials
    os.write(w, "\n".join(out).encode())
    os._exit(0)
os.close(w)
os.close(ack)
if os.read(r, 1):
    status = open("/proc/%d/status" % pid).read()
    ok("Uid:\t1000\t1000\t1000\t1000\n" in status and "Gid:\t1000\t1000\t1000\t1000\n" in status
       and "Groups:\t24 1000 \n" in status and "CapEff:\t0000000000000000\n" in status,
       "the parent sees the child's ids, supplementary groups and effective capabilities")
os.close(release)
child = b""
while True:
    b = os.read(r, 4096)
    if not b:
        break
    child += b
for line in child.decode().splitlines():
    ok(line.startswith("ok"), "child: " + line[5:])
# A child that died before its checks wrote them leaves no FAIL line of its own: its status says so.
ok(os.waitpid(pid, 0)[1] == 0, "the child ran its checks")

# The saved set-uid: a set-uid program is allowed back to its owner
pid = harness.fork()
if pid == 0:
    os.setresuid(1000, 1000, 0)
    if error_of(lambda: os.setreuid(0, -1)) != errno.EPERM:
        os._exit(1)
    os.setuid(0)
    os._exit(0 if os.getresuid() == (1000, 0, 0) else 1)
ok(os.waitpid(pid, 0)[1] == 0, "a saved 0 can become effective but setreuid cannot make it real")

# A set-uid file the session owns is root's: the sandbox helper of an embedded
# browser checks its own file that way (r50-wechat), and running the file takes
# root's ids. Every file of a lab rootfs is really the session's (chown is faked),
# so the "another uid" case cannot be made here; the rule it shares with every
# file the session does not own is that nothing changes.
id_program = shutil.which("id")
suid = d + "/setuid-id"
plain = d + "/plain-id"


def mode_of(path):
    return os.stat(path).st_mode & 0o7777


def euid_of(argv):
    out = subprocess.run(argv, capture_output=True, text=True).stdout
    m = re.search(r"euid=(\d+)", out) or re.search(r"uid=(\d+)", out)
    return int(m.group(1)) if m else None


def as_user(uid, checks):
    """@checks run in a child that dropped to @uid; the parent prints its lines."""
    r, w = os.pipe()
    pid = harness.fork()
    if pid == 0:
        os.close(r)
        out = []

        def check(cond, what):
            out.append(("ok   " if cond else "FAIL ") + what)

        os.setgroups([])
        os.setresgid(uid, uid, uid)
        os.setresuid(uid, uid, uid)
        checks(check)
        os.write(w, "\n".join(out).encode())
        os._exit(0)
    os.close(w)
    child = b""
    while True:
        b = os.read(r, 4096)
        if not b:
            break
        child += b
    os.close(r)
    for line in child.decode().splitlines():
        ok(line.startswith("ok"), "uid %d: %s" % (uid, line[5:]))
    ok(os.waitpid(pid, 0)[1] == 0, "uid %d ran its checks" % uid)


shutil.copy(id_program, suid)
os.chmod(suid, 0o4755)
shutil.copy(id_program, plain)
os.chmod(plain, 0o755)
ok((os.stat(suid).st_uid, oct(mode_of(suid))) == (0, "0o4755"), "a set-uid file of the session's is root's, mode 4755")
ok(euid_of([suid]) == 0, "root runs it as root")


def app_checks(check):
    check(os.stat(suid).st_uid == 0 and mode_of(suid) == 0o4755, "the app's set-uid file shows as root's, mode 4755")
    check(os.stat(plain).st_uid == 1000 and mode_of(plain) == 0o755, "a file without the bit is not root's")
    check(os.access(suid, os.X_OK), "the app's set-uid file is its to execute")
    check(euid_of([suid]) == 0, "running it takes root's ids")
    check(euid_of([plain]) == 1000, "running a plain file takes nothing")
    check("Groups:\t\n" in open("/proc/self/status").read(), "clearing supplementary groups clears status")
    if shutil.which("git"):
        repo = d + "/repo"
        subprocess.run(["git", "init", "-q", repo], check=True)
        git = subprocess.run(["git", "-C", repo, "status", "--porcelain"], capture_output=True)
        check(git.returncode == 0, "git accepts a new repository's ownership after the uid drop")


as_user(1000, app_checks)

# uname()'s nodename is the guest's /etc/hostname, read at launch as a boot sets it (Android's is "localhost").
try:
    name = open("/etc/hostname").read().split()[0][:64]
except (OSError, IndexError):
    name = None
ok(name is None or os.uname().nodename == name, "uname()'s nodename is /etc/hostname's")
host = open("/proc/sys/kernel/hostname").read().strip()
ok(name is None or host == name, "/proc/sys/kernel/hostname agrees: " + host)

shutil.rmtree(d)
sys.exit(1 if fails else 0)
