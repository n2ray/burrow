# Paths: guest symlinks, "..", dirfds, the /proc links, hard links.
import errno
import os
import shutil
import stat
import sys
import tempfile
import threading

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


d = os.path.realpath(tempfile.mkdtemp(prefix="burrow-paths."))
f = d + "/f"
with open(f, "w") as out:
    out.write("data")

# Symlinks are guest paths
os.symlink(f, d + "/abs")
os.symlink("f", d + "/rel")
os.symlink("/etc/os-release", d + "/etc")
ok(open(d + "/abs").read() == "data", "absolute symlink")
ok(open(d + "/rel").read() == "data", "relative symlink")
ok(os.readlink(d + "/abs") == f, "readlink gives the guest path")
ok(open(d + "/etc").read().startswith(open("/etc/os-release").read()[:20]), "symlink to a rootfs file")
ok(os.path.realpath(d + "/abs") == f, "realpath")
ok(os.path.islink(d + "/abs") and os.stat(d + "/abs").st_ino == os.stat(f).st_ino, "lstat and stat")
ok(error_of(lambda: os.open(d + "/abs", os.O_RDONLY | os.O_NOFOLLOW)) == errno.ELOOP, "O_NOFOLLOW: ELOOP")
os.symlink(d + "/loop2", d + "/loop1")
os.symlink(d + "/loop1", d + "/loop2")
ok(error_of(lambda: os.stat(d + "/loop1")) == errno.ELOOP, "symlink loop: ELOOP")
ok(error_of(lambda: os.stat(d + "/missing")) == errno.ENOENT, "missing: ENOENT")
ok(error_of(lambda: os.stat(f + "/x")) == errno.ENOTDIR, "file as a directory: ENOTDIR")

# Empty and "." components, trailing slashes
ok(open(d + "//./f").read() == "data" and open("//" + d[1:] + "/./abs").read() == "data", "// and /./")
ok(os.path.isdir(d + "/") and os.path.isdir(d + "/.") and os.path.isdir(d + "//"), "a directory with a trailing slash")
ok(error_of(lambda: os.stat(f + "/")) == errno.ENOTDIR, "a file with a trailing slash: ENOTDIR")
ok(error_of(lambda: os.stat(d + "/abs/")) == errno.ENOTDIR, "a symlink to a file with a trailing slash: ENOTDIR")
os.mkdir(d + "/made/")
ok(os.path.isdir(d + "/made"), "mkdir with a trailing slash")
os.rmdir(d + "/made//")
ok(stat.S_ISCHR(os.stat("//dev//null").st_mode) and stat.S_ISCHR(os.stat("/dev/./null").st_mode), "// before a binding")
ok(os.readlink("/proc//self/./exe") == os.path.realpath(sys.executable), "// in /proc")
ok(os.stat("/lib/").st_ino == os.stat("/usr/lib").st_ino, "/lib/ (a symlink with a slash)")
ok(error_of(lambda: open(d + "/etc/")) == errno.ENOTDIR, "open of a symlink to a file, slash: ENOTDIR")

# The root stays the root
ok(os.stat("/..").st_ino == os.stat("/").st_ino, "/.. is /")
ok("etc" in os.listdir("/../../.."), "/../../.. lists the rootfs")
ok(os.path.realpath(d + "/../../../../..") == "/", "realpath above the root")

# Directory fds and the working directory
fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
ok(os.read(os.open("f", os.O_RDONLY, dir_fd=fd), 4) == b"data", "openat on a dirfd")
ok(os.readlink("abs", dir_fd=fd) == f, "readlinkat on a dirfd")
os.mkdir(d + "/sub")
os.symlink(d + "/sub", d + "/sublink")
os.symlink("../f", d + "/sub/up")
child = os.open("sub", os.O_DIRECTORY | os.O_RDONLY, dir_fd=fd)
alias = os.dup(fd)
ok(os.stat("./f", dir_fd=alias).st_ino == os.stat(f).st_ino, "dirfd: initial directory")
os.dup2(child, alias)
os.close(child)
ok(error_of(lambda: os.stat("f", dir_fd=alias)) == errno.ENOENT and
   os.stat("up", dir_fd=alias).st_ino == os.stat(f).st_ino, "dirfd: reuse resolves the new directory")
os.rename(d + "/sub", d + "/moved")
os.mkdir(d + "/sub")
ok(os.stat("./up", dir_fd=alias).st_ino == os.stat(f).st_ino and
   os.readlink("/proc/self/fd/%d" % alias) == d + "/moved", "dirfd: rename and replace its old path")
os.close(alias)
os.rmdir(d + "/sub")
os.rename(d + "/moved", d + "/sub")
os.symlink(d + "/sub/up", d + "/chain")
ok(open(d + "/sub/up").read() == "data" and open(d + "/chain").read() == "data", "a relative symlink with .., a chain")
ok(open(d + "/sublink/../f").read() == "data", ".. after a symlink to a directory")
libc = "/lib/aarch64-linux-gnu/libc.so.6"
ok(os.path.realpath(libc) == "/usr" + libc and os.stat(libc).st_ino == os.stat("/usr" + libc).st_ino, "/lib -> usr/lib")
# Symlinks that cross into a binding, and a symlink a file is created through.
os.symlink("/dev/null", d + "/null")
os.symlink(os.path.relpath("/proc/self/status", d + "/sub"), d + "/sub/status")
ok(stat.S_ISCHR(os.stat(d + "/null").st_mode), "a symlink into a binding (/dev)")
ok(open(d + "/sub/status").read().startswith("Name:"), "a relative symlink into a binding (/proc)")
os.symlink("made", d + "/dangling")
with open(d + "/dangling", "w") as out:
    out.write("through")
ok(open(d + "/made").read() == "through", "a file created through a dangling symlink")
ok(stat.S_ISLNK(os.lstat(d + "/sublink/up").st_mode), "lstat of a symlink below a symlink")
os.chdir(d + "/sublink")
ok(os.getcwd() == d + "/sub", "getcwd after chdir through a symlink")
ok(os.readlink("/proc/self/cwd") == d + "/sub", "/proc/self/cwd")
ok(open("../f").read() == "data", "relative path from the cwd")
os.chdir(d)

# Resolving through symlinks: the walk's shortcuts (a symlink-free directory, a relative target's "..")
os.makedirs(d + "/deep/a/b")
os.symlink("../../../f", d + "/deep/a/b/up2")  # three .., out of directories with no symlink
os.symlink("../b/../../a/b/up2", d + "/deep/a/b/mix")  # .. after a name: not stripped
os.symlink("../..", d + "/deep/a/b/top")  # only ..s: a directory
os.symlink("../../../../../../../etc/os-release", d + "/deep/a/b/over")  # past the root
os.symlink(d + "/deep/a/b", d + "/deepl")
ok(open(d + "/deepl/up2").read() == "data" and open(d + "/deep/a/b/mix").read() == "data", "relative symlink: ..s")
ok(os.stat(d + "/deepl/top").st_ino == os.stat(d + "/deep").st_ino, "symlink to ../..: the directory")
ok(os.stat(d + "/deepl/top/").st_ino == os.stat(d + "/deep").st_ino, "symlink to ../.. with a slash")
ok(os.stat(d + "/deepl/over").st_ino == os.stat("/etc/os-release").st_ino, "relative symlink above the root")
ok(error_of(lambda: os.stat(d + "/deepl/up2/")) == errno.ENOTDIR, "symlink to a file, ../ , slash: ENOTDIR")
ok(error_of(lambda: os.stat(d + "/deepl/missing/x")) == errno.ENOENT, "missing directory behind a symlink: ENOENT")
ok(error_of(lambda: os.stat(d + "/deepl/up2/x")) == errno.ENOTDIR, "file behind a symlink as a directory: ENOTDIR")
ok(error_of(lambda: os.stat(d + "/deepl/up2/..")) == errno.ENOTDIR, "file behind a symlink, then ..: ENOTDIR")
os.symlink("../../../new", d + "/deep/a/b/dangling")
with open(d + "/deepl/dangling", "w") as out:
    out.write("made")
ok(open(d + "/new").read() == "made", "creating through a dangling relative symlink")
os.symlink("chain2", d + "/chain1")
os.symlink("chain3", d + "/chain2")
os.symlink("f", d + "/chain3")
ok(open(d + "/chain1").read() == "data", "a chain of relative symlinks")
os.symlink("self", d + "/self")
ok(error_of(lambda: os.stat(d + "/self")) == errno.ELOOP, "symlink to itself: ELOOP")
ok(error_of(lambda: os.stat(d + "/deepl/self")) == errno.ENOENT, "same name, another directory: ENOENT")
os.chdir(d)

# /proc links
ok(os.readlink("/proc/self/exe") == os.path.realpath(sys.executable), "/proc/self/exe is a guest path")
ok(os.readlink("/proc/self/fd/%d" % fd) == d, "/proc/self/fd/N is a guest path")
dirfd = os.open("/tmp", os.O_PATH | os.O_DIRECTORY)
probe = "/tmp/burrow-fdprobe.%d" % os.getpid()
with open(probe, "w") as out:
    out.write("fd")
# The name after the descriptor's own: /tmp, or the directory it is bound to (a phone's binding).
ok(os.path.exists("/proc/self/fd/%d/%s" % (dirfd, os.path.basename(probe))) and
   open("/proc/self/fd/%d/%s" % (dirfd, os.path.basename(probe))).read() == "fd",
   "a directory is seen through /proc/self/fd/N/")
os.unlink(probe)
os.close(dirfd)
ok(os.path.realpath(sys.executable) in open("/proc/self/maps").read(), "/proc/self/maps has guest paths")

# Changes
os.rename(f, d + "/g")
ok(not os.path.exists(f) and open(d + "/g").read() == "data", "rename")
with open(f, "w") as out:
    out.write("new")
os.replace(f, d + "/g")
ok(open(d + "/g").read() == "new", "rename over a file")
os.chmod(d + "/g", 0o640)
ok(os.stat(d + "/g").st_mode & 0o777 == 0o640, "chmod")
os.utime(d + "/g", (1000000000, 1000000000))
ok(os.stat(d + "/g").st_mtime == 1000000000, "utimensat")
os.truncate(d + "/g", 1)
ok(os.stat(d + "/g").st_size == 1, "truncate")
ok(os.statvfs(d).f_bsize > 0, "statfs")

# Hard links (link2symlink)
os.link(d + "/g", d + "/h")
ok(os.stat(d + "/h").st_nlink == 2 and os.stat(d + "/g").st_nlink == 2, "link: two links")
ok(open(d + "/h").read() == "n", "link: same content")
fd = os.open(d + "/h", os.O_RDONLY | os.O_NOFOLLOW)
ok(os.read(fd, 8) == b"n", "link: opened with O_NOFOLLOW")
os.close(fd)
fd = os.open(d + "/h", os.O_PATH | os.O_NOFOLLOW)
ok(stat.S_ISREG(os.fstat(fd).st_mode), "link: a file to O_PATH | O_NOFOLLOW")
os.close(fd)
ok(error_of(lambda: os.readlink(d + "/h")) == errno.EINVAL, "link: readlink says no symlink")
types = {e.name: (e.is_symlink(), e.is_file(follow_symlinks=False)) for e in os.scandir(d)}
ok(types["h"] == (False, True) and types["abs"] == (True, False), "link: a file to readdir, symlinks stay symlinks")
fd = os.open(d + "/h", os.O_RDONLY)
ok(os.path.basename(os.readlink("/proc/self/fd/%d" % fd)) != "", "link: its descriptor's /proc link reads")
os.close(fd)
ok(sorted(n for n in os.listdir(d) if not n.startswith(".l2s.")) == sorted(["abs", "chain", "chain1", "chain2", "chain3", "dangling", "deep", "deepl", "etc", "g", "h", "loop1", "loop2", "made", "new", "null", "rel", "self", "sub", "sublink"]), "listing")
os.unlink(d + "/g")
ok(open(d + "/h").read() == "n" and os.stat(d + "/h").st_nlink == 1, "unlink one link: the other stays")
os.link(d + "/h", d + "/i")
ok(open(d + "/i").read() == "n" and os.stat(d + "/h").st_nlink == 2, "a link of the remaining link")
# Outside the rootfs (the tests' directory is a binding), a chain made there stays beside the file, not in the rootfs's
# store. Where the kernel makes real hard links (no android-sim: plain Linux), there is no chain at all.


def store():
    try:
        return sorted(os.listdir("/.l2s"))  # the chains the rootfs keeps: there only where links are faked (a phone)
    except OSError:
        return []


def chain_place(b):
    """The directory the chains of faked links made in @b are kept in: @b itself where the tests
    directory is bound by the host (a chain beside its file), the store of the tree @b is in — a
    hidden .l2s at its root, here the walked home (README, link2symlink: "New chains keep their
    intermediate and file in a store, /.l2s of the tree the file is in") — or /.l2s, the rootfs's
    own, which a link made in a binding must not touch (the store() checks below say so). None when
    nothing anywhere keeps it: then the link was not faked, or was lost."""
    p = b
    while True:
        try:
            if any(n.startswith(".l2s.") for n in os.listdir(p)):
                return p
        except OSError:
            return None
        # The store is hidden from the listing of its tree's root (l2s.c), so it is opened, not listed
        # in its parent.
        try:
            if any(n.startswith(".l2s.") for n in os.listdir(p.rstrip("/") + "/.l2s")):
                return p.rstrip("/") + "/.l2s"
        except OSError:
            pass
        if p == "/":
            return None
        p = os.path.dirname(p)


p = tempfile.mkdtemp()  # in the rootfs: a faked link keeps its chain in the store, a real one nowhere
open(p + "/f", "w").close()
before = store()
os.link(p + "/f", p + "/g")
faked = store() != before
shutil.rmtree(p)
# The rootfs's store, before the link below. A chain made there is named after the file's inode
# (l2s.c, format_unsigned(ino, st->ino)), and a live phone runs other programs while this test does:
# what counts is a chain of *this* file's, not a change in the store's listing.
rootfs_before = set(store())
b = tempfile.mkdtemp(dir=os.path.dirname(os.path.abspath(__file__)))
open(b + "/o", "w").write("bound")
o_ino = os.stat(b + "/o").st_ino
os.link(b + "/o", b + "/p")


def rootfs_gained():
    return sorted(n for n in set(store()) - rootfs_before if str(o_ino) in n)


ok(open(b + "/p").read() == "bound" and os.stat(b + "/o").st_nlink == 2, "link in a binding")
ok((chain_place(b) is not None and not rootfs_gained()) if faked else sorted(os.listdir(b)) == ["o", "p"],
   "link in a binding: its chain kept, and not in the rootfs's store")
os.unlink(b + "/o")
ok(open(b + "/p").read() == "bound" and os.stat(b + "/p").st_nlink == 1, "link in a binding: unlink one")
ok(os.listdir(b) == ["p"], "link in a binding: one link left, a plain file again")
os.link(b + "/p", b + "/q")
os.rename(b + "/q", b + "/r")
os.link(b + "/p", b + "/s")
os.unlink(b + "/p")
ok(os.stat(b + "/r").st_nlink == 2 and (chain_place(b) is not None if faked else sorted(os.listdir(b)) == ["r", "s"]) and
   not rootfs_gained(), "link in a binding: two left, still a chain")
os.unlink(b + "/s")
ok(sorted(os.listdir(b)) == ["r"] and open(b + "/r").read() == "bound", "link in a binding: renamed, then one left")
# Linked into another directory, which then drops it (a local clone, then its gc): the original is a file again.
os.mkdir(b + "/clone")
os.link(b + "/r", b + "/clone/r")
os.unlink(b + "/clone/r")
ok(sorted(os.listdir(b)) == ["clone", "r"] and open(b + "/r").read() == "bound", "link in a binding: the other directory's dropped")
shutil.rmtree(b)
# Linked as a copy of the directory with hard links does (none where the kernel makes real ones); the file first:
# it gets renamed.
internals = sorted((n for n in os.listdir(d) if n.startswith(".l2s.")), reverse=True)
for n in internals:
    os.link(d + "/" + n, d + "/copy" + n)
ok(stat.S_ISREG(os.lstat(d + "/h").st_mode) and open(d + "/h").read() == "n" and
   os.stat(d + "/h").st_nlink == 2 + len(internals), "links of a chain's intermediate and file join the chain")
# A copy with hard links made while walking the source, as pressure-vessel's: linking adds or renames nothing there.
os.mkdir(d + "/src")
os.mkdir(d + "/dst")
for i in range(50):
    with open(d + "/src/%d" % i, "w") as out:
        out.write(str(i))
missing = []
for e in os.scandir(d + "/src"):
    try:
        os.stat(e.path, follow_symlinks=False)
        os.link(e.path, d + "/dst/" + e.name)
    except OSError:
        missing.append(e.name)
ok(not missing and sorted(os.listdir(d + "/src")) == sorted(os.listdir(d + "/dst")) == sorted(map(str, range(50))) and
   open(d + "/dst/7").read() == "7" and os.stat(d + "/src/7").st_nlink == 2, "links made while walking the source")
os.link(d + "/dst/7", d + "/dst/again")
ok(sorted(os.listdir(d + "/src")) == sorted(map(str, range(50))) and os.stat(d + "/src/7").st_nlink == 3,
   "a third link leaves the other directories alone")
shutil.rmtree(d + "/src")
ok(open(d + "/dst/7").read() == "7" and os.stat(d + "/dst/7").st_nlink == 2, "removing a directory of links")
ok(".l2s" not in os.listdir("/"), "the store is not listed")
# A hard link of a relative symlink is a second symlink: neither may resolve from the store.
os.mkdir(d + "/sl")
os.mkdir(d + "/sl/sub")
open(d + "/sl/sub/t", "w").write("tgt")
os.symlink("sub/t", d + "/sl/rl")
os.link(d + "/sl/rl", d + "/sl/rl2", follow_symlinks=False)  # ln -P: Python 3.14 follows by default
ok(open(d + "/sl/rl").read() == "tgt" and open(d + "/sl/rl2").read() == "tgt", "link of a relative symlink: both resolve")
ok(os.readlink(d + "/sl/rl2") == "sub/t", "link of a relative symlink: same target")
os.system("cp -al %s/sl %s/sl-copy" % (d, d))
ok(open(d + "/sl-copy/rl").read() == "tgt" and open(d + "/sl-copy/rl2").read() == "tgt", "cp -al keeps a relative symlink working")

# Many threads trapping at once
errors = []


def worker():
    try:
        for _ in range(500):
            os.stat(d + "/rel", follow_symlinks=False)
            os.readlink(d + "/rel")
            os.path.exists(d + "/h")
    except OSError as e:
        errors.append(e)


threads = [threading.Thread(target=worker) for _ in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
ok(not errors, "8 threads x 1500 path calls")

# A symlink to a directory opened as a directory (where the kernel has no openat2, O_NOFOLLOW said ENOTDIR of it)
l = tempfile.mkdtemp()
os.mkdir(l + "/real")
open(l + "/real/f", "w").close()
os.symlink("real", l + "/rel")
os.symlink(l + "/real", l + "/abs")
ok(os.listdir(l + "/rel") == ["f"], "a relative symlink to a directory lists as one")
ok(os.listdir(l + "/abs") == ["f"], "an absolute symlink to a directory lists as one")
ok(len(os.listdir("/bin")) > 0, "/bin lists")

# openat2(RESOLVE_BENEATH), checked on the guest's tree (GNU tar 1.35 opens every directory it extracts into so)
import ctypes
import subprocess

libc = ctypes.CDLL(None, use_errno=True)


class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


def openat2(dirfd, p, flags, resolve, mode=0):
    how = OpenHow(flags, mode, resolve)
    r = libc.syscall(437, dirfd, p.encode(), ctypes.byref(how), ctypes.sizeof(how))
    if r < 0:
        return -ctypes.get_errno()
    os.close(r)
    return 0


BENEATH, NO_SYMLINKS = 0x08, 0x04
e = tempfile.mkdtemp()
os.makedirs(e + "/sub/deep")
os.symlink("sub", e + "/rel")
os.symlink("/etc", e + "/abs")
os.symlink("../..", e + "/sub/esc")
os.symlink("../../sub", e + "/sub/deep/back")
fd = os.open(e, os.O_PATH | os.O_DIRECTORY)
DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
ok(openat2(fd, "sub/", DIR, BENEATH) == 0, "openat2 BENEATH: a directory below")
ok(openat2(fd, "sub/deep/../deep/", DIR, BENEATH) == 0, "openat2 BENEATH: .. that stays below")
ok(openat2(fd, "../", DIR, BENEATH) == -errno.EXDEV, "openat2 BENEATH: .. above it, EXDEV")
ok(openat2(fd, "/etc", os.O_PATH, BENEATH) == -errno.EXDEV, "openat2 BENEATH: an absolute path, EXDEV")
ok(openat2(fd, "abs/", DIR, BENEATH) == -errno.EXDEV, "openat2 BENEATH: an absolute symlink, EXDEV")
ok(openat2(fd, "rel/deep/", DIR, BENEATH) == 0, "openat2 BENEATH: a relative symlink below")
ok(openat2(fd, "sub/deep/back/deep/", DIR, BENEATH) == 0, "openat2 BENEATH: a symlink with .., still below")
ok(openat2(fd, "sub/esc/", DIR, BENEATH) == -errno.EXDEV, "openat2 BENEATH: a symlink out of it, EXDEV")
ok(openat2(fd, "rel/", DIR, BENEATH | NO_SYMLINKS) == -errno.ELOOP, "openat2 BENEATH | NO_SYMLINKS: ELOOP")
ok(openat2(fd, "abs", os.O_PATH | os.O_NOFOLLOW, BENEATH) == 0, "openat2 BENEATH: the symlink itself, not followed")
ok(openat2(fd, "sub/new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, BENEATH, 0o644) == 0 and os.path.isfile(e + "/sub/new"), "openat2 BENEATH: O_CREAT")
ok(openat2(fd, "sub/", DIR, 0) == 0, "openat2 with no resolve: a directory (GNU tar archiving sub/file)")
ok(openat2(fd, "missing/", DIR, 0) == -errno.ENOENT, "openat2 with no resolve: ENOENT, not ENOSYS")
os.close(fd)
if shutil.which("tar"):
    open(e + "/sub/deep/file", "w").close()
    r = subprocess.run(["tar", "cf", os.devnull, "-C", e, "sub/deep/file"], capture_output=True, text=True)
    ok(r.returncode == 0, "tar archives a file by a path with directories" + (": " + r.stderr.strip() if r.returncode else ""))
    subprocess.run(["tar", "cf", e + "/x.tar", "-C", e, "sub"], check=True)
    os.makedirs(e + "/out")
    r = subprocess.run(["tar", "xf", e + "/x.tar", "-C", e + "/out"], capture_output=True, text=True)
    ok(r.returncode == 0 and os.path.isfile(e + "/out/sub/new") and os.path.islink(e + "/out/sub/esc"), "tar extracts (openat2 BENEATH)")
shutil.rmtree(e)

# Root writes into a read-only directory, as the kernel lets real root (dpkg unpacking into a 0555 directory)
if os.getuid() == 0:
    ro = tempfile.mkdtemp()
    os.chmod(ro, 0o555)
    open(ro + "/new", "w").write("x")
    ok(open(ro + "/new").read() == "x", "root: a new file in a read-only directory")
    os.mkdir(ro + "/sub")
    os.mknod(ro + "/fifo", stat.S_IFIFO | 0o644)
    os.symlink("new", ro + "/link")
    ok(os.path.isdir(ro + "/sub") and stat.S_ISFIFO(os.lstat(ro + "/fifo").st_mode) and os.readlink(ro + "/link") == "new",
       "root: mkdir, mknod, symlink there")
    os.link(ro + "/new", ro + "/hard")
    ok(open(ro + "/hard").read() == "x" and os.stat(ro + "/new").st_nlink == 2, "root: a hard link there (dpkg's backup link)")
    os.unlink(ro + "/hard")
    ok(os.stat(ro + "/new").st_nlink == 1, "root: the hard link removed")
    outside = tempfile.mkdtemp()
    open(outside + "/in", "w").write("y")
    os.rename(outside + "/in", ro + "/in")
    os.rename(ro + "/new", ro + "/renamed")
    os.rename(ro + "/renamed", outside + "/out")
    ok(open(ro + "/in").read() == "y" and open(outside + "/out").read() == "x", "root: renames into, within and out of it")
    for n in ("in", "link", "fifo"):
        os.unlink(ro + "/" + n)
    os.rmdir(ro + "/sub")
    ok(os.listdir(ro) == [] and stat.S_IMODE(os.stat(ro).st_mode) == 0o555, "root: removals, and the directory still 0555")
    os.chmod(ro, 0o755)
    shutil.rmtree(ro)
    shutil.rmtree(outside)

shutil.rmtree(d)
ok(not os.path.exists(d), "rmtree")
sys.exit(1 if fails else 0)
