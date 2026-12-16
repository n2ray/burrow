# Hard links across directories, removed in any order: nothing is left, and no listing shows what they are kept in.
# Run once in a temporary directory of the rootfs and once in the home (a bound directory, where there is one).
import ctypes
import errno
import os
import shutil
import sys
import tempfile

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def failed_link(src, dst, expected):
    try:
        os.link(src, dst, follow_symlinks=False)
    except OSError as e:
        return e.errno == expected
    return False


def link_errors(d, where):
    src, dst, peer = d + "/src-file", d + "/taken", d + "/peer"
    os.symlink("missing", dst)
    with open(src, "w") as f:
        f.write("original")
        f.flush()
        # A failed emulation must not first move the file into a fresh chain.
        before = os.fstat(f.fileno())
        ok(failed_link(src, dst, errno.EEXIST) and os.readlink(dst) == "missing" and
           failed_link(src, d + "/absent/file", errno.ENOENT) and
           os.fstat(f.fileno()).st_ctime_ns == before.st_ctime_ns and os.stat(src).st_nlink == 1,
           where + ": a failed link leaves the original inode untouched")
    os.link(src, peer)
    before = os.stat(src)
    ok(failed_link(src, peer, errno.EEXIST) and os.stat(src).st_ctime_ns == before.st_ctime_ns and
       os.stat(peer).st_nlink == 2 and open(peer).read() == "original",
       where + ": a taken destination leaves an existing chain untouched")
    os.unlink(src)
    os.unlink(peer)
    # Even a symlink with an internal-looking name can be an ordinary dangling link.
    odd = d + "/.l2s.example.0002"
    os.rename(dst, odd)
    os.link(odd, peer, follow_symlinks=False)
    os.unlink(odd)
    ok(os.readlink(peer) == "missing", where + ": link -P keeps a dangling target verbatim")
    os.unlink(peer)


def denied_changes(d, where):
    # Permission can be refused after the destination checks succeeded.
    # The failed link or unlink must leave the original inode and names.
    locked, src = d + "/locked", d + "/source"
    peer, new = locked + "/peer", locked + "/new"
    os.mkdir(locked)
    with open(src, "w") as stream:
        stream.write("original")
    ino = os.stat(src).st_ino
    for count in (1, 2):
        if count == 2:
            os.link(src, peer)
        os.chmod(locked, 0o555)
        pid = os.fork()
        if not pid:
            if os.getuid() == 0:
                os.setuid(1000)
            if os.access(locked, os.W_OK):  # a host running the tests as real root
                os._exit(0)
            if not failed_link(src, new, errno.EACCES):
                os._exit(1)
            if count == 2:
                try:
                    os.unlink(peer)
                except OSError as e:
                    os._exit(0 if e.errno == errno.EACCES else 1)
                os._exit(1)
            os._exit(0)
        status = os.waitpid(pid, 0)[1]
        os.chmod(locked, 0o755)
        ok(status == 0 and not os.path.lexists(new) and os.stat(src).st_ino == ino and
           os.stat(src).st_nlink == count and open(src).read() == "original" and
           (count == 1 or os.path.samefile(src, peer)),
           where + ": a denied change preserves %d name(s)" % count)
    os.unlink(peer)
    os.unlink(src)
    os.rmdir(locked)


def descriptor_links(d, where):
    # Check all three descriptor interfaces. glibc's fstat can itself
    # use newfstatat; spell out both layouts for Burrow's arm64 guest.
    libc = ctypes.CDLL(None, use_errno=True)
    buf = ctypes.create_string_buffer(256)

    def counts(fd, n):
        return (os.fstat(fd).st_nlink == n and
                libc.fstatat(fd, b"", buf, 0x1000) == 0 and ctypes.c_uint32.from_buffer(buf, 20).value == n and
                libc.statx(fd, b"", 0x1000, 4, buf) == 0 and ctypes.c_uint32.from_buffer(buf, 16).value == n)

    src, dst, alias, third = (d + "/" + s for s in ("orig", "linked", "alias", "third"))
    with open(src, "w") as stream:
        fd = stream.fileno()
        assert counts(fd, 1)
        os.link(src, dst)
        os.symlink("linked", alias)
        other = os.open(dst, os.O_PATH | os.O_NOFOLLOW)
        try:
            ok(counts(fd, 2) and counts(other, 2) and os.stat(alias).st_nlink == 2 and
               os.lstat(alias).st_nlink == 1 and
               libc.statx(-100, os.fsencode(alias), 0, 4, buf) == 0 and
               ctypes.c_uint32.from_buffer(buf, 16).value == 2,
               where + ": descriptors and symlinks see the same link count as the file")
            entries = [e for e in os.scandir(d) if e.name in ("orig", "linked")]
            ok(len(entries) == 2 and all(e.inode() == os.fstat(fd).st_ino for e in entries),
               where + ": readdir and fstat agree on the inode")
            ok(libc.linkat(-100, os.fsencode(src), -100, os.fsencode(third), 1) == -1 and
               ctypes.get_errno() == errno.EINVAL and not os.path.lexists(third) and
               libc.unlinkat(-100, os.fsencode(dst), 1) == -1 and ctypes.get_errno() == errno.EINVAL and
               os.path.samefile(src, dst) and counts(fd, 2),
               where + ": invalid flags leave both names and the count intact")
            # The child can change a cached count without changing ctime.
            pid = os.fork()
            if not pid:
                try:
                    os.link(dst, third)
                except OSError:
                    os._exit(1)
                os._exit(0)
            assert os.waitpid(pid, 0)[1] == 0
            ok(counts(fd, 3) and counts(other, 3), where + ": another process added a name")
            # Neither a reused descriptor number nor a final symlink (including
            # procfs) may seed an ordinary-file count for the chain.
            plain = d + "/plain"
            new = os.open(plain, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            try:
                assert counts(new, 1)
                os.dup2(fd, new)
                os.unlink(plain)  # invalidate cached counts before procfs is consulted
                via = os.open("/proc/self/fd/%d" % new, os.O_RDONLY)
                try:
                    ok(counts(new, 3) and counts(via, 3) and counts(other, 3),
                       where + ": dup2 and reopening through procfs preserve link counts")
                finally:
                    os.close(via)
            finally:
                os.close(new)
            os.unlink(third)
            os.unlink(alias)
            os.unlink(dst)
            ok(counts(fd, 1) and counts(other, 1), where + ": the surviving inode is a plain file again")
            os.unlink(src)
            ok(counts(fd, 0), where + ": an open but unlinked file has no names")
        finally:
            os.close(other)


def tree(root, where):
    d = tempfile.mkdtemp(prefix="burrow-links.", dir=root)
    link_errors(d, where)
    denied_changes(d, where)
    descriptor_links(d, where)
    n = 300
    for sub in ("src", "b", "c"):
        os.mkdir(d + "/" + sub)
    for i in range(n):
        with open("%s/src/f%d" % (d, i), "w") as f:
            f.write("x%d" % i)
        os.link("%s/src/f%d" % (d, i), "%s/b/f%d" % (d, i))
        os.link("%s/src/f%d" % (d, i), "%s/c/f%d" % (d, i))
    ok(sorted(os.listdir(d + "/src")) == sorted("f%d" % i for i in range(n)), where + ": a listing shows the names alone")
    ok(all(os.stat("%s/b/f%d" % (d, i)).st_nlink == 3 for i in range(n)), where + ": three links each")
    for i in range(n):
        os.unlink("%s/c/f%d" % (d, i))
    ok(open(d + "/b/f7").read() == "x7" and os.stat(d + "/src/f7").st_nlink == 2, where + ": two left, the content there")
    # The first names go with their directory, the others stay: rm -r of a directory linked from elsewhere.
    shutil.rmtree(d + "/src")
    ok(not os.path.exists(d + "/src"), where + ": the directory of the first names is removed")
    ok(all(open("%s/b/f%d" % (d, i)).read() == "x%d" % i for i in range(n)), where + ": the other names still read")
    ok(os.stat(d + "/b/f7").st_nlink == 1, where + ": one link left")
    # Linked into place, the first name removed (git's objects), and a copy that goes again: plain files after.
    os.mkdir(d + "/objects")
    with open(d + "/tmp_obj", "w") as f:
        f.write("object")
    os.link(d + "/tmp_obj", d + "/objects/ab12")
    os.unlink(d + "/tmp_obj")
    ok(not os.path.islink(d + "/objects/ab12") and open(d + "/objects/ab12").read() == "object" and
       os.stat(d + "/objects/ab12").st_nlink == 1, where + ": linked into place, then a file of its own")
    os.link(d + "/objects/ab12", d + "/copy")
    os.unlink(d + "/copy")
    ok(open(d + "/objects/ab12").read() == "object" and os.stat(d + "/objects/ab12").st_nlink == 1,
       where + ": a copy made and removed leaves the file")
    os.link(d + "/objects/ab12", d + "/x")
    os.rename(d + "/x", d + "/y")
    os.unlink(d + "/objects/ab12")
    ok(open(d + "/y").read() == "object" and os.stat(d + "/y").st_nlink == 1, where + ": the renamed link is the one left")
    os.unlink(d + "/y")
    shutil.rmtree(d)
    ok(not os.path.exists(d), where + ": the whole tree is removed")
    return d


def store_entries(root):
    try:
        return len(os.listdir(root + "/.l2s"))
    except OSError:
        return 0


tree(None, "rootfs")
home = os.path.expanduser("~")
if os.access(home, os.W_OK):
    before, kept = set(os.listdir(home)), store_entries(home)
    tree(home, "home")
    ok(set(os.listdir(home)) == before, "home: its listing is as before")
    ok(store_entries(home) == kept, "home: nothing left where the links are kept (%d)" % store_entries(home))
sys.exit(fails != 0)
