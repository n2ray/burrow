# Hard links across directories, removed in any order: nothing is left, and no listing shows what they are kept in.
# Run once in a temporary directory of the rootfs and once in the home (a bound directory, where there is one).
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


def tree(root, where):
    d = tempfile.mkdtemp(prefix="burrow-links.", dir=root)
    link_errors(d, where)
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
