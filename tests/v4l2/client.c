/*
 * The phone's cameras, seen as a program sees them: /dev/video0 in /dev's listing, a character device 81:0, a name
 * that stat() and open() answer for through the descriptor of /dev, and the V4L2 calls Chrome makes (QUERYCAP,
 * ENUM_FMT, ENUM_FRAMESIZES, S_FMT, REQBUFS, QUERYBUF, mmap, QBUF, STREAMON, poll, DQBUF) - here inside Burrow,
 * against a fake phone that streams a fixed pattern.
 *
 *   a.out packed WIDTH HEIGHT    the app sends frames already in the guest's format: NV12, luma 0x40, chroma 0x80
 *   a.out planes WIDTH HEIGHT    the app's YUV planes, upright: luma 0x20 in the top-left eighth, 0xc0 elsewhere
 *   a.out rotated WIDTH HEIGHT   the same, turned 180 degrees: the mark is in the bottom-right
 *   a.out live WIDTH HEIGHT      the phone's own camera, nothing to compare against: the frames are looked at for a
 *                                picture (a luma that varies), as on the phone through ~/cbt/r53/desk.sh
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int failures;

static void ok(const char *what) { printf("ok %s\n", what); }
static void fail(const char *what, const char *why) { printf("FAIL %s: %s\n", what, why); failures++; }
static void nothing(int sig) { (void)sig; }

static int control(const char *what, int fd, unsigned long cmd, void *arg)
{
    if (ioctl(fd, cmd, arg) < 0) {
        printf("FAIL %s: %s\n", what, strerror(errno));
        failures++;
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0); /* a test that hangs still says where it got to */
    const char *mode = argc > 1 ? argv[1] : "packed";
    unsigned width = argc > 2 ? (unsigned)atoi(argv[2]) : 1280;
    unsigned height = argc > 3 ? (unsigned)atoi(argv[3]) : 720;

    /* a camera plugged in while the session runs: the app announces it, and the node is there */
    if (!strcmp(mode, "usb")) {
        sleep(6);
        int entries = 0;
        DIR *d = opendir("/dev");
        for (struct dirent *e; d && (e = readdir(d));)
            if (!strncmp(e->d_name, "video", 5)) entries++;
        if (d) closedir(d);
        if (entries != 3) {
            char why[64];
            snprintf(why, sizeof why, "%d video* entries", entries);
            fail("a camera plugged in: three nodes in /dev", why);
            return 1;
        }
        int usb = open("/dev/video2", O_RDWR);
        if (usb < 0) {
            fail("a camera plugged in: /dev/video2 opens", strerror(errno));
            return 1;
        }
        struct v4l2_capability cap = {0};
        if (!control("QUERYCAP of the camera plugged in", usb, VIDIOC_QUERYCAP, &cap) &&
            !strcmp((char *)cap.card, "USB camera"))
            ok("a camera plugged in while the session ran: /dev/video2 is the USB camera");
        else
            fail("a camera plugged in while the session ran", (char *)cap.card);
        close(usb);
        return failures != 0;
    }

    /* a) the node, as /dev and stat() show it */
    int found = 0;
    DIR *dev = opendir("/dev");
    for (struct dirent *e; dev && (e = readdir(dev));)
        if (!strncmp(e->d_name, "video", 5)) found++;
    if (dev) closedir(dev);
    if (found == 2) ok("/dev lists the phone's two cameras");
    else {
        char why[64];
        snprintf(why, sizeof why, "%d video* entries", found);
        fail("/dev lists the phone's two cameras", why);
    }
    struct stat st;
    if (stat("/dev/video0", &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 81 && minor(st.st_rdev) == 0)
        ok("stat(/dev/video0): character device 81:0");
    else
        fail("stat(/dev/video0): character device 81:0", strerror(errno));

    /* The directory as anything but a plain open() reads it: a shell's glob of /dev/video* opens "/dev/" (its
     * directory with the slash) and asks whether that may be read first, and both are the /dev whose listing Burrow
     * serves. */
    if (access("/dev", R_OK) == 0) ok("access(/dev, R_OK): the listing may be read");
    else fail("access(/dev, R_OK): the listing may be read", strerror(errno));
    DIR *slash = opendir("/dev/");
    if (slash) {
        int nodes = 0;
        for (struct dirent *e; (e = readdir(slash));) nodes += !strncmp(e->d_name, "video", 5);
        closedir(slash);
        if (nodes == 2) ok("opendir(\"/dev/\"): the cameras are there, as a shell's glob of \"/dev/*\" finds them");
        else {
            char why[64];
            snprintf(why, sizeof why, "%d video* entries", nodes);
            fail("opendir(\"/dev/\")", why);
        }
    } else fail("opendir(\"/dev/\")", strerror(errno));

    /* the listing as a directory a program stats and opens through: what `ls -l /dev` and every enumerator that
     * keeps the descriptor does */
    int dirfd = open("/dev", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        fail("/dev opens for reading its listing", strerror(errno));
    } else {
        struct stat ds, es;
        if (fstat(dirfd, &ds) == 0 && S_ISDIR(ds.st_mode)) ok("/dev opens as a directory");
        else fail("/dev opens as a directory", strerror(errno));
        if (fstatat(dirfd, "video0", &es, 0) == 0 && S_ISCHR(es.st_mode) && major(es.st_rdev) == 81)
            ok("fstatat() through /dev's descriptor: video0 is a camera");
        else fail("fstatat() through /dev's descriptor", strerror(errno));
        int front = openat(dirfd, "video1", O_RDWR);
        struct v4l2_capability fc = {0};
        if (front >= 0 && ioctl(front, VIDIOC_QUERYCAP, &fc) == 0 && !strcmp((char *)fc.card, "Phone front camera"))
            ok("openat() through /dev's descriptor: video1 is the front camera");
        else fail("openat() through /dev's descriptor", front < 0 ? strerror(errno) : (char *)fc.card);
        if (front >= 0) close(front);
        close(dirfd);
    }

    /* b) the device as V4L2 describes itself */
    int fd = open("/dev/video0", O_RDWR);
    if (fd < 0) {
        printf("FAIL open /dev/video0: %s\n", strerror(errno));
        return 1;
    }
    struct v4l2_capability cap = {0};
    if (!control("QUERYCAP", fd, VIDIOC_QUERYCAP, &cap)) {
        if (!strcmp((char *)cap.driver, "xdesk") && !strcmp((char *)cap.card, "Phone back camera") &&
            (cap.capabilities & V4L2_CAP_VIDEO_CAPTURE) && (cap.capabilities & V4L2_CAP_STREAMING))
            ok("QUERYCAP: xdesk, \"Phone back camera\", capture and streaming");
        else {
            char why[128];
            snprintf(why, sizeof why, "driver '%s' card '%s' caps %08x", (char *)cap.driver, (char *)cap.card,
                     cap.capabilities);
            fail("QUERYCAP", why);
        }
    }
    /* The unique id a browser keys a camera by: Firefox's is bus_info, and two cameras that answer with one and the
     * same id are one camera to it - the second can never be chosen, and it cannot tell them apart. Opening the second
     * camera is also how a program does it while it enumerates (Firefox opens every node), and the first camera's
     * buffers have to answer afterwards all the same: each session has its own ring. */
    {
        int front = open("/dev/video1", O_RDWR);
        struct v4l2_capability fc = {0};
        if (cap.bus_info[0] && front >= 0 && ioctl(front, VIDIOC_QUERYCAP, &fc) == 0 && fc.bus_info[0] &&
            strcmp((char *)cap.bus_info, (char *)fc.bus_info))
            ok("QUERYCAP: each camera has its own bus_info, the id a browser knows it by");
        else {
            char why[128];
            snprintf(why, sizeof why, "video0 '%s', video1 '%s'", (char *)cap.bus_info, (char *)fc.bus_info);
            fail("QUERYCAP: each camera has its own bus_info", why);
        }
        if (front >= 0) close(front);
    }
    /* a camera that sends nothing: DQBUF waits, a signal interrupts it, and STREAMOFF still ends the stream */
    if (!strcmp(mode, "silent")) {
        struct v4l2_format f = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
        f.fmt.pix.pixelformat = V4L2_PIX_FMT_NV12;
        f.fmt.pix.width = width;
        f.fmt.pix.height = height;
        struct v4l2_requestbuffers rb = {.count = 4, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
        if (control("S_FMT", fd, VIDIOC_S_FMT, &f)) return 1;
        ok("S_FMT (silent)");
        if (control("REQBUFS", fd, VIDIOC_REQBUFS, &rb)) return 1;
        ok("REQBUFS (silent)");
        for (unsigned i = 0; i < rb.count; i++) {
            struct v4l2_buffer b = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP, .index = i};
            if (control("QBUF", fd, VIDIOC_QBUF, &b)) return 1;
        }
        ok("QBUF (silent)");
        int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        if (control("STREAMON", fd, VIDIOC_STREAMON, &type)) return 1;
        ok("STREAMON (silent)");
        struct v4l2_buffer b = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
        /* A handler without SA_RESTART: with one, the interrupted DQBUF would simply be restarted */
        struct sigaction sa = {0};
        sa.sa_handler = nothing;
        sigaction(SIGALRM, &sa, NULL);
        alarm(2);
        if (ioctl(fd, VIDIOC_DQBUF, &b) < 0 && errno == EINTR)
            ok("DQBUF waited for a frame that never came (and a signal got in)");
        else
            fail("DQBUF waited for a frame that never came", "it returned");
        alarm(0);
        if (control("STREAMOFF after the wait", fd, VIDIOC_STREAMOFF, &type)) return 1;
        ok("STREAMOFF while the app sends nothing: the stream ends");
        close(fd);
        return failures != 0;
    }

    struct v4l2_input input = {.index = 0};
    if (ioctl(fd, VIDIOC_ENUMINPUT, &input) == 0 && !strcmp((char *)input.name, "Camera") &&
        input.type == V4L2_INPUT_TYPE_CAMERA) {
        struct v4l2_input second = {.index = 1};
        if (ioctl(fd, VIDIOC_ENUMINPUT, &second) < 0 && errno == EINVAL)
            ok("ENUMINPUT: one input, the camera");
        else
            fail("ENUMINPUT: one input, the camera", "a second one");
    } else {
        fail("ENUMINPUT: one input, the camera", strerror(errno));
    }

    int formats = 0;
    for (struct v4l2_fmtdesc d = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE}; ioctl(fd, VIDIOC_ENUM_FMT, &d) == 0; d.index++) {
        if (d.index == 0 && d.pixelformat != V4L2_PIX_FMT_NV12) fail("ENUM_FMT 0 is NV12", (char *)d.description);
        formats++;
    }
    if (formats == 2) ok("ENUM_FMT: NV12 and YUYV");
    else fail("ENUM_FMT: NV12 and YUYV", "another count");
    struct v4l2_frmsizeenum fs = {.pixel_format = V4L2_PIX_FMT_NV12};
    if (ioctl(fd, VIDIOC_ENUM_FRAMESIZES, &fs) == 0 && fs.type == V4L2_FRMSIZE_TYPE_DISCRETE &&
        fs.discrete.width >= 640 && fs.discrete.height >= 480)
        ok("ENUM_FRAMESIZES: the camera's own sizes");
    else
        fail("ENUM_FRAMESIZES: the camera's own sizes", "none");
    struct v4l2_frmivalenum fi = {.pixel_format = V4L2_PIX_FMT_NV12, .width = fs.discrete.width, .height = fs.discrete.height};
    if (ioctl(fd, VIDIOC_ENUM_FRAMEINTERVALS, &fi) == 0 && fi.discrete.denominator == 30)
        ok("ENUM_FRAMEINTERVALS: 1/30");
    else
        fail("ENUM_FRAMEINTERVALS: 1/30", "none");
    struct v4l2_format f = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    if (!control("G_FMT", fd, VIDIOC_G_FMT, &f) && f.fmt.pix.pixelformat == V4L2_PIX_FMT_NV12 &&
        f.fmt.pix.sizeimage == f.fmt.pix.width * f.fmt.pix.height * 3 / 2)
        ok("G_FMT: the default, NV12");
    else
        fail("G_FMT: the default, NV12", "another format");
    f.fmt.pix.pixelformat = V4L2_PIX_FMT_NV12;
    f.fmt.pix.width = width;
    f.fmt.pix.height = height;
    if (control("S_FMT", fd, VIDIOC_S_FMT, &f) == 0 && f.fmt.pix.width == width && f.fmt.pix.height == height)
        ok("S_FMT: what was asked for");
    else
        fail("S_FMT: what was asked for", "adjusted");

    /* What a program that asks before it streams gets: the answer is the request as it would be applied, not the
     * format the stream happens to be set to (Firefox builds a camera's whole list of sizes out of TRY_FMT, and takes
     * an echoed size as one the camera has), and a format this device does not carry is refused rather than
     * substituted (or the program would ask to stream a format that never comes). */
    struct v4l2_format attempt = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    attempt.fmt.pix.pixelformat = V4L2_PIX_FMT_YUYV;
    attempt.fmt.pix.width = 320;
    attempt.fmt.pix.height = 240;
    if (ioctl(fd, VIDIOC_TRY_FMT, &attempt) == 0 && attempt.fmt.pix.width == 320 && attempt.fmt.pix.height == 240 &&
        attempt.fmt.pix.pixelformat == V4L2_PIX_FMT_YUYV && attempt.fmt.pix.sizeimage == 320 * 240 * 2)
        ok("TRY_FMT: the size and format asked about (320x240 YUYV), not the stream's");
    else {
        char why[128];
        snprintf(why, sizeof why, "%.4s %ux%u", (char *)&attempt.fmt.pix.pixelformat, attempt.fmt.pix.width,
                 attempt.fmt.pix.height);
        fail("TRY_FMT: the size and format asked about (320x240 YUYV)", why);
    }
    struct v4l2_format settled = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    if (ioctl(fd, VIDIOC_G_FMT, &settled) == 0 && settled.fmt.pix.width == width && settled.fmt.pix.height == height &&
        settled.fmt.pix.pixelformat == V4L2_PIX_FMT_NV12)
        ok("TRY_FMT left the stream as it was");
    else
        fail("TRY_FMT left the stream as it was", "G_FMT says otherwise");
    struct v4l2_format mjpeg = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    mjpeg.fmt.pix.pixelformat = V4L2_PIX_FMT_MJPEG;
    mjpeg.fmt.pix.width = 640;
    mjpeg.fmt.pix.height = 480;
    if (ioctl(fd, VIDIOC_TRY_FMT, &mjpeg) < 0 && errno == EINVAL)
        ok("TRY_FMT of MJPEG: refused, not silently substituted");
    else
        fail("TRY_FMT of MJPEG: refused, not silently substituted", "it answered");

    /* c) buffers, as a browser asks for them, and the frames */
    struct v4l2_requestbuffers rb = {.count = 4, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
    if (control("REQBUFS", fd, VIDIOC_REQBUFS, &rb)) return 1;
    if (rb.count != 4) fail("REQBUFS: 4 buffers", "another count");
    void *map[4];
    size_t length = 0;
    for (unsigned i = 0; i < rb.count; i++) {
        struct v4l2_buffer b = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP, .index = i};
        if (control("QUERYBUF", fd, VIDIOC_QUERYBUF, &b)) return 1;
        map[i] = mmap(NULL, b.length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, b.m.offset);
        if (map[i] == MAP_FAILED) {
            fail("mmap of a buffer", strerror(errno));
            return 1;
        }
        length = b.length;
        if (control("QBUF", fd, VIDIOC_QBUF, &b)) return 1;
    }
    ok("four buffers, mapped and queued");
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (control("STREAMON", fd, VIDIOC_STREAMON, &type)) return 1;

    int frames = 0;
    for (int n = 0; n < 10; n++) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 3000) <= 0) {
            fail("poll for a frame", "nothing came");
            break;
        }
        /* the descriptor is a memfd: it is always readable, and DQBUF is where a frame is waited for */
        struct v4l2_buffer b = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
        if (control("DQBUF", fd, VIDIOC_DQBUF, &b)) break;
        const unsigned char *y = map[b.index];
        if (strcmp(mode, "live") == 0) {
            /* a real camera: the picture is not one value everywhere (a dead camera's, or a black one, is) */
            unsigned char lo = 255, hi = 0;
            for (long i = 0; i < (long) width * height; i += 97) {
                if (y[i] < lo) lo = y[i];
                if (y[i] > hi) hi = y[i];
            }
            if (hi - lo < 8) {
                char why[96];
                snprintf(why, sizeof why, "luma %u..%u: one value everywhere", lo, hi);
                fail("the frame the camera sent", why);
                break;
            }
            if (n == 0) {
                char what[96];
                snprintf(what, sizeof what, "a frame of the camera came: %u bytes, luma %u..%u", b.bytesused, lo, hi);
                ok(what);
            }
        } else if (strcmp(mode, "packed") == 0) {
            const unsigned char *uv = y + width * height;
            if (b.bytesused != width * height * 3 / 2 || y[0] != 0x40 || y[width * height - 1] != 0x40 || uv[0] != 0x80) {
                char why[64];
                snprintf(why, sizeof why, "y=%02x uv=%02x used=%u", y[0], uv[0], b.bytesused);
                fail("the frame the phone sent, as it is", why);
                break;
            }
        } else {
            /* a mark at the top left, turned 180 with the picture, grown to the size asked for */
            long mark_x = strcmp(mode, "rotated") ? 0 : (long)width - 1;
            long mark_y = strcmp(mode, "rotated") ? 0 : (long)height - 1;
            unsigned char in = y[mark_y * width + mark_x], out = y[(height - 1 - mark_y) * width + (width - 1 - mark_x)];
            /* the source's mark covers the first eighth of each side; the picture is scaled to the size asked for */
            if (in != 0x20 || out != 0xc0) {
                char why[64];
                snprintf(why, sizeof why, "mark %02x, elsewhere %02x", in, out);
                fail(strcmp(mode, "rotated") ? "the app's planes, fitted" : "the app's planes, turned", why);
                break;
            }
        }
        if (control("QBUF again", fd, VIDIOC_QBUF, &b)) break;
        frames++;
    }
    if (frames == 10) ok("ten frames dequeued and queued again");

    /* d) one camera, one program streaming it */
    int second = open("/dev/video0", O_RDWR);
    if (second >= 0) {
        struct v4l2_requestbuffers rb2 = {.count = 2, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
        ioctl(second, VIDIOC_REQBUFS, &rb2);
        struct v4l2_buffer b = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP, .index = 0};
        ioctl(second, VIDIOC_QBUF, &b);
        int t2 = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        if (ioctl(second, VIDIOC_STREAMON, &t2) < 0 && errno == EBUSY) ok("a second program streaming the camera: EBUSY");
        else fail("a second program streaming the camera: EBUSY", "it was let in");
        close(second);
    }

    if (control("STREAMOFF", fd, VIDIOC_STREAMOFF, &type)) failures++;
    for (unsigned i = 0; i < rb.count; i++) munmap(map[i], length);
    close(fd);
    if (failures) {
        printf("FAILED %d\n", failures);
        return 1;
    }
    printf("all passed\n");
    return 0;
}
