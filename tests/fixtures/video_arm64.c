#include <sys/time.h>
#include <linux/videodev2.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main(int argc, char **argv) {
    const char *path = "/dev/video0";
    int fd = open(path, O_RDWR | O_NONBLOCK);
    if (argc == 1) return fd == -1 && errno == ENOENT ? 0 : 1;
    CHECK(fd >= 0);
    CHECK(open("/mnt/video-input/frames.i420", O_RDONLY | O_NONBLOCK) == -1);
    struct stat st;
    CHECK(stat(path, &st) == 0 && S_ISCHR(st.st_mode));
    struct v4l2_capability cap = {0};
    CHECK(ioctl(fd, VIDIOC_QUERYCAP, &cap) == 0 && (cap.device_caps & V4L2_CAP_STREAMING));
    CHECK(ioctl(fd, VIDIOC_QUERYCAP, NULL) == -1 && errno == EFAULT);
    struct v4l2_format fmt = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    CHECK(ioctl(fd, VIDIOC_S_FMT, &fmt) == 0 && fmt.fmt.pix.pixelformat == V4L2_PIX_FMT_YUV420);
    CHECK(fmt.fmt.pix.width == 640 && fmt.fmt.pix.height == 480);
    int type = fmt.type;
    struct v4l2_requestbuffers req = {.count=8, .type=type, .memory=V4L2_MEMORY_MMAP};
    CHECK(ioctl(fd, VIDIOC_REQBUFS, &req) == 0 && req.count == 4);
    struct v4l2_buffer b = {.type=type, .memory=req.memory};
    CHECK(ioctl(fd, VIDIOC_QUERYBUF, &b) == 0 && b.length == 460800);
    CHECK(mmap(NULL,b.length,PROT_READ|PROT_EXEC,MAP_SHARED,fd,0) == MAP_FAILED);
    unsigned char *p = mmap(NULL,b.length,PROT_READ|PROT_WRITE,MAP_SHARED,fd,b.m.offset);
    CHECK(p != MAP_FAILED && mprotect(p,b.length,PROT_READ|PROT_EXEC) == -1);
    CHECK(ioctl(fd,VIDIOC_QBUF,&b) == 0);
    CHECK(ioctl(fd,VIDIOC_QBUF,&b) == -1 && errno == EINVAL);
    if (argv[1][0] == 'p') return close(fd);
    CHECK(ioctl(fd,VIDIOC_STREAMON,&type) == 0);
    if (argv[1][0] == 's') {
        struct pollfd f = {.fd=fd, .events=POLLIN};
        CHECK(poll(&f,1,3000) == 1 && (f.revents & POLLIN));
        CHECK(ioctl(fd,VIDIOC_DQBUF,&b) == 0 && b.bytesused == b.length && b.sequence == 0);
        for (int i=0; i<b.length; ++i) CHECK(p[i] == (i & 255));
        CHECK(ioctl(fd,VIDIOC_QBUF,&b) == 0);
        CHECK(ioctl(fd,VIDIOC_STREAMOFF,&type) == 0);
        CHECK(ioctl(fd,VIDIOC_DQBUF,&b) == -1 && errno == EINVAL);
    } else {
        if (argv[1][0] == 'u') CHECK(munmap(p+16384,16384) == 0);
        else CHECK(mmap(p,b.length,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0) == p);
        CHECK(ioctl(fd,VIDIOC_DQBUF,&b) == -1 && errno == EINVAL);
    }
    CHECK(munmap(p,b.length) == 0);
    return close(fd);
}
