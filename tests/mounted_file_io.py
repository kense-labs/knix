"""Exercise large single-call transfers and capacity through a writable mount."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def check(binary):
    with TemporaryDirectory() as folder:
        guest = Path(folder) / "probe"
        subprocess.run(["cc", "-static", "-x", "c", "-", "-o", guest], input=b"""
#include <fcntl.h>
#include <string.h>
#include <sys/vfs.h>
#include <unistd.h>
static char page[1024 * 1024];
static char copy[sizeof page];
int main(void) {
    struct statfs by_path, by_fd;
    int fd = open("/work/sample", O_RDWR | O_CREAT, 0600);
    if (fd < 0 || statfs("/work", &by_path) || fstatfs(fd, &by_fd)) return 1;
    if (!by_path.f_bavail || by_path.f_bavail > by_path.f_bfree ||
        by_path.f_bfree > by_path.f_blocks || by_fd.f_blocks != by_path.f_blocks) return 2;
    memset(page, 0x5a, sizeof page);
    if (pwrite(fd, page, sizeof page, 4096) != sizeof page) return 3;
    if (pread(fd, copy, sizeof copy, 4096) != sizeof copy) return 4;
    return memcmp(page, copy, sizeof page) ? 5 : 0;
}
""", check=True)
        subprocess.run([binary, "run", "--mem-limit", "128", "--rw", folder,
                        "--", guest], check=True, timeout=20)


if __name__ == "__main__":
    check(sys.argv[1])
