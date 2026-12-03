#define _GNU_SOURCE
#include <errno.h>
#include <sys/stat.h>
#include "slices.h"

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

#if defined(_WIN32)
_Static_assert(_S_IFMT == 0xf000 && _S_IFREG == 0x8000, "K file type ABI");
#else
_Static_assert(S_IFMT == 0xf000 && S_IFREG == 0x8000 && S_IFIFO == 0x1000 &&
               S_IFSOCK == 0xc000 && S_IFCHR == 0x2000, "K file type ABI");
#endif

int32_t knix_host_close(int32_t fd) {
#if defined(_WIN32)
    return _close(fd) < 0 ? -errno : 0;
#else
    return close(fd) < 0 ? -errno : 0;
#endif
}

int32_t knix_host_fstat(int32_t fd, uint32_t *mode, int64_t *size) {
#if defined(_WIN32)
    struct _stat64 info;
    if (_fstat64(fd, &info) < 0) return -errno;
#else
    struct stat info;
    if (fstat(fd, &info) < 0) return -errno;
#endif
    *mode = info.st_mode;
    *size = info.st_size;
    return 0;
}

uint64_t knix_host_buffer_address(struct knix_bytes buffer) {
    return (uintptr_t)buffer.data;
}

int32_t knix_linux_machine(void) {
#if defined(__linux__) && defined(__x86_64__) && !defined(KNIX_QEMU_TEST_TRANSPORT)
    return 62;
#elif defined(__linux__) && defined(__aarch64__) && !defined(KNIX_QEMU_TEST_TRANSPORT)
    return 183;
#else
    return 0;
#endif
}

int64_t knix_linux_syscall(uint32_t number, uint64_t first, uint64_t second, uint64_t third,
                           uint64_t fourth, uint64_t fifth, uint64_t sixth) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && !defined(KNIX_QEMU_TEST_TRANSPORT)
    long result = syscall(number, first, second, third, fourth, fifth, sixth);
    return result == -1 ? -errno : result;
#else
    (void)number; (void)first; (void)second; (void)third; (void)fourth; (void)fifth; (void)sixth;
    return -ENOSYS;
#endif
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

int32_t knix_linux_open(const uint8_t *path, int32_t flags) {
    int fd = open((const char *)path, flags, 0);
    return fd < 0 ? -errno : fd;
}

int32_t knix_linux_ioctl(int32_t fd, uint64_t request, struct knix_bytes argument) {
    int result = ioctl(fd, (unsigned long)request, argument.data);
    return result < 0 ? -errno : result;
}

int32_t knix_linux_memfd(struct knix_bytes name) {
    int fd = memfd_create((const char *)name.data, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    return fd < 0 ? -errno : fd;
}

int32_t knix_linux_add_seals(int32_t fd, int32_t seals) {
    return fcntl(fd, F_ADD_SEALS, seals) < 0 ? -errno : 0;
}

int32_t knix_linux_get_seals(int32_t fd) {
    int seals = fcntl(fd, F_GET_SEALS);
    return seals < 0 ? -errno : seals;
}

int64_t knix_linux_write(int32_t fd, struct knix_bytes data) {
    ssize_t count = write(fd, data.data, (size_t)data.len);
    return count < 0 ? -errno : count;
}
#else
int32_t knix_linux_open(const uint8_t *path, int32_t flags) {
    (void)path; (void)flags;
    return -ENOSYS;
}

int32_t knix_linux_ioctl(int32_t fd, uint64_t request, struct knix_bytes argument) {
    (void)fd; (void)request; (void)argument;
    return -ENOSYS;
}

int32_t knix_linux_memfd(struct knix_bytes name) {
    (void)name;
    return -ENOSYS;
}

int32_t knix_linux_add_seals(int32_t fd, int32_t seals) {
    (void)fd; (void)seals;
    return -ENOSYS;
}

int64_t knix_linux_write(int32_t fd, struct knix_bytes data) {
    (void)fd; (void)data;
    return -ENOSYS;
}
#endif
