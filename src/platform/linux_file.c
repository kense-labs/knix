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
#include <linux/memfd.h>
#include <sys/syscall.h>

_Static_assert(AT_FDCWD == -100 && F_ADD_SEALS == 1033 && F_GET_SEALS == 1034 &&
               MFD_CLOEXEC == 1 && MFD_ALLOW_SEALING == 2, "K Linux file syscall arguments");
_Static_assert(O_NOCTTY == 0x100 && O_NONBLOCK == 0x800 && O_CLOEXEC == 0x80000, "K Linux image open flags");
#if defined(__x86_64__)
_Static_assert(SYS_openat == 257 && SYS_ioctl == 16 && SYS_memfd_create == 319 &&
               SYS_fcntl == 72 && SYS_write == 1 && SYS_pread64 == 17 && SYS_fstat == 5 && SYS_close == 3,
               "K x86-64 file syscall numbers");
#else
_Static_assert(SYS_openat == 56 && SYS_ioctl == 29 && SYS_memfd_create == 279 &&
               SYS_fcntl == 25 && SYS_write == 64 && SYS_pread64 == 67 && SYS_fstat == 80 && SYS_close == 57,
               "K AArch64 file syscall numbers");
#endif
#endif
