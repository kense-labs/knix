#ifndef KNIX_STARTUP_H
#define KNIX_STARTUP_H

#include <errno.h>
#include <linux/sched.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

enum {
    KNIX_MAX_SEGMENTS = 32,
    KNIX_MAX_IMAGE = 16 * 1024 * 1024,
    KNIX_MAX_FILES = 16,
    KNIX_MAX_FILE_BYTES = 8 * 1024 * 1024,
    KNIX_BACKING_FD = 4,
};
#define KNIX_ARENA_BASE UINT64_C(0x500000000000)
#define KNIX_ARENA_SIZE UINT64_C(67108864)
#define KNIX_THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)

struct knix_mapping {
    uint64_t address;
    uint64_t memory_size;
    uint64_t file_offset;
    uint64_t file_size;
    uint64_t flags;
};

struct knix_file {
    uint64_t offset;
    uint64_t length;
};

// Matches knix_linux_startup::Startup, followed by the image, stack, and backings.
struct knix_startup {
    uint64_t parent;
    uint64_t stack_base;
    uint64_t stack_size;
    uint64_t stack_pointer;
    uint64_t stack_bytes;
    uint64_t image_bytes;
    uint64_t count;
    uint64_t file_bytes;
    uint64_t file_count;
    struct knix_mapping mappings[KNIX_MAX_SEGMENTS];
    struct knix_file files[KNIX_MAX_FILES];
};

_Static_assert(sizeof(struct knix_mapping) == 5 * sizeof(uint64_t), "mapping layout");
_Static_assert(sizeof(struct knix_file) == 2 * sizeof(uint64_t), "file layout");
_Static_assert(sizeof(struct knix_startup) ==
               (9 + 5 * KNIX_MAX_SEGMENTS + 2 * KNIX_MAX_FILES) * sizeof(uint64_t),
               "startup layout");

static int knix_write_all(int fd, const void *data, size_t length) {
    const uint8_t *bytes = data;
    while (length) {
        ssize_t n = write(fd, bytes, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n < 0 ? -errno : -EIO;
        bytes += n;
        length -= (size_t)n;
    }
    return 0;
}

#endif
