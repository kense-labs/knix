#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

enum {
    CPU_ITERATIONS = 4194304,
    BLOCK_SIZE = 4096,
    INPUT_BLOCKS = 64,
    INPUT_READS = 256,
};

static int write_digest(uint64_t value) {
    uint8_t bytes[8];

    for (unsigned int i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    return write(STDOUT_FILENO, bytes, sizeof(bytes)) == sizeof(bytes) ? 0 : 1;
}

static int compute(void) {
    uint64_t value = UINT64_C(0xd37c46951654c3);

    for (unsigned int i = 0; i < CPU_ITERATIONS; ++i) {
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
    }
    return write_digest(value);
}

static int read_blocks(const char *path) {
    uint64_t value = UINT64_C(14695981039346656037);
    uint8_t buffer[BLOCK_SIZE];
    const int fd = openat(AT_FDCWD, path, O_RDONLY);

    if (fd < 0)
        return 2;
    for (unsigned int i = 0; i < INPUT_READS; ++i) {
        const off_t offset = (i * 13 % INPUT_BLOCKS) * BLOCK_SIZE;
        if (pread(fd, buffer, sizeof(buffer), offset) != sizeof(buffer)) {
            close(fd);
            return 3;
        }
        for (unsigned int j = 0; j < sizeof(buffer); ++j)
            value = (value ^ buffer[j]) * UINT64_C(1099511628211);
    }
    return close(fd) == 0 ? write_digest(value) : 4;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "startup") == 0)
        return 0;
    if (argc == 2 && strcmp(argv[1], "compute") == 0)
        return compute();
    if (argc == 3 && strcmp(argv[1], "read-blocks") == 0)
        return read_blocks(argv[2]);
    return 5;
}
