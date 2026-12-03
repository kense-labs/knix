#ifndef KNIX_STARTUP_H
#define KNIX_STARTUP_H

#include <stdint.h>

enum { KNIX_MAX_SEGMENTS = 32, KNIX_MAX_IMAGE = 16 * 1024 * 1024 };
#define KNIX_ARENA_BASE UINT64_C(0x500000000000)
#define KNIX_ARENA_SIZE UINT64_C(67108864)

struct knix_mapping {
    uint64_t address;
    uint64_t memory_size;
    uint64_t file_offset;
    uint64_t file_size;
    uint64_t flags;
};

struct knix_startup {
    uint64_t parent;
    uint64_t stack_base;
    uint64_t stack_size;
    uint64_t stack_pointer;
    uint64_t stack_bytes;
    uint64_t image_bytes;
    uint64_t count;
    struct knix_mapping mappings[KNIX_MAX_SEGMENTS];
};

_Static_assert(sizeof(struct knix_mapping) == 5 * sizeof(uint64_t), "mapping layout");
_Static_assert(sizeof(struct knix_startup) == (7 + 5 * KNIX_MAX_SEGMENTS) * sizeof(uint64_t),
               "startup layout");

#endif
