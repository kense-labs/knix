#ifndef KNIX_SLICES_H
#define KNIX_SLICES_H

#include <stdint.h>

struct knix_bytes {
    uint8_t *data;
    int64_t len;
};

struct knix_words {
    uint64_t *data;
    int64_t len;
};

_Static_assert(sizeof(struct knix_bytes) == 16, "K slice layout");
_Static_assert(sizeof(struct knix_words) == 16, "K slice layout");

#endif
