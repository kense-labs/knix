#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/stat.h>

_Static_assert(O_RDONLY == 0 && O_CLOEXEC == 0x01000000 && O_NOCTTY == 0x00020000 && O_NONBLOCK == 4,
               "K Darwin file open flags");
_Static_assert(S_IFMT == 0xf000 && S_IFREG == 0x8000 && EINTR == 4 && sizeof(errno) == 4,
               "K Darwin file metadata and error constants");
_Static_assert(sizeof(struct stat) == 144 && offsetof(struct stat, st_mode) == 4 &&
               sizeof(mode_t) == 2 && offsetof(struct stat, st_size) == 96 && sizeof(off_t) == 8,
               "K Darwin inode64 metadata layout");
