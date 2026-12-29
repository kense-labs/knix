// Use an empty disposable work directory. This must exercise real file writeback.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s (errno=%d)\n", __LINE__, #expr, errno); return 1; \
} } while (0)

int main(void) {
    int f = open("range.bin", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(f >= 0 && write(f, "keep-42", 7) == 7);
    CHECK(sync_file_range(f, 5, 2, SYNC_FILE_RANGE_WRITE) == 0);
    CHECK(sync_file_range(f, 0, 0, SYNC_FILE_RANGE_WAIT_BEFORE |
                          SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER) == 0);
    CHECK(lseek(f, 0, SEEK_CUR) == 7);
    CHECK(sync_file_range(f, 0, 0, 8) == -1 && errno == EINVAL);
    CHECK(sync_file_range(f, -1, 1, 2) == -1 && errno == EINVAL);
    CHECK(sync_file_range(f, INT64_MAX, 2, 2) == -1 && errno == EINVAL);
    CHECK(close(f) == 0);
    CHECK(sync_file_range(f, 0, 0, 2) == -1 && errno == EBADF);
    int pair[2];
    CHECK(pipe(pair) == 0);
    CHECK(sync_file_range(pair[1], 0, 0, 2) == -1 && errno == ESPIPE);
    CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
    f = open("range.bin", O_RDONLY);
    char data[7];
    CHECK(f >= 0 && read(f, data, 7) == 7 && memcmp(data, "keep-42", 7) == 0);
    CHECK(close(f) == 0);
    puts("sync range ok");
    return 0;
}
