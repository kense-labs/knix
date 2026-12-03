#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 91;
    int file = open(argv[1], O_RDONLY);
    if (file < 0) return 92;
    struct stat info;
    if (fstat(file, &info) < 0 || !S_ISREG(info.st_mode) || info.st_size != 6) return 93;
    if (stat(argv[1], &info) < 0 || info.st_nlink != 1) return 94;

    volatile char *data = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, file, 0);
    if (data == MAP_FAILED || data[0] != 'a' || data[5] != 'f') return 95;
    data[0] = 'z';
    char first;
    if (pread(file, &first, 1, 0) != 1 || first != 'a' || close(file) < 0) return 96;
    if (mprotect((void *)data, 4096, PROT_READ) < 0 || data[0] != 'z') return 97;
    if (argc == 3) data[0] = 'y';
    if (munmap((void *)data, 4096) < 0) return 98;
    static const char message[] = "file stat and private pages passed\n";
    if (write(STDOUT_FILENO, message, sizeof(message) - 1) != sizeof(message) - 1) return 99;
    return 42;
}
