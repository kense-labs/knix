// Reuse two guest entry points, including a suffix of an existing block.
// Every RX publication must observe the current bytes at both addresses.
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "failed at line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

typedef int (*entry)(void);

int main(void) {
    unsigned char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(page != MAP_FAILED);
    // nop, mov eax, imm32, ret
    unsigned char code[] = {0x90, 0xb8, 0, 0, 0, 0, 0xc3};
    for (int n = 1; n <= 12; ++n) {
        CHECK(mprotect(page, 4096, PROT_READ | PROT_WRITE) == 0);
        code[2] = n;
        memcpy(page, code, sizeof code);
        CHECK(mprotect(page, 4096, PROT_READ | PROT_EXEC) == 0);
        for (int i = 0; i < 4; ++i)
            CHECK(((entry)(page + (i & 1)))() == n);
    }
    CHECK(munmap(page, 4096) == 0);
    puts("code replacement ok");
    return 0;
}
