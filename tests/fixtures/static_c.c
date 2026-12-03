#include <unistd.h>

static _Thread_local volatile int value = 7;
static _Thread_local volatile int zeroed;

int main(void) {
    if (value != 7 || zeroed != 0 || getpid() < 1) return 98;
    value += 35;
    static const char message[] = "static C with TLS passed\n";
    if (write(STDOUT_FILENO, message, sizeof(message) - 1) != sizeof(message) - 1) return 99;
    return value;
}
