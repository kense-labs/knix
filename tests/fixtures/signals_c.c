#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <unistd.h>

static unsigned char alternate[64 * 1024];
static volatile sig_atomic_t delivered;
static volatile sig_atomic_t sender;

static void handler(int number, siginfo_t *info, void *context) {
    volatile char local;
    uintptr_t location = (uintptr_t)&local;
    uintptr_t base = (uintptr_t)alternate;
    if (number == SIGUSR1 && info->si_pid == sender && context != NULL &&
        location >= base && location < base + sizeof(alternate)) {
        delivered = 1;
    }
}

int main(void) {
    stack_t initial;
    if (sigaltstack(NULL, &initial) < 0 || initial.ss_flags != SS_DISABLE) return 90;
    stack_t stack = {.ss_sp = alternate, .ss_size = sizeof(alternate)};
    if (sigaltstack(&stack, NULL) < 0) return 91;
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    if (sigemptyset(&action.sa_mask) < 0 || sigaction(SIGUSR1, &action, NULL) < 0) return 92;
    sigset_t blocked;
    if (sigemptyset(&blocked) < 0 || sigaddset(&blocked, SIGUSR1) < 0 ||
        sigprocmask(SIG_BLOCK, &blocked, NULL) < 0) return 93;
    sender = getpid();
    if (kill(sender, SIGUSR1) < 0 || delivered != 0) return 94;
    sigset_t pending;
    if (sigpending(&pending) < 0 || sigismember(&pending, SIGUSR1) != 1) return 95;
    if (sigprocmask(SIG_UNBLOCK, &blocked, NULL) < 0 || delivered != 1) return 96;
    static const char message[] = "guest caught and returned from its signal\n";
    return write(STDOUT_FILENO, message, sizeof(message) - 1) == sizeof(message) - 1 ? 42 : 97;
}
