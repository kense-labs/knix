// Linux guest ABI probe for PostgreSQL's parent-death notification path.
#include <errno.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t delivered;
static void receive(int signo) { delivered = signo; }

int main(void) {
    int result[2], ready[2], value = -1;
    if (pipe(result) || pipe(ready)) return 1;
    if (prctl(PR_SET_PDEATHSIG, SIGPWR) || prctl(PR_GET_PDEATHSIG, &value) || value != SIGPWR) return 2;
    if (prctl(PR_SET_PDEATHSIG, 99) != -1 || errno != EINVAL) return 3;
    pid_t middle = fork();
    if (middle < 0) return 4;
    if (middle == 0) {
        close(result[0]);
        if (prctl(PR_GET_PDEATHSIG, &value) || value != 0) _exit(5);
        pid_t child = fork();
        if (child < 0) _exit(6);
        if (child == 0) {
            close(ready[0]);
            if (signal(SIGPWR, receive) == SIG_ERR || prctl(PR_SET_PDEATHSIG, SIGPWR)) _exit(7);
            if (write(ready[1], "x", 1) != 1) _exit(8);
            for (int i = 0; i < 200 && !delivered; ++i) usleep(10000);
            if (delivered != SIGPWR || write(result[1], "y", 1) != 1) _exit(9);
            _exit(0);
        }
        close(ready[1]);
        char c;
        _exit(read(ready[0], &c, 1) == 1 && c == 'x' ? 0 : 10);
    }
    close(result[1]);
    close(ready[0]);
    close(ready[1]);
    int status;
    if (waitpid(middle, &status, 0) != middle || status != 0) return 11;
    char c;
    if (read(result[0], &c, 1) != 1 || c != 'y') return 12;
    if (prctl(PR_SET_PDEATHSIG, 0) || prctl(PR_GET_PDEATHSIG, &value) || value) return 13;
    return 0;
}
