#include <stdint.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <termios.h>
#include <unistd.h>

int32_t knix_snp_fixture_prepare(void) {
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0 ||
        mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL) < 0) return -1;
    struct termios tty;
    if (tcgetattr(STDIN_FILENO, &tty) < 0) return -1;
    tty.c_lflag &= ~(ECHO | ECHONL);
    return tcsetattr(STDIN_FILENO, TCSAFLUSH, &tty);
}

void knix_snp_fixture_poweroff(void) {
    reboot(RB_POWER_OFF);
}
