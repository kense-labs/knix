#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct insn { unsigned short op; unsigned char yes, no; unsigned value; };
struct program { unsigned short size; struct insn *code; };

static int denied(int nr, int error) {
    return syscall(nr) == -1 && errno == error;
}

static volatile sig_atomic_t trapped;
static void notify(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    if (sig==SIGSYS && info->si_code==1 && info->si_errno==42 &&
        uc->uc_mcontext.regs[8]==SYS_getgid) trapped++;
    uc->uc_mcontext.regs[0] = -EPERM;
}

static void handle(int sig) { (void)sig; }

int main(int argc, char **argv) {
    (void)argv;
    struct sigaction action = {.sa_handler = handle}, old = {0};
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked,SIGUSR2);
    if (argc == 2) {
        if (sigaction(SIGUSR1,NULL,&old) || old.sa_handler!=SIG_DFL) return 20;
        if (sigprocmask(SIG_BLOCK,NULL,&blocked) || sigismember(&blocked,SIGUSR2)!=1) return 21;
        return denied(SYS_getppid,EACCES) ? 0 : 22;
    }
    if (sigaction(SIGUSR1,&action,NULL) || sigaction(SIGUSR1,NULL,&old) || old.sa_handler!=handle) return 11;
    if (sigprocmask(SIG_BLOCK,&blocked,NULL)) return 12;
    void *ro=mmap(NULL,16384,PROT_READ,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (ro==MAP_FAILED || syscall(SYS_prlimit64,0,RLIMIT_NPROC,NULL,ro)!=-1 || errno!=EFAULT) return 13;
    struct insn code[] = {
        {0x20,0,0,0}, {0x15,2,1,SYS_getppid},
        {6,0,0,0x50000 | EACCES}, {6,0,0,0x7fff0000}
    };
    struct program p = {4, code};
    if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) return 1;
    if (syscall(SYS_seccomp,1,1,&p)!=-1 || errno!=EINVAL) return 2;
    if (prctl(PR_GET_SECCOMP,0,0,0,0)!=0 || syscall(SYS_getppid)<0) return 3;
    code[1].yes=0;
    if (syscall(SYS_seccomp,1,1,&p)) return 4;
    if (prctl(PR_GET_SECCOMP,0,0,0,0)!=2 || !denied(SYS_getppid,EACCES)) return 5;
    code[1].value=SYS_getgid;
    code[2].value=0x50000 | EPERM;
    pid_t pid=fork();
    if (pid<0) return 6;
    if (!pid) {
        if (prctl(PR_SET_SECCOMP,2,&p,0,0)) _exit(7);
        _exit(denied(SYS_getppid,EACCES) && denied(SYS_getgid,EPERM) ? 0 : 8);
    }
    int status;
    if (waitpid(pid,&status,0)!=pid || status) return 9;
    if (!denied(SYS_getppid,EACCES) || syscall(SYS_getgid)<0) return 10;
    pid=fork();
    if (pid<0) return 14;
    if (!pid) {
        execl("/proc/self/exe","filters","after-exec",NULL);
        _exit(15);
    }
    siginfo_t info={0};
    if (waitid(P_PID,pid,&info,WEXITED) || info.si_pid!=pid || info.si_code!=CLD_EXITED) return 16;
    if (info.si_status) return info.si_status;
    struct sigaction handler={.sa_sigaction=notify,.sa_flags=SA_SIGINFO};
    if (sigaction(SIGSYS,&handler,NULL)) return 23;
    code[2].value=0x30000 | 42;
    if (syscall(SYS_seccomp,1,0,&p)) return 24;
    if (!denied(SYS_getgid,EPERM) || !denied(SYS_getgid,EPERM) || trapped!=2) return 25;
    if (!denied(SYS_getppid,EACCES)) return 26;
    puts("PASS guest filters");
    return 0;
}
