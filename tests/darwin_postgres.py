"""Exercise Linux interfaces used by initdb on the Darwin arm64 backend."""
import tempfile
from pathlib import Path
from darwin_e2e import compile_c, run_knix

with tempfile.TemporaryDirectory() as tmp:
    work=Path(tmp)
    def check(name,src):
        program=compile_c(src,work/(name+".elf"),["-mcpu=generic+reserve_x18"])
        _,result=run_knix(["run","--timeout","5000","--rw",str(work),"--",str(program)])
        assert result.returncode==0,(name,result)
        print("PASS Darwin "+name)

    check("vector_io",r"""
#define _GNU_SOURCE
#include <sys/uio.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
int main(void) {
    int fd=open("/work/vectors",O_CREAT|O_RDWR,0600);
    if(fd<0) return 1;
    char a[3]="ab",b[4]="cde";
    struct iovec v[]={{a,2},{0,0},{b,3}};
    if (pwritev(fd,v,3,17)!=5 || lseek(fd,0,SEEK_CUR)!=0) return 2;
    if (preadv(fd,v,3,18)!=4 || memcmp(a,"bc",2) || memcmp(b,"de",2)) return 3;
    if (lseek(fd,0,SEEK_CUR)!=0 || preadv(fd,v,3,22)!=0) return 4;
    return close(fd);
}
""")

    check("truncate_path",r"""
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
int main(void) {
    int fd=open("/work/rel",O_CREAT|O_RDWR,0600);
    if(fd<0 || write(fd,"abc",3)!=3 || chdir("/work")) return 1;
    if(truncate("rel",1) || lseek(fd,0,SEEK_CUR)!=3) return 2;
    char buf[4];
    if(truncate("/work/rel",4) || pread(fd,buf,4,0)!=4 ||
       buf[0]!='a' || buf[1] || buf[2] || buf[3]) return 3;
    if(truncate("rel",-1)!=-1 || errno!=EINVAL) return 4;
    if(truncate("absent",0)!=-1 || errno!=ENOENT) return 5;
    if(truncate("/work/rel",0) || lseek(fd,0,SEEK_END)!=0) return 6;
    return close(fd);
}
""")

    check("segments",r"""
#include <errno.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    int id=shmget(123,56,IPC_CREAT|IPC_EXCL|0600);
    if(id<0 || shmget(123,0,0)!=id) return 1;
    if(shmget(123,56,IPC_CREAT|IPC_EXCL|0600)!=-1 || errno!=EEXIST) return 2;
    volatile int *data=shmat(id,0,0);
    if(data==(void*)-1 || *data) return 3;
    *data=3;
    int child=fork(),status=0;
    if(child==0) { *data+=2; _exit(0); }
    if(child<0 || waitpid(child,&status,0)!=child || status || *data!=5) return 4;
    if(shmdt((void*)data)) return 5;
    data=shmat(id,0,0);
    if(data==(void*)-1 || *data!=5) return 6;
    if(shmctl(id,IPC_RMID,0) || *data!=5) return 7;
    if(shmget(123,0,0)!=-1 || errno!=ENOENT || shmdt((void*)data)) return 8;
    return 0;
}
""")

    check("spawn",r"""
#include <spawn.h>
#include <errno.h>
#include <sys/wait.h>
int main(int argc,char **argv) {
    if(argc==2) return 7;
    char *args[]={"/work/spawn.elf","child",0}, *env[]={0};
    pid_t child;
    if(posix_spawn(&child,"/work/absent",0,0,args,env)!=ENOENT) return 1;
    if(posix_spawn(&child,args[0],0,0,args,env)) return 2;
    int status=0;
    if(waitpid(child,&status,0)!=child || !WIFEXITED(status) || WEXITSTATUS(status)!=7) return 3;
    return 0;
}
""")

    check("alarm",r"""
#include <signal.h>
#include <sys/time.h>
#include <unistd.h>
static volatile sig_atomic_t fired;
static void callback(int sig) { if(sig==SIGALRM) fired++; }
int main(void) {
    struct itimerval armed={{0,0},{0,10000}}, zero={{0,0},{0,0}}, previous;
    sigset_t set;
    sigemptyset(&set); sigaddset(&set,SIGALRM);
    if(signal(SIGALRM,callback)==SIG_ERR || sigprocmask(SIG_BLOCK,&set,0)) return 1;
    if(setitimer(ITIMER_REAL,&armed,0)) return 2;
    usleep(30000);
    if(fired || sigprocmask(SIG_UNBLOCK,&set,0)) return 3;
    if(fired!=1 || getitimer(ITIMER_REAL,&previous) || previous.it_value.tv_usec) return 4;
    armed.it_value.tv_sec=1;
    if(setitimer(ITIMER_REAL,&armed,0) || setitimer(ITIMER_REAL,&zero,&previous)) return 5;
    if(!previous.it_value.tv_sec && !previous.it_value.tv_usec) return 6;
    if(getitimer(ITIMER_REAL,&previous) || previous.it_value.tv_sec || previous.it_value.tv_usec) return 7;
    return fired!=1;
}
""")

    check("child_signal",r"""
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/epoll.h>
#include <errno.h>
static volatile sig_atomic_t notified;
static void on_child(int sig) { notified=(sig==SIGCHLD); }
int main(void) {
    if(signal(SIGCHLD,on_child)==SIG_ERR) return 1;
    int ep=epoll_create1(0),status=0;
    int child=fork();
    if(child<0 || ep<0) return 2;
    if(child==0) {usleep(30000); _exit(17);}
    struct epoll_event event;
    if(epoll_wait(ep,&event,1,2000)!=-1 || errno!=EINTR || !notified) return 3;
    if(waitpid(child,&status,WNOHANG)!=child || WEXITSTATUS(status)!=17) return 4;
    if(waitpid(child,&status,WNOHANG)!=-1 || errno!=ECHILD) return 5;
    if(kill(child,0)!=-1 || errno!=ESRCH) return 6;
    return 0;
}
""")

    check("shared_file",r"""
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <sys/wait.h>
int main(void) {
    const char *path="/work/dsm";
    int fd=open(path,O_CREAT|O_RDWR,0600);
    if(fd<0 || ftruncate(fd,10976)) return 1;
    volatile int *data=mmap(0,10976,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if(data==MAP_FAILED || close(fd)) return 2;
    data[0]=12;
    int child=fork(), status=0;
    if(!child) {
        if(munmap((void*)data,10976)) _exit(3);
        fd=open(path,O_RDWR);
        data=mmap(0,10976,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
        if(data==MAP_FAILED || *data!=12) _exit(4);
        *data=23;
        _exit(0);
    }
    if(child<0 || waitpid(child,&status,0)!=child || status || *data!=23) return 5;
    if(munmap((void*)data,10976)) return 6;
    fd=open(path,O_RDONLY);
    if(fd<0 || mmap(0,10976,PROT_WRITE,MAP_SHARED,fd,0)!=MAP_FAILED) return 7;
    return close(fd);
}
""")

    check("fork_signals",r"""
#include <errno.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile sig_atomic_t count;
static void notify(int sig) { if(sig==SIGUSR1) ++count; }
int main(void) {
    int ep=epoll_create1(0), status=0;
    int parent=getpid();
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask,SIGUSR1);
    if(ep<0 || signal(SIGUSR1,notify)==SIG_ERR || sigprocmask(SIG_BLOCK,&mask,0)) return 1;
    int child=fork();
    if(child<0) return 2;
    if(!child) _exit(kill(parent,SIGUSR1) || kill(parent,SIGUSR1));
    if(waitpid(child,&status,0)!=child || status || count) return 3;
    if(sigprocmask(SIG_UNBLOCK,&mask,0) || count!=1) return 4;
    if(kill(child,SIGUSR1)!=-1 || errno!=ESRCH) return 5;
    child=fork();
    if(child<0) return 6;
    if(!child) { usleep(40000); _exit(kill(parent,SIGUSR1)!=0); }
    struct epoll_event event;
    if(epoll_wait(ep,&event,1,2000)!=-1 || errno!=EINTR || count!=2) return 7;
    if(waitpid(child,&status,0)!=child || status) return 8;
    return 0;
}
""")

    check("checkpoint_latch",r"""
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile sig_atomic_t wakes;
static void latch(int sig) { if(sig==SIGURG) ++wakes; }
int main(void) {
    int parent=getpid(), status=0, ep=epoll_create1(0);
    if(ep<0 || kill(parent,SIGURG)) return 1; // default disposition ignores SIGURG
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set,SIGURG);
    if(signal(SIGURG,latch)==SIG_ERR || sigprocmask(SIG_BLOCK,&set,0)) return 2;
    if(kill(parent,SIGURG) || kill(parent,SIGURG) || wakes) return 3;
    if(sigprocmask(SIG_UNBLOCK,&set,0) || wakes!=1) return 4;
    int child=fork();
    if(child<0) return 5;
    if(!child) { usleep(40000); _exit(kill(parent,SIGURG)!=0); }
    struct epoll_event event;
    if(epoll_wait(ep,&event,1,2000)!=-1 || errno!=EINTR || wakes!=2) return 6;
    if(waitpid(child,&status,0)!=child || status) return 7;
    return close(ep);
}
""")

    check("shared_semaphore",r"""
#include <semaphore.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
int main(void) {
    sem_t *sem=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_SHARED,-1,0);
    if(sem==MAP_FAILED || sem_init(sem,1,0)) return 1;
    int child=fork(), status=0;
    if(child<0) return 2;
    if(!child) { usleep(40000); _exit(sem_post(sem)!=0); }
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME,&deadline);
    ++deadline.tv_sec;
    if(sem_timedwait(sem,&deadline)) return 3;
    if(waitpid(child,&status,0)!=child || status) return 4;
    return sem_destroy(sem);
}
""")
