"""Linux arm64 guests using epoll, TLS and pthread synchronization on Darwin."""
from pathlib import Path
import tempfile
from darwin_e2e import compile_c, run_knix

with tempfile.TemporaryDirectory() as tmp:
    work=Path(tmp)
    def check(name,source):
        program=compile_c(source,work/(name+".elf"),["-mcpu=generic+reserve_x18"])
        _,result=run_knix(["run","--timeout","4000","--",str(program)])
        assert result.returncode==0,(name,result)
        print("PASS Darwin "+name)
    check("epoll",r"""
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <errno.h>
int main(void) {
    int p[2], e=epoll_create1(EPOLL_CLOEXEC);
    if (e<0 || pipe(p)) return 1;
    struct epoll_event ev={.events=EPOLLIN,.data.u64=0xfedcba9876543210ULL}, out;
    if (epoll_ctl(e,EPOLL_CTL_MOD,p[0],&ev)!=-1 || errno!=ENOENT) return 2;
    if (epoll_ctl(e,EPOLL_CTL_ADD,p[0],&ev)) return 3;
    if (epoll_ctl(e,EPOLL_CTL_ADD,p[0],&ev)!=-1 || errno!=EEXIST) return 4;
    if (epoll_wait(e,&out,1,2) || write(p[1],"x",1)!=1) return 5;
    if (epoll_wait(e,&out,1,200)!=1 || !(out.events&EPOLLIN) || out.data.u64!=ev.data.u64) return 6;
    ev.events|=EPOLLONESHOT; ev.data.u64++;
    if (epoll_ctl(e,EPOLL_CTL_MOD,p[0],&ev) || epoll_wait(e,&out,1,0)!=1 || out.data.u64!=ev.data.u64) return 7;
    if (epoll_wait(e,&out,1,0)!=0 || epoll_ctl(e,EPOLL_CTL_DEL,p[0],0)) return 8;
    ev.events=EPOLLIN;
    if (epoll_ctl(e,EPOLL_CTL_ADD,p[0],&ev)) return 9;
    int d=dup(p[0]); if (d<0 || close(p[0])) return 10;
    int q[2]; if (pipe(q) || q[0]!=p[0] || epoll_wait(e,&out,1,0)!=1) return 11;
    if (close(d) || write(q[1],"x",1)!=1 || epoll_wait(e,&out,1,0)!=0) return 12;
    void *a=mmap(0,16384,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
    if (a==MAP_FAILED || madvise(a,16384,MADV_FREE)!=-1 || errno!=EINVAL) return 13;
    return 0;
}
""")
    check("threads",r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <linux/futex.h>
static pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static _Thread_local int local;
static int ready;
static long child;
static void *worker(void *arg) {
    if (local) return (void*)1;
    local=8;
    child=syscall(SYS_gettid);
    pthread_mutex_lock(&mutex);
    while (!ready) pthread_cond_wait(&cond,&mutex);
    pthread_mutex_unlock(&mutex);
    return (void*)(long)local;
}
int main(void) {
    local=9;
    long parent=syscall(SYS_gettid);
    int word=0;
    struct timespec ts={0,2000000};
    if (syscall(SYS_futex,&word,FUTEX_WAIT_PRIVATE,1,&ts,0,0)!=-1 || errno!=EAGAIN) return 1;
    if (syscall(SYS_futex,&word,FUTEX_WAIT_PRIVATE,0,&ts,0,0)!=-1 || errno!=ETIMEDOUT) return 2;
    for (int i=0;i<40;i++) {
        pthread_t t;
        ready=0;
        if (pthread_create(&t,0,worker,0)) return 3;
        sched_yield();
        pthread_mutex_lock(&mutex);
        ready=1;
        pthread_cond_signal(&cond);
        pthread_mutex_unlock(&mutex);
        void *value=0;
        if (pthread_join(t,&value) || (long)value!=8 || local!=9 || child<=0 || child==parent) return 4;
    }
    return 0;
}
""")
    check("fork_shared",r"""
#include <sys/mman.h>
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
 volatile int *shared=mmap(0,16384,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
 volatile int *private=mmap(0,16384,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if (shared==MAP_FAILED||private==MAP_FAILED) return 1;
 *shared=5; *private=8;
 pid_t pid=fork();
 if (pid<0) return 2;
 if (pid==0) {
   if (*shared!=5 || *private!=8) _exit(6);
   *shared=9; *private=3;
   _exit(0);
 }
 int status=0;
 if (waitpid(pid,&status,0)!=pid || status) return 3;
 if (*private!=8) return 4;
 if (*shared!=9) return 5;
 if (mprotect((void*)shared,16384,PROT_READ|PROT_EXEC)!=-1 || errno!=EACCES) return 7;
 if (munmap((void*)shared,16384)) return 8;
 for (int i=0;i<150;i++) {
   void *page=mmap(0,16384,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
   if (page==MAP_FAILED || munmap(page,16384)) return 9;
 }
 return 0;
}
""")
    check("descriptor_pairs",r"""
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
    int s[2]={-1,-1}, p[2]={-1,-1};
    char c;
    if (socketpair(AF_UNIX,SOCK_STREAM,0,s) || s[0]==s[1]) return 1;
    if (write(s[0],"A",1)!=1 || read(s[1],&c,1)!=1 || c!='A') return 2;
    if (write(s[1],"B",1)!=1 || read(s[0],&c,1)!=1 || c!='B') return 3;
    if (close(s[1]) || read(s[0],&c,1)!=0 || close(s[0])) return 4;
    if (pipe(p) || p[0]==p[1]) return 5;
    if (write(p[1],"C",1)!=1 || close(p[1])) return 6;
    if (read(p[0],&c,1)!=1 || c!='C' || read(p[0],&c,1)!=0) return 7;
    return close(p[0]);
}
""")
