// A browser child can replace a process with a large inherited address space.
// Verify that mappings expire on exec while a non-CLOEXEC pipe survives.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc,char **argv) {
    int round=0, channel[2];
    if (argc==1) {
        if (pipe(channel)) return 1;
    } else {
        if (argc!=5) return 2;
        if (fcntl(atoi(argv[4]),F_GETFD)!=-1 || errno!=EBADF) return 13;
        round=atoi(argv[1]);
        channel[0]=atoi(argv[2]); channel[1]=atoi(argv[3]);
        unsigned char value=0;
        if (read(channel[0],&value,1)!=1 || value!=round) return 3;
    }
    if (round==10) { puts("PASS exec memory"); return 0; }
    const size_t mb=1024*1024;
    unsigned char *base=mmap(NULL,8*mb,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (base==MAP_FAILED) return 4;
    memset(base,42,8*mb);
    if (munmap(base+2*mb,mb)) return 5;
    unsigned char *shared=NULL;
    for (int i=0;i<64;i++) {
        shared=mmap(NULL,16384,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
        if (shared==MAP_FAILED) { fprintf(stderr,"shared mmap round %d index %d\n",round,i); return 6; }
        shared[0]=81;
    }
    uintptr_t before=syscall(SYS_brk,0);
    if ((uintptr_t)syscall(SYS_brk,before+mb)!=before+mb) return 7;
    memset((void*)before,17,mb);
    int flags=fcntl(channel[1],F_GETFD);
    if (flags<0 || fcntl(channel[1],F_SETFD,FD_CLOEXEC)) return 8;
    execl("/bin/missing-loader.elf","unavailable",NULL);
    if (errno!=ENOENT || fcntl(channel[1],F_GETFD)!=FD_CLOEXEC ||
        base[0]!=42 || base[8*mb-1]!=42 || shared[0]!=81 ||
        (uintptr_t)syscall(SYS_brk,0)!=before+mb || *(unsigned char*)before!=17) return 9;
    if (fcntl(channel[1],F_SETFD,flags)) return 10;
    if (!round) {
        pid_t child=fork();
        if (child<0) return 14;
        if (child>0) {
            int status=0;
            if (waitpid(child,&status,0)!=child || !WIFEXITED(status) || WEXITSTATUS(status)) return 15;
            if (shared[0]!=82 || base[0]!=42 || *(unsigned char*)before!=17) return 16;
            puts("PASS parent image");
            return 0;
        }
        shared[0]=82;
        base[0]=43;
    }
    int transient=dup(channel[1]);
    if (transient<0 || fcntl(transient,F_SETFD,FD_CLOEXEC)) return 17;
    unsigned char value=round+1;
    if (write(channel[1],&value,1)!=1) return 11;
    char a[16],b[16],c[16],d[16];
    snprintf(a,sizeof a,"%d",round+1);
    snprintf(b,sizeof b,"%d",channel[0]);
    snprintf(c,sizeof c,"%d",channel[1]);
    snprintf(d,sizeof d,"%d",transient);
    execl("/proc/self/exe","exec-memory",a,b,c,d,NULL);
    return 12;
}
