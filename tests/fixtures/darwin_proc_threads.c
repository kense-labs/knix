#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int proc;
static char path[64];

static int threads(int expected) {
    char stat_name[64], buf[1024];
    snprintf(stat_name,sizeof stat_name,"%d/stat",getpid());
    int fd=openat(proc,stat_name,O_RDONLY);
    if (fd<0) return 1;
    ssize_t n=read(fd,buf,sizeof buf-1);
    close(fd);
    if (n<=0) return 2;
    buf[n]=0;
    char *end=strrchr(buf,')');
    if (!end || atoi(buf)!=getpid()) return 3;
    char *save=0,*word=strtok_r(end+1," ",&save);
    for (int i=3;word && i<20;i++) word=strtok_r(NULL," ",&save);
    return (!word || atoi(word)!=expected) ? 4 : 0;
}

static void *worker(void *unused) {
    snprintf(path,sizeof path,"self/task/%ld/",syscall(SYS_gettid));
    struct stat st, sb;
    if (fstatat(proc,path,&st,0) || !S_ISDIR(st.st_mode) || threads(2)) return (void*)1;
    int dir=openat(proc,path,O_DIRECTORY|O_RDONLY);
    if (dir<0 || fstat(dir,&sb) || sb.st_ino!=st.st_ino || close(dir)) return (void*)2;
    return NULL;
}

int main(void) {
    proc=open("/proc",O_DIRECTORY|O_RDONLY);
    if (proc<0 || threads(1)) return 1;
    pthread_t thread;
    void *err=NULL;
    if (pthread_create(&thread,NULL,worker,NULL) || pthread_join(thread,&err) || err) return 2;
    struct stat st;
    if (fstatat(proc,path,&st,0)!=-1 || errno!=ENOENT || threads(1)) return 3;
    if (fstatat(proc,"self/task/0/",&st,0)!=-1 || errno!=ENOENT) return 4;
    puts("PASS live proc task and thread count");
}
