// Exercise independent browser-style poll loops sharing one guest CPU.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

enum { workers=8, rounds=12 };
static int bells[workers+1];

static int receive(int fd) {
    struct pollfd p={fd,POLLIN,0};
    eventfd_t n;
    return poll(&p,1,1000)==1 && (p.revents&POLLIN) && !eventfd_read(fd,&n) && n==1;
}

static void *relay(void *arg) {
    int i=(int)(intptr_t)arg;
    for (int j=0;j<rounds;j++) {
        if (!receive(bells[i]) || eventfd_write(bells[i-1],1)) return (void*)1;
    }
    return NULL;
}

// Linux counts entries, including duplicates. The only ready entries
// may follow a long prefix of disabled or idle descriptors.
static int check_many(void) {
    struct pollfd list[257];
    int channel[2];
    if (pipe(channel)) return 10;
    for (int i=0;i<257;i++) list[i]=(struct pollfd){-1,POLLIN,123};
    list[64].fd=list[65].fd=channel[0];
    list[66]=(struct pollfd){channel[0],0,123};
    list[189].fd=list[255].fd=bells[0];
    if (write(channel[1],"a",1)!=1 || eventfd_write(bells[0],1)) return 11;
    if (poll(list,256,0)!=4) return 12;
    for (int i=0;i<256;i++) {
        if (list[i].events!=(i==66 ? 0 : POLLIN) ||
            list[i].revents!=(list[i].fd<0 || i==66 ? 0 : POLLIN)) return 13;
    }
    eventfd_t n;
    if (eventfd_read(bells[0],&n) || n!=1) return 14;
    close(channel[0]);
    close(channel[1]);
    if (poll(list,256,0)!=3 || list[64].revents!=POLLNVAL ||
        list[65].revents!=POLLNVAL || list[66].revents!=POLLNVAL || list[255].revents) return 15;
    if (poll(list,257,0)!=-1 || errno!=EINVAL) return 16;
    struct timespec bad={0,1000000000};
    if (syscall(SYS_ppoll,0,0,&bad,0,0)!=-1 || errno!=EINVAL) return 17;
    struct timespec zero={0};
    uint64_t mask=0;
    if (syscall(SYS_ppoll,0,0,&zero,&mask,4)!=-1 || errno!=EINVAL) return 18;
    if (syscall(SYS_ppoll,0,1,&zero,0,0)!=-1 || errno!=EFAULT) return 19;
    struct timespec short_wait={0,500000};
    if (syscall(SYS_ppoll,0,0,&short_wait,&mask,8) || short_wait.tv_sec || short_wait.tv_nsec) return 20;
    struct pollfd local={open("/dev/null",O_RDWR),POLLIN|POLLOUT,0};
    if (local.fd<0 || poll(&local,1,0)!=1 || local.revents!=(POLLIN|POLLOUT)) return 21;
    short_wait=(struct timespec){0,500000};
    if (syscall(SYS_ppoll,&local,1,&short_wait,0,0)!=1 ||
        short_wait.tv_sec || short_wait.tv_nsec>500000) return 24;
    close(local.fd);
    if (socketpair(AF_UNIX,SOCK_STREAM,0,channel)) return 22;
    struct pollfd split[]={{channel[0],POLLIN,0},{channel[0],POLLOUT,0},{channel[0],0,0}};
    if (write(channel[1],"b",1)!=1 || poll(split,3,0)!=2 ||
        split[0].revents!=POLLIN || split[1].revents!=POLLOUT || split[2].revents) return 23;
    close(channel[0]);
    close(channel[1]);
    return 0;
}

// Both threads make only clock syscalls while waiting for the other.
// Without a bounded quantum the first reader can starve its peer.
static atomic_int progress[2];
static void *read_clocks(void *arg) {
    int me=(int)(intptr_t)arg;
    struct timespec ts;
    for (int step=1;step<=8;step++) {
        atomic_store(&progress[me],step);
        int reads=0;
        while (atomic_load(&progress[1-me])<step) {
            if (++reads>1000000 || syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&ts)) return (void*)1;
        }
    }
    return NULL;
}

int main(void) {
    pthread_t threads[workers];
    for (int i=0;i<=workers;i++) {
        bells[i]=eventfd(0,EFD_NONBLOCK);
        if (bells[i]<0) return 1;
    }
    int result=check_many();
    if (result) return result;
    for (int i=1;i<=workers;i++)
        if (pthread_create(&threads[i-1],NULL,relay,(void*)(intptr_t)i)) return 2;
    struct timespec begin,end;
    clock_gettime(CLOCK_MONOTONIC,&begin);
    // A short timeout must not pay a full polling slice per idle thread.
    for (int j=0;j<10;j++) if (poll(NULL,0,2)!=0) return 5;
    clock_gettime(CLOCK_MONOTONIC,&end);
    long long idle=(long long)(end.tv_sec-begin.tv_sec)*1000000+(end.tv_nsec-begin.tv_nsec)/1000;
    if (idle<10000) return 6;
    // A renderer reading time frequently must not force every idle
    // poller through a full round for each clock read.
    begin=end;
    for (int i=0;i<2048;i++) {
        struct timespec current;
        if (syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&current) ||
            current.tv_sec<end.tv_sec || (current.tv_sec==end.tv_sec && current.tv_nsec<end.tv_nsec)) return 25;
        end=current;
    }
    long long clocks=(long long)(end.tv_sec-begin.tv_sec)*1000000+(end.tv_nsec-begin.tv_nsec)/1000;
    begin=end;
    for (int j=0;j<rounds;j++)
        if (eventfd_write(bells[workers],1) || !receive(bells[0])) return 3;
    clock_gettime(CLOCK_MONOTONIC,&end);
    for (int i=0;i<workers;i++) {
        void *result;
        if (pthread_join(threads[i],&result) || result) return 4;
    }
    for (int i=0;i<=workers;i++) close(bells[i]);
    void *peer;
    if (pthread_create(&threads[0],NULL,read_clocks,(void*)(intptr_t)1) || read_clocks(NULL) ||
        pthread_join(threads[0],&peer) || peer) return 26;
    printf("PASS poll rounds wakeups=%d idle_us=%lld elapsed_us=%lld clocks_us=%lld\n",rounds*(workers+1),idle,
           (long long)(end.tv_sec-begin.tv_sec)*1000000+(end.tv_nsec-begin.tv_nsec)/1000,clocks);
    return 0;
}
