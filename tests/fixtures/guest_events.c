#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/eventfd.h>
#include <unistd.h>

static void *wake(void *p) {
    return (void *)(long)eventfd_write(*(int *)p,5);
}

static void *pipe_wake(void *p) {
    usleep(2000);
    return (void *)(long)(write(*(int*)p,"K",1)!=1);
}

int main(void) {
    int ep=epoll_create1(EPOLL_CLOEXEC), fd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    struct epoll_event e={.events=EPOLLIN|EPOLLONESHOT,.data.u64=0xabcdef1234567890ULL}, got[2];
    if (ep<0 || fd<0 || epoll_ctl(ep,EPOLL_CTL_ADD,fd,&e)) return 1;
    if (epoll_ctl(ep,EPOLL_CTL_ADD,fd,&e)!=-1 || errno!=EEXIST) return 2;
    if (epoll_wait(ep,got,2,0)!=0) return 3;
    pthread_t tid;
    if (pthread_create(&tid,NULL,wake,&fd)) return 4;
    if (epoll_wait(ep,got,2,250)!=1 || got[0].events!=EPOLLIN || got[0].data.u64!=e.data.u64) return 5;
    if (pthread_join(tid,NULL) || epoll_wait(ep,got,2,0)!=0) return 6;
    e.events=EPOLLIN|EPOLLET;
    if (epoll_ctl(ep,EPOLL_CTL_MOD,fd,&e) || epoll_wait(ep,got,2,0)!=1 || epoll_wait(ep,got,2,0)!=0) return 7;
    if (eventfd_write(fd,3) || epoll_wait(ep,got,2,0)!=1) return 8;
    eventfd_t n;
    if (eventfd_read(fd,&n) || n!=8 || eventfd_read(fd,&n)!=-1 || errno!=EAGAIN) return 9;
    int pair[2];
    e.events=EPOLLIN;
    if (pipe(pair) || epoll_ctl(ep,EPOLL_CTL_ADD,pair[0],&e) || write(pair[1],"k",1)!=1) return 10;
    if (epoll_wait(ep,got,2,100)!=1 || epoll_wait(ep,got,2,0)!=1) return 11;
    if (epoll_ctl(ep,EPOLL_CTL_DEL,pair[0],NULL) || epoll_wait(ep,got,2,3)!=0) return 12;
    if (eventfd_write(fd,1) || close(fd)) return 13;
    int newfd=eventfd(1,EFD_NONBLOCK);
    if (newfd!=fd || epoll_wait(ep,got,2,0)!=0) return 14;
    struct pollfd pf={newfd,POLLIN,0};
    if (poll(&pf,1,0)!=1 || pf.revents!=POLLIN) return 15;
    int p[2];
    char b;
    if (pipe2(p,O_NONBLOCK) || read(p[0],&b,1)!=-1 || errno!=EAGAIN) return 16;
    if (fcntl(p[0],F_SETFL,0) || pthread_create(&tid,NULL,pipe_wake,&p[1])) return 17;
    if (read(p[0],&b,1)!=1 || b!='K' || pthread_join(tid,NULL)) return 18;
    int alias=fcntl(newfd,F_DUPFD_CLOEXEC,0), queue=dup(ep);
    if (alias<0 || queue<0 || fcntl(alias,F_GETFD)!=FD_CLOEXEC ||
        epoll_ctl(ep,EPOLL_CTL_ADD,newfd,&e) || close(ep) || close(newfd)) return 19;
    if (epoll_wait(queue,got,2,10)!=1 || eventfd_read(alias,&n) || n!=1) return 20;
    int second=dup(alias);
    if (second<0 || eventfd_write(second,7) || eventfd_read(alias,&n) || n!=7) return 21;
    if (close(alias) || eventfd_write(second,2) || epoll_wait(queue,got,2,10)!=1) return 22;
    if (close(second) || epoll_wait(queue,got,2,0)!=0) return 23;
    fd_set set;
    struct timespec delay={0,250000000};
    FD_ZERO(&set);
    FD_SET(p[0],&set);
    if (pthread_create(&tid,NULL,pipe_wake,&p[1])) return 24;
    if (pselect(p[0]+1,&set,NULL,NULL,&delay,NULL)!=1 || !FD_ISSET(p[0],&set) ||
        read(p[0],&b,1)!=1 || b!='K' || pthread_join(tid,NULL)) return 25;
    int counter=eventfd(0,EFD_NONBLOCK);
    if (counter<0 || pthread_create(&tid,NULL,wake,&counter)) return 26;
    FD_ZERO(&set);
    FD_SET(counter,&set);
    if (pselect(counter+1,&set,NULL,NULL,&delay,NULL)!=1 || !FD_ISSET(counter,&set) ||
        eventfd_read(counter,&n) || n!=5 || pthread_join(tid,NULL)) return 27;
    puts("PASS event loop");
    return 0;
}
