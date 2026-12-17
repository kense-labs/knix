#define _GNU_SOURCE
#include <sys/inotify.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d %s errno=%d\n",__LINE__,#x,errno); return 1; } } while(0)
int main(void) {
    int fd=inotify_init1(IN_CLOEXEC|IN_NONBLOCK);
    CHECK(fd>=0);
    int wd=inotify_add_watch(fd,"/work",IN_CREATE|IN_CLOSE_WRITE|IN_MODIFY|IN_MOVE|IN_DELETE);
    CHECK(wd>0);
    int ep=epoll_create1(0);
    struct epoll_event e={.events=EPOLLIN,.data.fd=fd};
    CHECK(ep>=0 && epoll_ctl(ep,EPOLL_CTL_ADD,fd,&e)==0);
    int alias=dup(fd);
    CHECK(alias>=0 && close(fd)==0);
    fd=alias;
    char buf[2048] __attribute__((aligned(8)));
    CHECK(read(fd,buf,sizeof buf)==-1 && errno==EAGAIN);
    int f=open("/work/notify.tmp",O_CREAT|O_EXCL|O_WRONLY,0600);
    CHECK(f>=0 && write(f,"abc",3)==3 && close(f)==0);
    CHECK(rename("/work/notify.tmp","/work/notify.txt")==0);
    CHECK(unlink("/work/notify.txt")==0);
    CHECK(inotify_rm_watch(fd,wd)==0);
    CHECK(epoll_wait(ep,&e,1,100)==1);
    int available=0;
    CHECK(ioctl(fd,FIONREAD,&available)==0 && available>0);
    CHECK(read(fd,buf,16)==-1 && errno==EINVAL);
    unsigned expected[]={IN_CREATE,IN_MODIFY,IN_CLOSE_WRITE,IN_MOVED_FROM,IN_MOVED_TO,IN_DELETE,IN_IGNORED};
    int count=0;
    unsigned cookie=0;
    while(count<7) {
        int n=read(fd,buf,sizeof buf);
        CHECK(n>0);
        for(int off=0;off<n;) {
            struct inotify_event *ev=(void*)(buf+off);
            CHECK(count<7 && ev->wd==wd && ev->mask==expected[count]);
            if(count<6) CHECK(ev->len && !strcmp(ev->name,count<4?"notify.tmp":"notify.txt"));
            if(count==3) cookie=ev->cookie;
            if(count==4) CHECK(cookie && cookie==ev->cookie);
            off+=sizeof(*ev)+ev->len;
            count++;
        }
    }
    CHECK(epoll_wait(ep,&e,1,0)==0);
    CHECK(inotify_rm_watch(fd,wd)==-1 && errno==EINVAL);
    const char *old="/work/notify.old", *dest="/work/notify.new";
    f=open(old,O_CREAT|O_EXCL|O_WRONLY,0600);
    CHECK(f>=0);
    wd=inotify_add_watch(fd,old,IN_MOVE_SELF|IN_DELETE_SELF);
    CHECK(wd>0 && inotify_add_watch(fd,old,IN_MASK_ADD|IN_MODIFY)==wd);
#ifdef IN_MASK_CREATE
    CHECK(inotify_add_watch(fd,old,IN_MASK_CREATE|IN_MODIFY)==-1 && errno==EEXIST);
#endif
    CHECK(rename(old,dest)==0 && write(f,"x",1)==1 && close(f)==0);
    CHECK(unlink(dest)==0);
    unsigned direct[]={IN_MOVE_SELF,IN_MODIFY,IN_DELETE_SELF,IN_IGNORED};
    for (int i=0;i<4;i++) {
        struct inotify_event ev;
        CHECK(read(fd,&ev,sizeof ev)==sizeof ev);
        CHECK(ev.wd==wd && ev.mask==direct[i] && !ev.len);
    }
    wd=inotify_add_watch(fd,"/work",IN_CREATE|IN_ONESHOT);
    CHECK(wd>0);
    f=open(old,O_CREAT|O_EXCL|O_WRONLY,0600);
    CHECK(f>=0 && close(f)==0);
    CHECK(read(fd,buf,sizeof buf)==48);
    CHECK(((struct inotify_event*)buf)->mask==IN_CREATE);
    CHECK(((struct inotify_event*)(buf+32))->mask==IN_IGNORED);
    wd=inotify_add_watch(fd,old,IN_OPEN|IN_CLOSE_NOWRITE);
    CHECK(wd>0);
    for(int i=0;i<1024;i++) {
        f=open(old,O_RDONLY);
        CHECK(f>=0 && close(f)==0);
    }
    int total=0, overflow=0, n;
    while((n=read(fd,buf,sizeof buf))>0) {
        CHECK(n%16==0);
        for(int off=0;off<n;off+=16) {
            struct inotify_event *ev=(void*)(buf+off);
            if(ev->mask==IN_Q_OVERFLOW) { CHECK(ev->wd==-1); overflow++; }
            else { CHECK(ev->wd==wd); total++; }
        }
    }
    CHECK(errno==EAGAIN && total>0 && (total==2048 || overflow==1));
    CHECK(unlink(old)==0);
    CHECK(close(fd)==0 && close(ep)==0);
    puts("PASS Linux file notifications");
}
