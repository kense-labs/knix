// Validate only the guest's own fixed device and loopback model.
#include <errno.h>
#include <ifaddrs.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc,char **argv) {
    int loopback=argc>1 && strcmp(argv[1],"restricted");
    int online=argc>1 && strcmp(argv[1],"loopback");
    int monitor=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_KOBJECT_UEVENT);
    struct sockaddr_nl peer={.nl_family=AF_NETLINK,.nl_groups=2};
    int one=1;
    if (monitor<0 || setsockopt(monitor,SOL_SOCKET,SO_PASSCRED,&one,sizeof one) ||
        bind(monitor,(void*)&peer,sizeof peer)) return 1;
    struct pollfd poller={monitor,POLLIN,0};
    char buf[512];
    if (poll(&poller,1,0)!=0 || recv(monitor,buf,sizeof buf,0)!=-1 || errno!=EAGAIN) return 2;
    socklen_t size=sizeof peer;
    if (getsockname(monitor,(void*)&peer,&size) || size!=12 || !peer.nl_pid ||
        peer.nl_groups!=2 || peer.nl_family!=AF_NETLINK) return 3;
    if (send(monitor,"x",1,0)!=-1 || errno!=EPERM || close(monitor)) return 4;

    int fd=socket(AF_NETLINK,SOCK_DGRAM,NETLINK_ROUTE);
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    int copy=dup(fd);
    if (fd<0 || copy<0 || bind(fd,(void*)&kernel,sizeof kernel) ||
        getsockname(copy,(void*)&peer,&size) || !peer.nl_pid) return 5;
    if (close(fd)) return 6;
    int other=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    if (other<0 || bind(other,(void*)&peer,sizeof peer)!=-1 || errno!=EADDRINUSE ||
        bind(other,(void*)&kernel,sizeof kernel) || close(other)) return 17;
    struct { struct nlmsghdr h; struct rtgenmsg gen; } query={
        .h={.nlmsg_len=NLMSG_LENGTH(1),.nlmsg_type=RTM_GETLINK,
            .nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP,.nlmsg_seq=919}
    };
    if (sendto(copy,&query,sizeof query,0,(void*)&peer,sizeof peer)!=-1 || errno!=EPERM) return 18;
    if (sendto(copy,&query,sizeof query,0,(void*)&kernel,sizeof kernel)!=sizeof query) return 7;
    struct iovec vec={buf,sizeof buf};
    struct sockaddr_nl source={0};
    struct msghdr msg={.msg_iov=&vec,.msg_iovlen=1,.msg_name=&source,.msg_namelen=sizeof source};
    int n=recvmsg(copy,&msg,0);
    if (n<=0 || msg.msg_namelen!=12 || source.nl_family!=AF_NETLINK || source.nl_pid) return 8;
    int done=0,links=0;
    for (struct nlmsghdr *h=(void*)buf;NLMSG_OK(h,n);h=NLMSG_NEXT(h,n)) {
        if (h->nlmsg_seq!=919 || h->nlmsg_pid!=peer.nl_pid || done) return 9;
        if (h->nlmsg_type==NLMSG_DONE) done++;
        else if (h->nlmsg_type==RTM_NEWLINK) links++;
        else return 10;
    }
    if (done!=1 || links!=loopback+online) return 11;
    for (int i=1;i<=3;i++) {
        struct ifreq req={.ifr_ifindex=i};
        int found=ioctl(copy,SIOCGIFNAME,&req);
        if ((i==1 && loopback) || (i==2 && online)) {
            if (found || strcmp(req.ifr_name,i==1?"lo":"knix0")) return 20;
            req.ifr_ifindex=0;
            if (ioctl(copy,SIOCGIFINDEX,&req) || req.ifr_ifindex!=i) return 21;
        } else if (found!=-1 || errno!=ENODEV) return 22;
    }
    if (close(copy)) return 23;

    struct ifaddrs *list=NULL;
    if (getifaddrs(&list)) return 12;
    int v4=0,v6=0,egress=0;
    for (struct ifaddrs *p=list;p;p=p->ifa_next) {
        if (online && !strcmp(p->ifa_name,"knix0")) {
            if (p->ifa_addr && p->ifa_addr->sa_family==AF_INET) {
                if (((struct sockaddr_in*)p->ifa_addr)->sin_addr.s_addr!=htonl(0xc0000201)) return 19;
                egress++;
            }
            continue;
        }
        if (!loopback || strcmp(p->ifa_name,"lo")) return 13;
        if (!p->ifa_addr) continue;
        if (p->ifa_addr->sa_family==AF_INET) {
            if (((struct sockaddr_in*)p->ifa_addr)->sin_addr.s_addr!=htonl(INADDR_LOOPBACK)) return 14;
            v4++;
        } else if (p->ifa_addr->sa_family==AF_INET6) {
            if (!IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6*)p->ifa_addr)->sin6_addr)) return 15;
            v6++;
        }
    }
    freeifaddrs(list);
    return v4==loopback && v6==loopback && egress==online ? 0 : 16;
}
