// Linux recvmsg semantics for a pair of local WebRTC-style datagram sockets.
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int receive(int family, const char *host) {
    struct sockaddr_storage dst={0}, src={0}, peer={0};
    struct sockaddr_in *v4=(struct sockaddr_in *)&dst;
    struct sockaddr_in6 *v6=(struct sockaddr_in6 *)&dst;
    socklen_t size=family==AF_INET ? sizeof(*v4) : sizeof(*v6);
    dst.ss_family=family;
    void *addr=family==AF_INET ? (void *)&v4->sin_addr : (void *)&v6->sin6_addr;
    if(inet_pton(family,host,addr)!=1) return 1;
    src=dst;
    int tx=socket(family,SOCK_DGRAM,0),rx=socket(family,SOCK_DGRAM,0);
    if(tx<0 || rx<0) return 2;
    if(bind(rx,(void *)&dst,size) || bind(tx,(void *)&src,size)) return 3;
    if(getsockname(rx,(void *)&dst,&size) || getsockname(tx,(void *)&src,&size)) return 4;
    char a[2],b[4],control[64];
    struct iovec iov[]={{a,2},{b,4}};
    struct msghdr msg={.msg_name=&peer,.msg_namelen=sizeof(peer),.msg_iov=iov,.msg_iovlen=2,
                        .msg_control=control,.msg_controllen=sizeof(control)};
    if(recvmsg(rx,&msg,MSG_DONTWAIT)!=-1 || errno!=EAGAIN) return 5;
    if(sendto(tx,"sample!",7,0,(void *)&dst,size)!=7) return 6;
    if(recvmsg(rx,&msg,MSG_PEEK)!=6 || msg.msg_flags!=MSG_TRUNC || msg.msg_controllen) return 7;
    if(msg.msg_namelen!=size || memcmp(&peer,&src,size)) return 8;
    if(memcmp(a,"sa",2) || memcmp(b,"mple",4)) return 9;
    msg.msg_namelen=2;
    if(recvmsg(rx,&msg,0)!=6 || msg.msg_namelen!=size) return 10;
    if(recvmsg(rx,&msg,MSG_DONTWAIT)!=-1 || errno!=EAGAIN) return 11;
    close(tx);
    close(rx);
    return 0;
}

int main(void) {
    int rc=receive(AF_INET,"127.0.0.1");
    if(rc) return rc;
    rc=receive(AF_INET6,"::1");
    return rc ? 20+rc : 0;
}
