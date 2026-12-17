#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>

int main(void) {
    int sv[2];
    char c;
    if (socketpair(AF_UNIX,SOCK_STREAM,0,sv)) return 1;
    if (shutdown(sv[1],SHUT_RD) || send(sv[1],"C",1,MSG_NOSIGNAL)!=1 || close(sv[1])) return 2;
    if (shutdown(sv[0],SHUT_WR)) { perror("shutdown after peer close"); return 3; }
    if (read(sv[0],&c,1)!=1 || c!='C' || read(sv[0],&c,1)!=0) return 4;
    if (shutdown(sv[0],SHUT_WR) || shutdown(sv[0],SHUT_RDWR) || shutdown(sv[0],SHUT_RD)) return 5;
    if (shutdown(sv[0],3)!=-1 || errno!=EINVAL) return 6;
    close(sv[0]);
    puts("PASS Linux socketpair half-close after peer exit");
}
