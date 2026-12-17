// Exercise Linux ARM64 use of x18 across page boundaries on Darwin.
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

volatile char span[72*1024*1024];
extern const char plus[], minus_one[];
asm(".section .rodata\n"
    "plus: mov x18,#42\n add x0,x0,x18\n ret\n"
    "minus_one: mov x18,#1\n sub x0,x0,x18\n ret\n"
    ".text\n");

typedef long (*operation)(long);
int main(void) {
    span[sizeof(span)-1]=1;
    size_t n=sysconf(_SC_PAGESIZE);
    int fd=open("/ws/code",O_RDWR|O_CREAT|O_TRUNC,0600);
    if(fd<0 || ftruncate(fd,2*n) || pwrite(fd,plus,12,n)!=12) return 1;
    char *file=mmap(NULL,n,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,n);
    if(file==MAP_FAILED || ((operation)file)(10)!=52 || munmap(file,n)) return 2;
    close(fd);
    for(int pass=0;pass<3;pass++) {
        char *p=mmap(NULL,160*n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if(p==MAP_FAILED) return 3;
        for(int i=0;i<160;i++) memcpy(p+i*n,plus,12);
        if(mprotect(p,160*n,PROT_READ|PROT_EXEC)) return 4;
        for(int i=0;i<160;i++) if(((operation)(p+i*n))(i)!=i+42) return 5;
        char *q=p+80*n;
        if(mmap(q,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0)!=q) return 6;
        memcpy(q,minus_one,12);
        if(mprotect(q,n,PROT_READ|PROT_EXEC) || ((operation)q)(10)!=9) return 7;
        if(((operation)(q-n))(1)!=43 || ((operation)(q+n))(1)!=43) return 8;
        if(munmap(p,160*n)) return 9;
    }
    return 0;
}
