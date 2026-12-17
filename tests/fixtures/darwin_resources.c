#define _GNU_SOURCE
#include <sched.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/syscall.h>
#include <string.h>
#include <unistd.h>

static char buf[65536];
static int contents(const char *path) {
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0 || st.st_size >= sizeof buf ||
        open(path, O_WRONLY) >= 0) return 0;
    size_t n = 0;
    ssize_t bytes;
    while (n + 37 < sizeof buf && (bytes = read(fd,buf+n,37)) > 0) n += bytes;
    buf[n] = 0;
    return !close(fd) && n == st.st_size;
}

int main(int argc, char **argv) {
    unsigned long base = syscall(SYS_brk,0);
    unsigned long end = base + 300UL * 1024 * 1024;
    unsigned long grown = syscall(SYS_brk,end);
    if (argc == 2 && !strcmp(argv[1],"limited")) return grown == base ? 0 : 12;
    if (grown != end) return 13;
    volatile unsigned char *last = (volatile unsigned char *)(end-1);
    *last = 42;
    if (syscall(SYS_brk,base) != base || syscall(SYS_brk,end) != end || *last != 0 ||
        syscall(SYS_brk,base) != base) return 14;
    cpu_set_t cpus;
    struct sysinfo info;
    if (sched_getaffinity(0,sizeof cpus,&cpus)) return 1;
    int count = CPU_COUNT(&cpus);
    if (count <= 0 || count != sysconf(_SC_NPROCESSORS_ONLN)) return 2;
    for (int i=0; i<count; ++i) if (!CPU_ISSET(i,&cpus)) return 3;
    char expected[128];
    if (count == 1) strcpy(expected,"0\n");
    else snprintf(expected,sizeof expected,"0-%d\n",count-1);
    const char *paths[]={"/sys/devices/system/cpu/possible","/sys/devices/system/cpu/present",
                         "/sys/devices/system/cpu/online"};
    for (int i=0;i<3;i++) if (!contents(paths[i]) || strcmp(buf,expected)) return 4+i;
    if (!contents("/proc/cpuinfo")) return 7;
    const char *next = buf;
    for (int i=0;i<count;++i) {
        snprintf(expected,sizeof expected,"processor\t: %d\n",i);
        next = strstr(next,expected);
        if (!next) return 8;
        next += strlen(expected);
    }
    if (sysinfo(&info) || !info.mem_unit || !info.totalram) return 9;
    if (!contents("/proc/meminfo")) return 10;
    unsigned long total,free,available;
    if (sscanf(buf,"MemTotal: %lu kB\nMemFree: %lu kB\nMemAvailable: %lu kB",
               &total,&free,&available) != 3 || total*1024 != info.totalram*info.mem_unit ||
        free > available || available > total) return 11;
    printf("%d %lu %lu\n",count,info.totalram*info.mem_unit,info.freeram*info.mem_unit);
    return 0;
}
