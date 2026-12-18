"""Exercise AArch64 record locks against a real conflicting host process."""
import fcntl
from pathlib import Path
import tempfile

from darwin_e2e import compile_c, run_knix

with tempfile.TemporaryDirectory() as tmp:
    work=Path(tmp)
    program=compile_c(r"""
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
int main(int argc,char **argv) {
    int fd=open("/work/state",O_RDWR);
    if (fd<0) return 1;
    struct flock lock={.l_type=F_WRLCK,.l_whence=SEEK_SET,.l_start=(1LL<<33)+1,.l_len=2};
    if (fcntl(fd,F_GETLK,&lock)<0) return 2;
    if (argc>1) {
        if (lock.l_type!=F_RDLCK || lock.l_whence!=SEEK_SET || lock.l_start!=(1LL<<33) ||
            lock.l_len!=4 || lock.l_pid<=0) return 3;
        lock.l_type=F_WRLCK;
        if (fcntl(fd,F_SETLK,&lock)!=-1 || (errno!=EAGAIN && errno!=EACCES)) return 4;
        lock.l_start+=4;
    } else if (lock.l_type!=F_UNLCK) return 5;
    lock.l_type=F_WRLCK;
    if (fcntl(fd,F_SETLK,&lock)<0) return 6;
    lock.l_type=F_UNLCK;
    if (fcntl(fd,F_SETLKW,&lock)<0) return 7;
    return close(fd);
}
""", work/"locks.elf")
    args=["run","--rw",str(work),"--",str(program)]
    with (work/"state").open("w+b") as state:
        fcntl.lockf(state,fcntl.LOCK_SH,4,1<<33)
        _,result=run_knix(args+["conflict"])
        assert result.returncode==0,result
        fcntl.lockf(state,fcntl.LOCK_UN,4,1<<33)
        _,result=run_knix(args)
        assert result.returncode==0,result
    print("PASS Darwin F_GETLK, F_SETLK, F_SETLKW and 64-bit conflicting ranges")
