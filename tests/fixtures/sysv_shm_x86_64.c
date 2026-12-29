// Run this exact Linux ELF on the native reference and the Windows worker.
#include <errno.h>
#include <stdio.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s (errno=%d)\n", __LINE__, #expr, errno); \
    goto cleanup; \
} } while (0)

int main(void) {
    int failed = 1, removed = 0, status;
    int id = shmget(IPC_PRIVATE, 56, IPC_CREAT | IPC_EXCL | 0600);
    if (id == -1) { perror("shmget"); return 1; }
    struct shmid_ds state;
    volatile int *p = shmat(id, NULL, 0);
    const volatile int *q = (void *)-1;
    REQUIRE(p != (void *)-1 && *p == 0);
    *p = 17;
    q = shmat(id, NULL, SHM_RDONLY);
    REQUIRE(q != (void *)-1 && *q == 17);
    REQUIRE(shmctl(id, IPC_STAT, &state) == 0);
    REQUIRE(state.shm_segsz == 56 && state.shm_nattch == 2);
    REQUIRE((state.shm_perm.mode & 0777) == 0600 && state.shm_cpid == getpid());
    REQUIRE(shmctl(id, IPC_RMID, NULL) == 0);
    removed = 1;
    pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        if (*q != 17) _exit(2);
        *p += 25;
        _exit(0);
    }
    REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    REQUIRE(*p == 42 && *q == 42);
    REQUIRE(shmdt((void *)q) == 0);
    q = (void *)-1;
    REQUIRE(shmdt((void *)p) == 0);
    p = (void *)-1;
    REQUIRE(shmctl(id, IPC_STAT, &state) == -1 && errno == EINVAL);
    puts("shared memory 42");
    failed = 0;
cleanup:
    if (!removed) shmctl(id, IPC_RMID, NULL);
    if (p != (void *)-1) shmdt((void *)p);
    if (q != (void *)-1) shmdt((void *)q);
    return failed;
}
