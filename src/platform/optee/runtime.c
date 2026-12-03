#include <tee_internal_api.h>

#include "runtime_version.h"

#define K_START_NAME(version) k_rt_start_##version
#define K_START(version) K_START_NAME(version)

void K_START(KNIX_K_RUNTIME_VERSION)(int argc, char **argv, uint64_t reserve, uint64_t gap,
                                     uint64_t budget, int64_t main_regions, int64_t worker_regions);
void k_rt_stop(void);
_Noreturn void k_panic(const char *message);
_Noreturn void k_abort(int error, const char *file, int line);
_Noreturn void k_idxfail(int64_t index, int64_t length, const char *file, int line);

void K_START(KNIX_K_RUNTIME_VERSION)(int argc, char **argv, uint64_t reserve, uint64_t gap,
                                     uint64_t budget, int64_t main_regions, int64_t worker_regions) {
    (void)reserve;
    (void)gap;
    (void)budget;
    // This TA links only K code with fixed storage and one synchronous entry.
    if (argc || argv || main_regions || worker_regions) TEE_Panic(TEE_ERROR_BAD_STATE);
}

void k_rt_stop(void) { }

_Noreturn void k_panic(const char *message) {
    (void)message;
    TEE_Panic(TEE_ERROR_BAD_STATE);
    __builtin_unreachable();
}

_Noreturn void k_abort(int error, const char *file, int line) {
    (void)error;
    (void)file;
    (void)line;
    k_panic(NULL);
}

_Noreturn void k_idxfail(int64_t index, int64_t length, const char *file, int line) {
    (void)index;
    (void)length;
    k_abort(0, file, line);
}
