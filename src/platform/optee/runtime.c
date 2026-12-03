#if defined(KNIX_OPTEE_CORE)
#include <kernel/panic.h>
#include <stddef.h>
#include <stdint.h>
#else
#include <stddef.h>
#include <stdint.h>
#include <tee_internal_api.h>
#endif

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
    // Firmware exports use fixed storage and synchronous entry only.
    if (argc || argv || main_regions || worker_regions) k_panic("unsupported Knix runtime configuration");
}

void k_rt_stop(void) { }

#if !defined(KNIX_OPTEE_CORE)
_Static_assert(sizeof(TEE_Param) == 16 && sizeof(uintptr_t) == 8 && sizeof(size_t) == 8 &&
               offsetof(TEE_Param, memref.buffer) == 0 && offsetof(TEE_Param, memref.size) == 8 &&
               offsetof(TEE_Param, value.a) == 0 && offsetof(TEE_Param, value.b) == 4,
               "K admission parameter layout requires the AArch64 GP ABI");

void k_init(int argc, char **argv);
void k_exit(void);
void knix_tee_read_memory(uint8_t *target, uint64_t source, uint64_t length);

/* OP-TEE runs ELF constructors before TA_CreateEntryPoint and finalizers after destroy. */
static void __attribute__((constructor)) start_admission(void) { k_init(0, NULL); }
static void __attribute__((destructor)) stop_admission(void) { k_exit(); }

void knix_tee_read_memory(uint8_t *target, uint64_t source, uint64_t length) {
    TEE_MemMove(target, (const void *)(uintptr_t)source, length);
}
#endif

_Noreturn void k_panic(const char *message) {
#if defined(KNIX_OPTEE_CORE)
    panic(message);
#else
    (void)message;
    TEE_Panic(TEE_ERROR_BAD_STATE);
    __builtin_unreachable();
#endif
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
