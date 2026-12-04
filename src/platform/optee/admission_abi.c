#include <stddef.h>
#include <stdint.h>
#include <tee_internal_api.h>

_Static_assert(sizeof(TEE_Param) == 16 && sizeof(uintptr_t) == 8 && sizeof(size_t) == 8 &&
               offsetof(TEE_Param, memref.buffer) == 0 && offsetof(TEE_Param, memref.size) == 8 &&
               offsetof(TEE_Param, value.a) == 0 && offsetof(TEE_Param, value.b) == 4,
               "K admission parameter layout requires the AArch64 GP ABI");
