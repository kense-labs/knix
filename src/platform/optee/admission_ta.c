#include <tee_internal_api.h>

#include "admission.h"

enum { ADMIT_ELF = 0, MAX_ADMISSION_BYTES = 1024 * 1024 };

TEE_Result TA_CreateEntryPoint(void) { return TEE_SUCCESS; }
void TA_DestroyEntryPoint(void) { }

TEE_Result TA_OpenSessionEntryPoint(uint32_t types, TEE_Param params[4], void **session) {
    (void)params;
    *session = NULL;
    if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
                                TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE)) return TEE_ERROR_BAD_PARAMETERS;
    return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *session) { (void)session; }

TEE_Result TA_InvokeCommandEntryPoint(void *session, uint32_t command, uint32_t types, TEE_Param params[4]) {
    (void)session;
    if (command != ADMIT_ELF) return TEE_ERROR_NOT_SUPPORTED;
    if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_VALUE_OUTPUT,
                                TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE)) return TEE_ERROR_BAD_PARAMETERS;
    size_t length = params[0].memref.size;
    if (length == 0 || length > MAX_ADMISSION_BYTES || !params[0].memref.buffer) return TEE_ERROR_BAD_PARAMETERS;

    void *private_image = TEE_Malloc(length, TEE_MALLOC_FILL_ZERO);
    if (!private_image) return TEE_ERROR_OUT_OF_MEMORY;
    TEE_MemMove(private_image, params[0].memref.buffer, length);
    k_init(0, NULL);
    const uint64_t entry = knix_tee_admit((sl_u8){private_image, (int64_t)length});
    k_exit();
    TEE_Free(private_image);
    if (entry == 0) return TEE_ERROR_BAD_FORMAT;

    params[1].value.a = (uint32_t)(entry >> 32);
    params[1].value.b = (uint32_t)entry;
    return TEE_SUCCESS;
}
