#include <kernel/arch_scall.h>
#include <kernel/pseudo_ta.h>
#include <kernel/thread.h>
#include <kernel/user_mode_ctx.h>
#include <mm/core_mmu.h>
#include <mm/mobj.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "runner_k.h"

#if !defined(ARM64) || defined(CFG_TA_PAUTH) || defined(CFG_TA_GPROF_SUPPORT)
#error The Knix OP-TEE runner currently requires the AArch64 QEMU firmware profile
#endif

#define RUNNER_UUID { 0x61ad73a8, 0xa0e7, 0x44be, { 0x84, 0x81, 0xab, 0x3e, 0xc2, 0x29, 0x52, 0x65 } }

_Static_assert(SMALL_PAGE_SIZE == 4096, "Knix requires 4 KiB guest pages");
_Static_assert(MEM_AREA_NSEC_SHM == 14, "K OP-TEE shared memory area type");
_Static_assert(TEE_MATTR_PR == (1U << 4) && TEE_MATTR_PW == (1U << 5) &&
               TEE_MATTR_UR == (1U << 7) && TEE_MATTR_UW == (1U << 8) &&
               TEE_MATTR_UX == (1U << 9) && TEE_MATTR_MEM_TYPE_TAGGED == 3, "K OP-TEE mapping attribute bits");
_Static_assert(sizeof(sl_u8) == 16 && offsetof(sl_u8, data) == 0 && offsetof(sl_u8, len) == 8,
               "K byte slices use two AArch64 argument registers");
_Static_assert(TEE_ERROR_BAD_PARAMETERS == 0xffff0006 && TEE_ERROR_BAD_STATE == 0xffff0007 &&
               TEE_ERROR_BUSY == 0xffff000d,
               "K OP-TEE memory errors");
_Static_assert(sizeof(vaddr_t) == 8 && sizeof(size_t) == 8, "K OP-TEE virtual memory ABI");
_Static_assert(sizeof(TEE_Param) == 16 && sizeof(uintptr_t) == 8 && sizeof(size_t) == 8 &&
               offsetof(TEE_Param, memref.buffer) == 0 && offsetof(TEE_Param, memref.size) == 8 &&
               offsetof(TEE_Param, value.a) == 0 && offsetof(TEE_Param, value.b) == 4 &&
               sizeof(knix_tee_abi_Parameters_g12) == 4 * sizeof(TEE_Param) &&
               __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "K execution parameter layout");

struct execution {
    struct user_ta_ctx user;
    struct tee_ta_session session;
    const knix_tee_invocation_Invocation_g19 *call;
};

extern const struct ts_ops user_ta_ops;

void knix_tee_put_pages(uint64_t pages);
void knix_tee_put_mapping(uint64_t mapping);
void knix_tee_bind_context(uint64_t execution, r_u64 memory, r_u64 service, r_u64 session);
uint64_t knix_tee_new_execution(void);
#if defined(ENABLE_MDBG)
uint64_t knix_tee_allocate(uint64_t size);
#endif
uint64_t knix_tee_new_execution(void) {
    return (uintptr_t)calloc(1, sizeof(struct execution));
}

#if defined(ENABLE_MDBG)
uint64_t knix_tee_allocate(uint64_t size) { return (uintptr_t)malloc(size); }
#endif

static sl_u8 memory_slice(const knix_tee_abi_MemoryReference_g12 *memory) {
    return (sl_u8){ (uint8_t *)(uintptr_t)memory->address_g, memory->size_g };
}

static bool guest_syscall(struct thread_scall_regs *regs) {
    struct execution *run = ts_get_current_session()->user_ctx;
    bool resume = knix_tee_syscall(regs->x8, &regs->x0, regs->x1, regs->x2, regs->x3,
                                  memory_slice(&run->call->input_g), memory_slice(&run->call->output_g),
                                  memory_slice(&run->call->path_g), run->call->deadline_g.end_g);

    if (!resume)
        scall_set_sys_return_regs(regs, false, 0);
    return resume;
}

void knix_tee_put_pages(uint64_t pages) { fobj_put((void *)(uintptr_t)pages); }

void knix_tee_put_mapping(uint64_t mapping) { mobj_put((void *)(uintptr_t)mapping); }

void knix_tee_bind_context(uint64_t execution, r_u64 memory, r_u64 service_address, r_u64 session_address) {
    struct execution *run = (void *)(uintptr_t)execution;
    struct ts_ctx *service = &run->user.ta_ctx.ts_ctx;
    struct ts_session *session = &run->session.ts_sess;

    /* Use OP-TEE's private user-context storage and install Knix's handler on the only guest session. */
    service->ops = &user_ta_ops;
    service->uuid = (TEE_UUID)RUNNER_UUID;
    session->ctx = service;
    session->handle_scall = guest_syscall;
    session->user_ctx = run;
    *memory = (uintptr_t)&run->user.uctx;
    *service_address = (uintptr_t)service;
    *session_address = (uintptr_t)session;
}

static TEE_Result invoke(void *session __unused, uint32_t command, uint32_t types, TEE_Param params[4]) {
    knix_tee_abi_Parameters_g12 arguments;
    knix_tee_invocation_Invocation_g19 call;
    knix_tee_guest_GuestEntry_g14 entry;
    TEE_Result res = TEE_SUCCESS;
    uint32_t status = 0;
    uint32_t fault = 0;

    /* The pseudo TA uses OP-TEE's serialized invocation mode. */
    memcpy(&arguments, params, sizeof(arguments));
    k_init(0, NULL);
    res = knix_tee_prepare(command, types, ts_get_calling_session() != NULL,
                           &arguments, &call, &entry, THREAD_EXCP_NATIVE_INTR, THREAD_EXCP_FOREIGN_INTR);
    /* Enter S-EL0 between K exports so the guest SVC handler can call back into K. */
    if (!res) {
        struct execution *run = (void *)(uintptr_t)call.execution_g;
        uint32_t panic_code = 0;

        run->call = &call;
        status = thread_enter_user_mode(call.argument_g, 0, 0, 0, entry.stack_pointer_g,
                                        entry.program_counter_g, false, &fault, &panic_code);
    }
    res = knix_tee_complete(&call, &arguments, res, status, fault != 0);
    k_exit();
    memcpy(params, &arguments, sizeof(arguments));
    return res;
}

pseudo_ta_register(.uuid = RUNNER_UUID, .name = "knix-guest-fixtures", .flags = PTA_DEFAULT_FLAGS,
                   .invoke_command_entry_point = invoke);
