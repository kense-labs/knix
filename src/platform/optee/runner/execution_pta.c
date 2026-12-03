#include <crypto/crypto.h>
#include <kernel/arch_scall.h>
#include <kernel/pseudo_ta.h>
#include <kernel/user_access.h>
#include <kernel/user_mode_ctx.h>
#include <mm/core_mmu.h>
#include <mm/mobj.h>
#include <mm/vm.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "deadline.h"
#include "runner_k.h"

#if !defined(ARM64) || defined(CFG_TA_PAUTH) || defined(CFG_TA_GPROF_SUPPORT)
#error The Knix OP-TEE runner currently requires the AArch64 QEMU firmware profile
#endif

#define RUNNER_UUID { 0x61ad73a8, 0xa0e7, 0x44be, { 0x84, 0x81, 0xab, 0x3e, 0xc2, 0x29, 0x52, 0x65 } }

enum { NORMAL_SHARED_READ = 4 };

_Static_assert(SMALL_PAGE_SIZE == 4096, "Knix requires 4 KiB guest pages");
_Static_assert(TEE_MATTR_PR == (1U << 4) && TEE_MATTR_PW == (1U << 5) &&
               TEE_MATTR_UR == (1U << 7) && TEE_MATTR_UW == (1U << 8) &&
               TEE_MATTR_UX == (1U << 9), "K OP-TEE mapping attribute bits");
_Static_assert(sizeof(TEE_Param) == 16 && sizeof(uintptr_t) == 8 && sizeof(size_t) == 8 &&
               offsetof(TEE_Param, memref.buffer) == 0 && offsetof(TEE_Param, memref.size) == 8 &&
               offsetof(TEE_Param, value.a) == 0 && offsetof(TEE_Param, value.b) == 4 &&
               sizeof(knix_tee_abi_Parameters_g12) == 4 * sizeof(TEE_Param) &&
               __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "K execution parameter layout");

#define SCALL_OFFSET(reg) (offsetof(struct thread_scall_regs, reg) - offsetof(struct thread_scall_regs, x0))
_Static_assert(offsetof(knix_tee_abi_ScallRegisters_g12, arguments_g) == 0 &&
               SCALL_OFFSET(x1) == 8 && SCALL_OFFSET(x2) == 16 && SCALL_OFFSET(x3) == 24 &&
               offsetof(knix_tee_abi_ScallRegisters_g12, number_g) == SCALL_OFFSET(x8) &&
               sizeof(knix_tee_abi_ScallRegisters_g12) == SCALL_OFFSET(x9), "K AArch64 syscall register layout");
#undef SCALL_OFFSET

struct execution {
    struct user_ta_ctx user;
    struct tee_ta_session session;
    struct guest_deadline deadline;
    const knix_tee_invocation_Invocation_g19 *call;
    uint8_t path[4096];
};

extern const struct ts_ops user_ta_ops;
extern const uint8_t guest_run_start[], guest_run_end[];
extern const uint8_t guest_unmapped_start[], guest_unmapped_end[];
extern const uint8_t guest_code_write_start[], guest_code_write_end[];
extern const uint8_t guest_stack_exec_start[], guest_stack_exec_end[];
extern const uint8_t guest_shared_read_start[], guest_shared_read_end[];
extern const uint8_t guest_cpu_loop_start[], guest_cpu_loop_end[];
extern const uint8_t guest_syscall_loop_start[], guest_syscall_loop_end[];

static const struct fixture {
    const uint8_t *start, *end;
} fixtures[] = {
    { guest_run_start, guest_run_end },
    { guest_unmapped_start, guest_unmapped_end },
    { guest_code_write_start, guest_code_write_end },
    { guest_stack_exec_start, guest_stack_exec_end },
    [NORMAL_SHARED_READ] = { guest_shared_read_start, guest_shared_read_end },
    { guest_cpu_loop_start, guest_cpu_loop_end },
    { guest_syscall_loop_start, guest_syscall_loop_end },
};

int32_t knix_tee_copy_from_guest(uint64_t address, sl_u8 bytes);
TEE_Result knix_tee_copy_to_guest(uint64_t address, sl_u8 bytes);
uint64_t knix_tee_new_mapping(uint64_t count);
void knix_tee_put_mapping(uint64_t mapping);
TEE_Result knix_tee_map_guest(uint64_t address, uint64_t size, uint32_t attributes, uint64_t mapping);
TEE_Result knix_tee_clear_guest(uint64_t address, uint64_t size);
TEE_Result knix_tee_protect_guest(uint64_t address, uint64_t size, uint32_t attributes);
TEE_Result knix_tee_get_entropy(sl_u8 bytes);
void knix_tee_get_user_range(r_u64 base, r_u64 size);
TEE_Result knix_tee_open_context(uint64_t execution);
void knix_tee_close_context(uint64_t execution);
uint64_t knix_tee_new_execution(void);
uint64_t knix_tee_allocate(uint64_t size);
void knix_tee_release(uint64_t address);
void knix_tee_copy_memory(uint64_t target, uint64_t source, uint64_t size);
TEE_Result knix_tee_get_fixture(uint32_t command, r_u64 address, r_u64 size, r_u64 argument);

uint64_t knix_tee_new_execution(void) {
    return (uintptr_t)calloc(1, sizeof(struct execution));
}

uint64_t knix_tee_allocate(uint64_t size) { return (uintptr_t)malloc(size); }

void knix_tee_release(uint64_t address) { free((void *)(uintptr_t)address); }

void knix_tee_copy_memory(uint64_t target, uint64_t source, uint64_t size) {
    memcpy((void *)(uintptr_t)target, (const void *)(uintptr_t)source, size);
}

TEE_Result knix_tee_get_fixture(uint32_t command, r_u64 address, r_u64 size, r_u64 argument) {
    if (command >= ARRAY_SIZE(fixtures))
        return TEE_ERROR_NOT_SUPPORTED;
    if (command == NORMAL_SHARED_READ) {
        vaddr_t start = 0, end = 0;

        core_mmu_get_mem_by_type(MEM_AREA_NSEC_SHM, &start, &end);
        if (!start || end <= start)
            return TEE_ERROR_NOT_SUPPORTED;
        *argument = start;
    }
    *address = (uintptr_t)fixtures[command].start;
    *size = (uintptr_t)fixtures[command].end - *address;
    return TEE_SUCCESS;
}

int32_t knix_tee_copy_from_guest(uint64_t address, sl_u8 bytes) {
    if (bytes.len < 0 || (uint64_t)bytes.len > UINT64_MAX - address)
        return -1;
    return copy_from_user_private(bytes.data, (const void *)address, bytes.len) ? -1 : 0;
}

TEE_Result knix_tee_copy_to_guest(uint64_t address, sl_u8 bytes) {
    if (bytes.len < 0 || (uint64_t)bytes.len > UINT64_MAX - address)
        return TEE_ERROR_BAD_PARAMETERS;
    return copy_to_user_private((void *)address, bytes.data, bytes.len);
}

static sl_u8 memory_slice(const knix_tee_abi_MemoryReference_g12 *memory) {
    return (sl_u8){ (uint8_t *)(uintptr_t)memory->address_g, memory->size_g };
}

static bool guest_syscall(struct thread_scall_regs *regs) {
    struct execution *run = ts_get_current_session()->user_ctx;
    knix_tee_abi_ScallRegisters_g12 frame;
    memcpy(&frame, (const uint8_t *)regs + offsetof(struct thread_scall_regs, x0), sizeof(frame));
    bool resume = knix_tee_syscall(&frame, memory_slice(&run->call->input_g), memory_slice(&run->call->output_g),
                                  (sl_u8){ run->path, sizeof(run->path) }, guest_deadline_counter(), run->deadline.end);

    memcpy(&regs->x0, &frame, sizeof(regs->x0));
    if (!resume)
        scall_set_sys_return_regs(regs, false, 0);
    return resume;
}

TEE_Result knix_tee_protect_guest(uint64_t address, uint64_t size, uint32_t attributes) {
    struct execution *run = ts_get_current_session()->user_ctx;

    return vm_set_prot(&run->user.uctx, address, size, attributes);
}

uint64_t knix_tee_new_mapping(uint64_t count) {
    struct fobj *pages = fobj_ta_mem_alloc(count);
    struct mobj *object = NULL;

    if (!pages)
        return 0;
    object = mobj_with_fobj_alloc(pages, NULL, TEE_MATTR_MEM_TYPE_TAGGED);
    fobj_put(pages);
    return (uintptr_t)object;
}

void knix_tee_put_mapping(uint64_t mapping) { mobj_put((void *)(uintptr_t)mapping); }

TEE_Result knix_tee_map_guest(uint64_t address, uint64_t size, uint32_t attributes, uint64_t mapping) {
    struct execution *run = ts_get_current_session()->user_ctx;
    vaddr_t base = address;
    TEE_Result res = vm_map(&run->user.uctx, &base, size, attributes, 0, (void *)(uintptr_t)mapping, 0);

    return !res && base != address ? TEE_ERROR_BAD_STATE : res;
}

TEE_Result knix_tee_clear_guest(uint64_t address, uint64_t size) {
    return clear_user((void *)address, size);
}

TEE_Result knix_tee_get_entropy(sl_u8 bytes) {
    return crypto_rng_read(bytes.data, bytes.len);
}

void knix_tee_get_user_range(r_u64 base, r_u64 size) {
    vaddr_t start = 0;
    size_t length = 0;

    core_mmu_get_user_va_range(&start, &length);
    *base = start;
    *size = length;
}

TEE_Result knix_tee_open_context(uint64_t execution) {
    struct execution *run = (void *)(uintptr_t)execution;
    struct user_mode_ctx *ctx = &run->user.uctx;
    struct ts_ctx *service = &run->user.ta_ctx.ts_ctx;
    struct ts_session *session = &run->session.ts_sess;
    TEE_Result res = TEE_SUCCESS;

    /* Use OP-TEE's private user-context storage and install Knix's handler on the only guest session. */
    service->ops = &user_ta_ops;
    service->uuid = (TEE_UUID)RUNNER_UUID;
    session->ctx = service;
    session->handle_scall = guest_syscall;
    session->user_ctx = run;
    res = vm_info_init(ctx, service);
    if (!res)
        ts_push_current_session(session);
    return res;
}

void knix_tee_close_context(uint64_t execution) {
    struct execution *run = (void *)(uintptr_t)execution;

    ts_pop_current_session();
    vm_info_final(&run->user.uctx);
}

static TEE_Result enter_guest(const knix_tee_invocation_Invocation_g19 *call,
                              const knix_tee_guest_GuestEntry_g14 *entry, uint32_t *status) {
    struct execution *run = (void *)(uintptr_t)call->execution_g;
    uint32_t fault = 0, panic_code = 0;
    uint64_t counter = 0;
    TEE_Result res = guest_deadline_start(&run->deadline, entry->deadline_pc_g);

    if (res)
        return res;
    run->call = call;
    *status = thread_enter_user_mode(call->argument_g, 0, 0, 0, entry->stack_pointer_g,
                                     entry->program_counter_g, false, &fault, &panic_code);
    counter = guest_deadline_stop(&run->deadline);
    thread_user_clear_vfp(&run->user.uctx);
    return knix_tee_finish(counter, run->deadline.end, fault != 0);
}

static TEE_Result invoke(void *session __unused, uint32_t command, uint32_t types, TEE_Param params[4]) {
    knix_tee_abi_Parameters_g12 arguments;
    knix_tee_invocation_Invocation_g19 call;
    knix_tee_guest_GuestEntry_g14 entry;
    TEE_Result res = TEE_SUCCESS;
    uint32_t status = 0;

    /* The pseudo TA uses OP-TEE's serialized invocation mode. */
    memcpy(&arguments, params, sizeof(arguments));
    k_init(0, NULL);
    res = knix_tee_prepare(command, types, ARRAY_SIZE(fixtures), ts_get_calling_session() != NULL,
                           &arguments, &call);
    if (!res)
        res = knix_tee_stage(&call, memory_slice(&call.image_g), &entry);
    /* Enter S-EL0 between K exports so the guest SVC handler can call back into K. */
    if (!res)
        res = enter_guest(&call, &entry, &status);
    res = knix_tee_complete(&call, &arguments, res, status);
    k_exit();
    memcpy(params, &arguments, sizeof(arguments));
    return res;
}

pseudo_ta_register(.uuid = RUNNER_UUID, .name = "knix-guest-fixtures", .flags = PTA_DEFAULT_FLAGS,
                   .invoke_command_entry_point = invoke);
