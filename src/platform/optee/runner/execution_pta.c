#include <crypto/crypto.h>
#include <kernel/arch_scall.h>
#include <kernel/pseudo_ta.h>
#include <kernel/user_access.h>
#include <kernel/user_mode_ctx.h>
#include <mm/core_mmu.h>
#include <mm/mobj.h>
#include <mm/vm.h>
#include <stdlib.h>
#include <string.h>

#include "deadline.h"
#include "runner_k.h"

#if !defined(ARM64) || defined(CFG_TA_PAUTH) || defined(CFG_TA_GPROF_SUPPORT)
#error The Knix OP-TEE runner currently requires the AArch64 QEMU firmware profile
#endif

#define RUNNER_UUID { 0x61ad73a8, 0xa0e7, 0x44be, { 0x84, 0x81, 0xab, 0x3e, 0xc2, 0x29, 0x52, 0x65 } }

enum {
    NORMAL_SHARED_READ = 4,
    EXECUTE_IMAGE = 0x100,
    EXECUTE_WITH_IO = 0x101,
    MAX_SEGMENTS = 32,
    INITIAL_STACK_BYTES = 512,
    STACK_PAGES = 4,
    READ = 4, WRITE = 2, EXECUTE = 1,
};

struct segment {
    uint64_t base, size, page_offset, file_offset, file_size, permissions;
};

union mapping {
    struct {
        uint64_t entry, stack_pointer;
        struct segment segments[MAX_SEGMENTS];
    } layout;
    uint64_t words[2 + 6 * MAX_SEGMENTS];
};

struct execution {
    struct user_ta_ctx user;
    struct tee_ta_session session;
    struct guest_deadline deadline;
    union mapping mapping;
    uint8_t stack[INITIAL_STACK_BYTES];
    sl_u8 input;
    sl_u8 output;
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
int32_t knix_tee_copy_to_guest(uint64_t address, sl_u8 bytes);

int32_t knix_tee_copy_from_guest(uint64_t address, sl_u8 bytes) {
    if (bytes.len < 0 || (uint64_t)bytes.len > UINT64_MAX - address)
        return -1;
    return copy_from_user_private(bytes.data, (const void *)address, bytes.len) ? -1 : 0;
}

int32_t knix_tee_copy_to_guest(uint64_t address, sl_u8 bytes) {
    if (bytes.len < 0 || (uint64_t)bytes.len > UINT64_MAX - address)
        return -1;
    return copy_to_user_private((void *)address, bytes.data, bytes.len) ? -1 : 0;
}

static bool guest_syscall(struct thread_scall_regs *regs) {
    struct execution *run = ts_get_current_session()->user_ctx;
    uint64_t frame[] = { regs->x8, regs->x0, regs->x1, regs->x2, regs->x3 };
    uint64_t reply = 0;
    bool resume = false;

    if (!guest_deadline_expired())
        resume = knix_tee_syscall((sl_u64){ frame, ARRAY_SIZE(frame) },
                                  run->input, run->output, (sl_u8){ run->path, sizeof(run->path) },
                                  (sl_u64){ &reply, 1 });

    regs->x0 = reply;
    if (!resume)
        scall_set_sys_return_regs(regs, false, 0);
    return resume;
}

static uint32_t guest_permissions(uint64_t flags) {
    uint32_t prot = TEE_MATTR_PR;

    if (flags & READ)
        prot |= TEE_MATTR_UR;
    if (flags & WRITE)
        prot |= TEE_MATTR_URW | TEE_MATTR_PW;
    if (flags & EXECUTE)
        prot |= TEE_MATTR_UX;
    return prot;
}

static TEE_Result map_zeroed(struct user_mode_ctx *ctx, vaddr_t address, size_t size) {
    struct fobj *pages = fobj_ta_mem_alloc(size / SMALL_PAGE_SIZE);
    struct mobj *object = NULL;
    TEE_Result res = TEE_SUCCESS;

    if (!pages)
        return TEE_ERROR_OUT_OF_MEMORY;
    object = mobj_with_fobj_alloc(pages, NULL, TEE_MATTR_MEM_TYPE_TAGGED);
    fobj_put(pages);
    if (!object)
        return TEE_ERROR_OUT_OF_MEMORY;
    res = vm_map(ctx, &address, size, TEE_MATTR_URW | TEE_MATTR_PRW, 0, object, 0);
    mobj_put(object);
    if (res)
        return res;
    return clear_user((void *)address, size);
}

static TEE_Result enter_guest(struct execution *run, const uint8_t *image, size_t image_size,
                              vaddr_t argument, uint32_t *status) {
    /* AArch64 SVC #0 and BRK #0. The deadline path reads neither guest registers nor stack. */
    static const uint32_t continuation[] = { 0xd4000001, 0xd4200000 };
    struct user_mode_ctx *ctx = &run->user.uctx;
    struct ts_ctx *service = &run->user.ta_ctx.ts_ctx;
    struct ts_session *session = &run->session.ts_sess;
    vaddr_t base = 0;
    vaddr_t stack_top = 0, stack_base = 0, deadline_pc = 0;
    size_t size = 0;
    int64_t count = 0;
    uint8_t entropy[16] = { 0 };
    uint32_t fault = 0, panic_code = 0;
    bool timed_out = false;
    TEE_Result res = crypto_rng_read(entropy, sizeof(entropy));

    if (res)
        return res;
    core_mmu_get_user_va_range(&base, &size);
    deadline_pc = base + size - SMALL_PAGE_SIZE;
    stack_top = deadline_pc - SMALL_PAGE_SIZE;
    stack_base = stack_top - STACK_PAGES * SMALL_PAGE_SIZE;
    count = knix_tee_prepare(
        (sl_u8){ (uint8_t *)image, image_size }, base, stack_base, stack_top,
        (sl_u8){ entropy, sizeof(entropy) }, (sl_u8){ run->stack, sizeof(run->stack) },
        (sl_u64){ run->mapping.words, ARRAY_SIZE(run->mapping.words) });

    if (count <= 0 || count > MAX_SEGMENTS)
        return TEE_ERROR_BAD_FORMAT;
    /* Use OP-TEE's private user-context storage and install Knix's handler on the only guest session. */
    service->ops = &user_ta_ops;
    service->uuid = (TEE_UUID)RUNNER_UUID;
    session->ctx = service;
    session->handle_scall = guest_syscall;
    session->user_ctx = run;
    res = vm_info_init(ctx, service);
    if (res)
        return res;

    ts_push_current_session(session);
    for (int64_t i = 0; i < count; i++) {
        const struct segment *segment = &run->mapping.layout.segments[i];

        res = map_zeroed(ctx, segment->base, segment->size);
        if (res)
            goto cleanup;
        if (segment->file_size) {
            res = copy_to_user_private((void *)(segment->base + segment->page_offset),
                                       image + segment->file_offset, segment->file_size);
            if (res)
                goto cleanup;
        }
        res = vm_set_prot(ctx, segment->base, segment->size, guest_permissions(segment->permissions));
        if (res)
            goto cleanup;
    }
    res = map_zeroed(ctx, stack_base, stack_top - stack_base);
    if (res)
        goto cleanup;
    res = copy_to_user_private((void *)run->mapping.layout.stack_pointer, run->stack,
                               stack_top - run->mapping.layout.stack_pointer);
    if (res)
        goto cleanup;

    res = map_zeroed(ctx, deadline_pc, SMALL_PAGE_SIZE);
    if (res)
        goto cleanup;
    res = copy_to_user_private((void *)deadline_pc, continuation, sizeof(continuation));
    if (res)
        goto cleanup;
    res = vm_set_prot(ctx, deadline_pc, SMALL_PAGE_SIZE, TEE_MATTR_PR | TEE_MATTR_URX);
    if (res)
        goto cleanup;

    res = guest_deadline_start(&run->deadline, deadline_pc, knix_tee_budget_ms());
    if (res)
        goto cleanup;
    *status = thread_enter_user_mode(argument, 0, 0, 0, run->mapping.layout.stack_pointer,
                                     run->mapping.layout.entry, false, &fault, &panic_code);
    timed_out = guest_deadline_stop(&run->deadline);
    thread_user_clear_vfp(ctx);
    if (timed_out)
        res = TEE_ERROR_CANCEL;
    else if (fault)
        res = TEE_ERROR_TARGET_DEAD;

cleanup:
    ts_pop_current_session();
    vm_info_final(ctx);
    return res;
}

static TEE_Result prepare_io(struct execution *run, TEE_Param params[4], bool input, bool output) {
    const size_t input_size = input ? params[1].memref.size : 0;
    const size_t output_size = output ? params[2].memref.size : 0;
    const size_t limit = knix_tee_io_limit();

    if (input_size > limit || (input_size && !params[1].memref.buffer) ||
        output_size > limit || (output_size && !params[2].memref.buffer))
        return TEE_ERROR_BAD_PARAMETERS;
    if (input_size) {
        run->input.data = malloc(input_size);
        if (!run->input.data)
            return TEE_ERROR_OUT_OF_MEMORY;
        memcpy(run->input.data, params[1].memref.buffer, input_size);
        run->input.len = input_size;
    }
    if (output_size) {
        run->output.data = malloc(output_size);
        if (!run->output.data)
            return TEE_ERROR_OUT_OF_MEMORY;
        run->output.len = output_size;
    }
    knix_tee_configure_io(input, output);
    return TEE_SUCCESS;
}

static TEE_Result invoke(void *session __unused, uint32_t command, uint32_t types, TEE_Param params[4]) {
    const bool io = command == EXECUTE_WITH_IO;
    const bool supplied = io || command == EXECUTE_IMAGE;
    const bool input = io && TEE_PARAM_TYPE_GET(types, 1) == TEE_PARAM_TYPE_MEMREF_INPUT;
    const bool output = io && TEE_PARAM_TYPE_GET(types, 2) == TEE_PARAM_TYPE_MEMREF_OUTPUT;
    const unsigned int result_index = io ? 3 : supplied ? 1 : 0;
    const uint8_t *image = NULL;
    size_t image_size = 0;
    uint8_t *snapshot = NULL;
    struct execution *run = NULL;
    TEE_Result res = TEE_SUCCESS;
    uint32_t status = 0;
    vaddr_t argument = 0;

    if (!supplied && command >= ARRAY_SIZE(fixtures))
        return TEE_ERROR_NOT_SUPPORTED;
    if (supplied) {
        const uint32_t expected = io ? TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
            input ? TEE_PARAM_TYPE_MEMREF_INPUT : TEE_PARAM_TYPE_NONE,
            output ? TEE_PARAM_TYPE_MEMREF_OUTPUT : TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_VALUE_OUTPUT) :
            TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_VALUE_OUTPUT,
                            TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);

        if (ts_get_calling_session())
            return TEE_ERROR_ACCESS_DENIED;
        if (types != expected ||
            !params[0].memref.buffer || !params[0].memref.size)
            return TEE_ERROR_BAD_PARAMETERS;
    } else {
        if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT, TEE_PARAM_TYPE_NONE,
                                    TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
            return TEE_ERROR_BAD_PARAMETERS;
        image = fixtures[command].start;
        image_size = (uintptr_t)fixtures[command].end - (uintptr_t)image;
    }
    if (command == NORMAL_SHARED_READ) {
        vaddr_t end = 0;

        core_mmu_get_mem_by_type(MEM_AREA_NSEC_SHM, &argument, &end);
        if (!argument || end <= argument)
            return TEE_ERROR_NOT_SUPPORTED;
    }
    run = calloc(1, sizeof(*run));
    if (!run)
        return TEE_ERROR_OUT_OF_MEMORY;
    /* The pseudo TA uses OP-TEE's serialized invocation mode. */
    k_init(0, NULL);
    if (supplied) {
        image_size = params[0].memref.size;
        if (image_size > (size_t)knix_tee_image_limit()) {
            res = TEE_ERROR_BAD_PARAMETERS;
            goto cleanup;
        }
        snapshot = malloc(image_size);
        if (!snapshot) {
            res = TEE_ERROR_OUT_OF_MEMORY;
            goto cleanup;
        }
        memcpy(snapshot, params[0].memref.buffer, image_size);
        image = snapshot;
    }
    if (io) {
        res = prepare_io(run, params, input, output);
        if (res)
            goto cleanup;
    }
    res = enter_guest(run, image, image_size, argument, &status);

cleanup:
    if (output) {
        const int64_t written = knix_tee_output_size();

        params[2].memref.size = 0;
        if (!res && (written < 0 || written > run->output.len))
            res = TEE_ERROR_BAD_STATE;
        if (!res && written > 0) {
            memcpy(params[2].memref.buffer, run->output.data, written);
            params[2].memref.size = written;
        }
    }
    k_exit();
    free(snapshot);
    free(run->input.data);
    free(run->output.data);
    free(run);
    if (!res) {
        params[result_index].value.a = status;
        params[result_index].value.b = 0;
    }
    return res;
}

pseudo_ta_register(.uuid = RUNNER_UUID, .name = "knix-guest-fixtures", .flags = PTA_DEFAULT_FLAGS,
                   .invoke_command_entry_point = invoke);
