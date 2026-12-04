import std;
import os;

struct Field {
    name: const u8[:],
    expression: const u8[:],
}

fn fields() -> Field[30] {
    return [Field { "EXECUTION_BYTES", "sizeof(struct knix_execution)" },
            Field { "EXECUTION_MEMORY", "offsetof(struct knix_execution, user.uctx)" },
            Field { "EXECUTION_SERVICE", "offsetof(struct knix_execution, user.ta_ctx.ts_ctx)" },
            Field { "EXECUTION_SESSION", "offsetof(struct knix_execution, session.ts_sess)" },
            Field { "SERVICE_OPS", "offsetof(struct ts_ctx, ops)" },
            Field { "SERVICE_UUID", "offsetof(struct ts_ctx, uuid)" },
            Field { "SESSION_CTX", "offsetof(struct ts_session, ctx)" },
            Field { "SESSION_HANDLER", "offsetof(struct ts_session, handle_scall)" },
            Field { "SESSION_USER", "offsetof(struct ts_session, user_ctx)" },
            Field { "NATIVE_INTR", "THREAD_EXCP_NATIVE_INTR" },
            Field { "FOREIGN_INTR", "THREAD_EXCP_FOREIGN_INTR" },
            Field { "FOBJ_REFC", "offsetof(struct fobj, refc)" },
            Field { "FOBJ_OPS", "offsetof(struct fobj, ops)" },
            Field { "FOBJ_FREE", "offsetof(struct fobj_ops, free)" },
            Field { "MOBJ_REFC", "offsetof(struct mobj, refc)" },
            Field { "MOBJ_OPS", "offsetof(struct mobj, ops)" },
            Field { "MOBJ_FREE", "offsetof(struct mobj_ops, free)" },
            Field { "TIMER_NUMBER", "KNIX_OPTEE_SECURE_TIMER_IRQ" },
            Field { "TIMER_FLAGS", "ITRF_TRIGGER_LEVEL" },
            Field { "TIMER_HANDLED", "ITRR_HANDLED" },
            Field { "TIMER_IT", "offsetof(struct itr_handler, it)" },
            Field { "TIMER_PROPERTY", "offsetof(struct itr_handler, flags)" },
            Field { "TIMER_HANDLER", "offsetof(struct itr_handler, handler)" },
            Field { "TIMER_CHIP", "offsetof(struct itr_handler, chip)" },
            Field { "CHIP_OPS", "offsetof(struct itr_chip, ops)" },
            Field { "CHIP_ENABLE", "offsetof(struct itr_ops, enable)" },
            Field { "TIMER_EL0_MODE", "SPSR_64_MODE_EL0" },
            Field { "CORE_COUNT", "CFG_TEE_CORE_NB_CORE" },
            Field { "MALLOC_FLAGS", "MAF_NULL" },
            Field { "CALLOC_FLAGS", "MAF_ZERO_INIT" }];
}

fn parameter_checks() {
    write_stdout("""
        _Static_assert(sizeof(TEE_Param) == 16 && sizeof(uintptr_t) == 8 && sizeof(size_t) == 8,
                       "Knix requires the AArch64 GlobalPlatform parameter layout");
        _Static_assert(offsetof(TEE_Param, memref.buffer) == 0 && offsetof(TEE_Param, memref.size) == 8 &&
                       offsetof(TEE_Param, value.a) == 0 && offsetof(TEE_Param, value.b) == 4 &&
                       __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "Knix parameter fields");
        """);
}

fn core_sdk() {
    // The SDK compiler supplies layout data and registers the K entry points.
    write_stdout("""
        #include <arm.h>
        #include <initcall.h>
        #include <keep.h>
        #include <kernel/arch_scall.h>
        #include <kernel/interrupt.h>
        #include <kernel/pseudo_ta.h>
        #include <kernel/thread.h>
        #include <kernel/user_mode_ctx.h>
        #include <malloc_flags.h>
        #include <mm/core_mmu.h>
        #include <mm/mobj.h>
        #include <platform_config.h>
        #include <stddef.h>
        #include <stdlib.h>

        #if !defined(ARM64) || !defined(CFG_ARM_GICV3) || \
            !defined(KNIX_OPTEE_SECURE_TIMER_IRQ) || \
            defined(CFG_CALLOUT) || defined(CFG_CORE_ASYNC_NOTIF) || defined(CFG_WITH_PAGER) || defined(CFG_NS_VIRTUALIZATION) || \
            defined(CFG_TA_PAUTH) || defined(CFG_TA_GPROF_SUPPORT)
        #error Unsupported Knix OP-TEE execution profile
        #endif

        _Static_assert(KNIX_OPTEE_SECURE_TIMER_IRQ >= 16 && KNIX_OPTEE_SECURE_TIMER_IRQ < 32,
                       "Knix requires a secure timer PPI");
        _Static_assert(SMALL_PAGE_SIZE == 4096, "Knix requires 4 KiB guest pages");
        _Static_assert(MEM_AREA_NSEC_SHM == 14, "Knix shared memory area type");
        _Static_assert(TEE_MATTR_PR == (1U << 4) && TEE_MATTR_PW == (1U << 5) &&
                       TEE_MATTR_UR == (1U << 7) && TEE_MATTR_UW == (1U << 8) &&
                       TEE_MATTR_UX == (1U << 9) && TEE_MATTR_MEM_TYPE_TAGGED == 3, "Knix mapping attributes");
        _Static_assert(TEE_ERROR_BAD_PARAMETERS == 0xffff0006 && TEE_ERROR_BAD_STATE == 0xffff0007 &&
                       TEE_ERROR_BUSY == 0xffff000d && sizeof(vaddr_t) == 8, "Knix memory ABI");
        _Static_assert(offsetof(struct thread_scall_regs, x0) == 16 && offsetof(struct thread_scall_regs, x1) == 24 &&
                       offsetof(struct thread_scall_regs, x2) == 32 && offsetof(struct thread_scall_regs, x3) == 40 &&
                       offsetof(struct thread_scall_regs, x8) == 80, "Knix SVC register layout");
        """);
    parameter_checks();
    write_stdout("""

        struct knix_execution {
            struct user_ta_ctx user;
            struct tee_ta_session session;
        };

        const uint64_t knix_tee_sdk[] = {
        """);
    for field in fields() { write_stdout(str("    ", field.expression, ",\n")); }
    write_stdout("""
        };

        #define RUNNER_UUID {0x61ad73a8, 0xa0e7, 0x44be, {0x84, 0x81, 0xab, 0x3e, 0xc2, 0x29, 0x52, 0x65}}
        const TEE_UUID knix_tee_runner_uuid = RUNNER_UUID;
        struct itr_handler knix_tee_timer_registration __nex_bss;
        uint64_t knix_tee_timer_slots[CFG_TEE_CORE_NB_CORE][2];

        TEE_Result knix_tee_invoke(void *session, uint32_t command, uint32_t types, TEE_Param params[4]);
        TEE_Result knix_tee_register_timer(void);
        enum itr_return knix_tee_timer_interrupt(struct itr_handler *handler);
        DECLARE_KEEP_PAGER(knix_tee_timer_interrupt);
        nex_early_init(knix_tee_register_timer);
        pseudo_ta_register(.uuid = RUNNER_UUID, .name = "knix-guest-fixtures", .flags = PTA_DEFAULT_FLAGS,
                           .invoke_command_entry_point = knix_tee_invoke);
        """);
}

fn main() {
    let argv = args();
    if argv.len != 2 { exit(2); }
    if argv[1] == "admission" {
        write_stdout("#include <stddef.h>\n#include <stdint.h>\n#include <tee_internal_api.h>\n");
        parameter_checks();
    } else if argv[1] == "ta-header" {
        write_stdout("""
            #ifndef KNIX_USER_TA_HEADER_DEFINES_H
            #define KNIX_USER_TA_HEADER_DEFINES_H
            #define TA_UUID {0xec7c55b1, 0xf48f, 0x4129, {0xb1, 0x02, 0x27, 0x95, 0x49, 0x88, 0xf3, 0xbc}}
            #define TA_FLAGS 0
            #define TA_STACK_SIZE (32 * 1024)
            #define TA_DATA_SIZE (1152 * 1024)
            #endif
            """);
    } else if argv[1] == "core" {
        core_sdk();
    } else if argv[1] == "offsets" {
        let table = fields();
        for i in table.len { write_stdout(str("#define KNIX_SDK_", table[i].name, " ", i * 8, "\n")); }
    } else {
        exit(2);
    }
}
