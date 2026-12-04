import os;
import std;

fn emit_native_branch(name: const u8[:], target: const u8[:]) {
    write_stdout(str(".p2align 2\n.global ", name, "\n.type ", name, ", %function\n", name,
                     ":\n    b ", target, "\n.size ", name, ", .-", name, "\n"));
}

fn emit_core_memory_bindings() {
    write_stdout("#if defined(KNIX_OPTEE_CORE)\n.text\n#if !defined(ENABLE_MDBG)\n");
    emit_native_branch("knix_tee_allocate", "malloc");
    write_stdout("#endif\n");
    emit_native_branch("knix_tee_release", "free");
    emit_native_branch("knix_tee_copy_memory", "memcpy");
    emit_native_branch("knix_tee_read_snapshot", "memcpy");
    emit_native_branch("knix_tee_clear_guest", "clear_user");
    emit_native_branch("knix_tee_get_entropy", "crypto_rng_read");
    emit_native_branch("knix_tee_copy_to_private", "copy_to_user_private");
    write_stdout("#if defined(CFG_PAGED_USER_TA)\n");
    emit_native_branch("knix_tee_allocate_pages", "fobj_rw_paged_alloc");
    write_stdout("#else\n");
    emit_native_branch("knix_tee_allocate_pages", "fobj_sec_mem_alloc");
    write_stdout("#endif\n");
    write_stdout("""
        .p2align 2
        .global knix_tee_fixture_bounds
        .type knix_tee_fixture_bounds, %function
        knix_tee_fixture_bounds:
            adrp x3, knix_tee_fixture_payload
            add x3, x3, :lo12:knix_tee_fixture_payload
            str x3, [x0]
            adrp x3, knix_tee_fixture_records
            add x3, x3, :lo12:knix_tee_fixture_records
            str x3, [x1]
            adrp x3, knix_tee_fixture_records_end
            add x3, x3, :lo12:knix_tee_fixture_records_end
            str x3, [x2]
            ret
        .size knix_tee_fixture_bounds, .-knix_tee_fixture_bounds

        .p2align 2
        .global knix_tee_clear_user_vfp
        .type knix_tee_clear_user_vfp, %function
        knix_tee_clear_user_vfp:
        #if defined(CFG_WITH_VFP)
            b thread_user_clear_vfp
        #else
            ret
        #endif
        .size knix_tee_clear_user_vfp, .-knix_tee_clear_user_vfp

        .p2align 2
        .global knix_tee_copy_from_private
        .type knix_tee_copy_from_private, %function
        knix_tee_copy_from_private:
            // Convert (slice.data, slice.len, address) to (destination, source, length).
            mov x3, x1
            mov x1, x2
            mov x2, x3
            b copy_from_user_private
        .size knix_tee_copy_from_private, .-knix_tee_copy_from_private

        .p2align 2
        .global knix_tee_timer_frequency
        .type knix_tee_timer_frequency, %function
        knix_tee_timer_frequency:
            mrs x0, cntfrq_el0
            ret
        .size knix_tee_timer_frequency, .-knix_tee_timer_frequency

        .p2align 2
        .global knix_tee_timer_counter
        .type knix_tee_timer_counter, %function
        knix_tee_timer_counter:
            isb
        #if defined(CFG_CORE_SEL2_SPMC)
            mrs x0, cntvct_el0
        #else
            mrs x0, cntpct_el0
        #endif
            ret
        .size knix_tee_timer_counter, .-knix_tee_timer_counter

        .p2align 2
        .global knix_tee_timer_program
        .type knix_tee_timer_program, %function
        knix_tee_timer_program:
            msr cntps_cval_el1, x0
            mov x1, #1
            msr cntps_ctl_el1, x1
            isb
            ret
        .size knix_tee_timer_program, .-knix_tee_timer_program

        .p2align 2
        .global knix_tee_timer_disarm
        .type knix_tee_timer_disarm, %function
        knix_tee_timer_disarm:
            msr cntps_ctl_el1, xzr
            isb
            ret
        .size knix_tee_timer_disarm, .-knix_tee_timer_disarm
        #endif

        """);
}

fn main() {
    write_stdout("""
        #include "runtime_version.h"

        #if !defined(__aarch64__)
        #error Knix OP-TEE requires AArch64
        #endif

        #define K_START_NAME(version) k_rt_start_##version
        #define K_START(version) K_START_NAME(version)

        .text
        .p2align 2
        .global K_START(KNIX_K_RUNTIME_VERSION)
        .type K_START(KNIX_K_RUNTIME_VERSION), %function
        K_START(KNIX_K_RUNTIME_VERSION):
            // Firmware exports use fixed storage with no runtime regions or arguments.
            cbnz w0, .Lunsupported
            cbnz x1, .Lunsupported
            orr x2, x5, x6
            cbnz x2, .Lunsupported
            ret
        .Lunsupported:
            adrp x0, .Lruntime_error
            add x0, x0, :lo12:.Lruntime_error
            b k_panic
        .size K_START(KNIX_K_RUNTIME_VERSION), .-K_START(KNIX_K_RUNTIME_VERSION)

        .global k_rt_stop
        .type k_rt_stop, %function
        k_rt_stop:
            ret
        .size k_rt_stop, .-k_rt_stop

        .global k_panic
        .type k_panic, %function
        k_panic:
        #if defined(KNIX_OPTEE_CORE)
            mov x3, x0
        #if defined(CFG_TEE_CORE_DEBUG)
            adrp x0, .Lpanic_file
            add x0, x0, :lo12:.Lpanic_file
            mov w1, #__LINE__
            adrp x2, .Lpanic_function
            add x2, x2, :lo12:.Lpanic_function
        #else
            mov x0, xzr
            mov w1, wzr
            mov x2, xzr
        #endif
            b __do_panic
        #else
            // TEE_ERROR_BAD_STATE
            movz w0, #7
            movk w0, #0xffff, lsl #16
            b TEE_Panic
        #endif
        .size k_panic, .-k_panic

        .global k_abort
        .type k_abort, %function
        k_abort:
            mov x0, xzr
            b k_panic
        .size k_abort, .-k_abort
        .global k_idxfail
        .set k_idxfail, k_abort

        #if !defined(KNIX_OPTEE_CORE)
        .Lstart_admission:
            mov w0, wzr
            mov x1, xzr
            b k_init

        .global knix_tee_read_memory
        .type knix_tee_read_memory, %function
        knix_tee_read_memory:
            b TEE_MemMove
        .size knix_tee_read_memory, .-knix_tee_read_memory

        // The TA loader runs these around the GlobalPlatform entry points.
        .pushsection .init_array,"aw",%init_array
        .p2align 3
        .xword .Lstart_admission
        .popsection
        .pushsection .fini_array,"aw",%fini_array
        .p2align 3
        .xword k_exit
        .popsection
        #endif

        .section .rodata
        .Lruntime_error:
        .asciz "unsupported Knix runtime configuration"
        #if defined(KNIX_OPTEE_CORE) && defined(CFG_TEE_CORE_DEBUG)
        .Lpanic_file:
        .asciz __FILE__
        .Lpanic_function:
        .asciz "k_panic"
        #endif
        .section .note.GNU-stack,"",%progbits

        """);
    emit_core_memory_bindings();
}
