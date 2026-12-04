import os;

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
}
