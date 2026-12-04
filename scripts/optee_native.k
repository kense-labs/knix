import os;

fn main() {
    write_stdout("""
        #include "sdk_offsets.h"

        .macro ADDRESS register, symbol
            adrp \register, \symbol
            add \register, \register, :lo12:\symbol
        .endm
        .macro FUNCTION name
            .p2align 2
            .global \name
            .type \name, %function
        \name:
        .endm
        .macro END name
            .size \name, .-\name
        .endm

        .text
        FUNCTION knix_tee_invoke
            sub sp, sp, #96
            stp x29, x30, [sp, #16]
            add x29, sp, #16
            stp x19, x20, [sp, #32]
            stp x21, x22, [sp, #48]
            stp x23, x24, [sp, #64]
            mov x19, x3
            mov w20, w1
            mov w21, w2
            ADDRESS x22, .Lgate
            mov w0, #0
            mov x1, #0
            bl k_init
            bl ts_get_calling_session
            cmp x0, #0
            cset w2, ne
            mov w0, w20
            mov w1, w21
            mov x3, x19
            ADDRESS x8, knix_tee_sdk
            ldr w4, [x8, #KNIX_SDK_NATIVE_INTR]
            ldr w5, [x8, #KNIX_SDK_FOREIGN_INTR]
            mov x6, x22
            bl knix_tee_prepare
            mov w23, w0
            mov w21, #0
            stp wzr, wzr, [sp, #80]
            cbnz w23, 1f

            // The guest SVC bridge enters K only after preparation has returned.
            ldr x0, [x22]
            mov x1, #0
            mov x2, #0
            mov x3, #0
            ldp x4, x5, [x22, #8]
            mov w6, #0
            add x7, sp, #80
            add x8, sp, #84
            str x8, [sp]
            bl thread_enter_user_mode
            mov w21, w0
        1:
            mov x0, x19
            mov w1, w23
            mov w2, w21
            ldr w3, [sp, #80]
            cmp w3, #0
            cset w3, ne
            bl knix_tee_complete
            mov w19, w0
            bl k_exit
            mov w0, w19
            ldp x23, x24, [sp, #64]
            ldp x21, x22, [sp, #48]
            ldp x19, x20, [sp, #32]
            ldp x29, x30, [sp, #16]
            add sp, sp, #96
            ret
        END knix_tee_invoke

        .type .Lguest_svc, %function
        .Lguest_svc:
            stp x19, x30, [sp, #-16]!
            mov x19, x0
            ADDRESS x8, .Lgate
            ldp x1, x2, [x8, #32]
            ldp x3, x4, [x8, #48]
            ldp x5, x6, [x8, #64]
            ldr x7, [x8, #24]
            bl knix_tee_syscall
            cbnz w0, 1f
            // AArch64 returns the guest panic bit and code in x1 and x2.
            stp xzr, xzr, [x19, #24]
        1:
            ldp x19, x30, [sp], #16
            ret
        .size .Lguest_svc, .-.Lguest_svc

        FUNCTION knix_tee_new_execution
            ADDRESS x9, knix_tee_sdk
            ldr x1, [x9, #KNIX_SDK_EXECUTION_BYTES]
        #if defined(ENABLE_MDBG)
            mov x4, x1
            ldr w0, [x9, #KNIX_SDK_CALLOC_FLAGS]
            b .Ldebug_allocate
        #else
            mov x0, #1
            b calloc
        #endif
        END knix_tee_new_execution

        #if defined(ENABLE_MDBG)
        FUNCTION knix_tee_allocate
            mov x4, x0
            ADDRESS x9, knix_tee_sdk
            ldr w0, [x9, #KNIX_SDK_MALLOC_FLAGS]
        .Ldebug_allocate:
            mov x1, #0
            mov x2, #1
            mov x3, #1
            ADDRESS x5, .Lallocation_file
            mov w6, #0
            b __mdbg_alloc
        END knix_tee_allocate
        #endif

        FUNCTION knix_tee_bind_context
            ADDRESS x8, knix_tee_sdk
            ldr x9, [x8, #KNIX_SDK_EXECUTION_MEMORY]
            add x9, x0, x9
            str x9, [x1]
            ldr x9, [x8, #KNIX_SDK_EXECUTION_SERVICE]
            add x4, x0, x9
            str x4, [x2]
            ldr x9, [x8, #KNIX_SDK_EXECUTION_SESSION]
            add x5, x0, x9
            str x5, [x3]
            ADDRESS x6, user_ta_ops
            ldr x9, [x8, #KNIX_SDK_SERVICE_OPS]
            str x6, [x4, x9]

            ldr x9, [x8, #KNIX_SDK_SERVICE_UUID]
            add x6, x4, x9
            ADDRESS x7, knix_tee_runner_uuid
            ldp w9, w10, [x7]
            stp w9, w10, [x6]
            ldp w9, w10, [x7, #8]
            stp w9, w10, [x6, #8]

            ldr x9, [x8, #KNIX_SDK_SESSION_CTX]
            str x4, [x5, x9]
            ADDRESS x6, .Lguest_svc
            ldr x9, [x8, #KNIX_SDK_SESSION_HANDLER]
            str x6, [x5, x9]
            ldr x9, [x8, #KNIX_SDK_SESSION_USER]
            str x0, [x5, x9]
            ret
        END knix_tee_bind_context

        .macro PUT_REFERENCE name, refc, ops, free
            FUNCTION \name
            cbz x0, 2f
            stp x19, x20, [sp, #-32]!
            str x30, [sp, #16]
            mov x19, x0
            ADDRESS x20, knix_tee_sdk
            ldr x9, [x20, #\refc]
            add x0, x0, x9
            bl refcount_dec
            cbz w0, 1f
            ldr x9, [x20, #\ops]
            ldr x9, [x19, x9]
            ldr x10, [x20, #\free]
            ldr x9, [x9, x10]
            mov x0, x19
            ldr x30, [sp, #16]
            ldp x19, x20, [sp], #32
            br x9
        1:
            ldr x30, [sp, #16]
            ldp x19, x20, [sp], #32
        2:  ret
            END \name
        .endm

        PUT_REFERENCE knix_tee_put_pages, KNIX_SDK_FOBJ_REFC, KNIX_SDK_FOBJ_OPS, KNIX_SDK_FOBJ_FREE
        PUT_REFERENCE knix_tee_put_mapping, KNIX_SDK_MOBJ_REFC, KNIX_SDK_MOBJ_OPS, KNIX_SDK_MOBJ_FREE

        FUNCTION knix_tee_register_timer
            stp x19, x20, [sp, #-32]!
            str x30, [sp, #16]
            bl interrupt_get_main_chip
            mov x19, x0
            ADDRESS x20, knix_tee_sdk
            ADDRESS x0, knix_tee_timer_registration
            ldr x9, [x20, #KNIX_SDK_TIMER_CHIP]
            str x19, [x0, x9]
            ldr x9, [x20, #KNIX_SDK_TIMER_IT]
            ldr x10, [x20, #KNIX_SDK_TIMER_NUMBER]
            str x10, [x0, x9]
            ldr x9, [x20, #KNIX_SDK_TIMER_PROPERTY]
            ldr w10, [x20, #KNIX_SDK_TIMER_FLAGS]
            str w10, [x0, x9]
            ldr x9, [x20, #KNIX_SDK_TIMER_HANDLER]
            ADDRESS x10, knix_tee_timer_interrupt
            str x10, [x0, x9]
            mov w1, #0
            mov w2, #0
            bl interrupt_add_configure_handler
            cbnz w0, 1f
            ldr x9, [x20, #KNIX_SDK_CHIP_OPS]
            ldr x9, [x19, x9]
            ldr x10, [x20, #KNIX_SDK_CHIP_ENABLE]
            ldr x9, [x9, x10]
            mov x0, x19
            ldr x1, [x20, #KNIX_SDK_TIMER_NUMBER]
            blr x9
            ADDRESS x9, .Ltimer_ready
            mov w0, #1
            strb w0, [x9]
            mov w0, #0
        1:
            ldr x30, [sp, #16]
            ldp x19, x20, [sp], #32
            ret
        END knix_tee_register_timer

        .Ltimer_slot:
            str x30, [sp, #-16]!
            bl __get_core_pos
            ADDRESS x9, knix_tee_sdk
            ldr x10, [x9, #KNIX_SDK_CORE_COUNT]
            cmp x0, x10
            b.hs .Lbad_core
            ADDRESS x10, knix_tee_timer_slots
            add x0, x10, x0, lsl #4
            ldr x30, [sp], #16
            ret
        .Lbad_core:
            ADDRESS x0, .Ltimer_error
            b k_panic

        FUNCTION knix_tee_timer_interrupt
            str x30, [sp, #-16]!
            mrs x9, cntps_ctl_el1
            tbz x9, #2, 3f
            bl .Ltimer_slot
            ldr w10, [x0, #12]
            cbz w10, 2f
            mrs x11, spsr_el1
            and x11, x11, #0x1f
            ldr x10, [x9, #KNIX_SDK_TIMER_EL0_MODE]
            cmp x11, x10
            b.ne 1f
            ldr x10, [x0]
            msr elr_el1, x10
            b 2f
        1:
            // Leave an interrupted secure kernel stack intact and retry later.
            ldr w10, [x0, #8]
            msr cntps_tval_el1, x10
            b 3f
        2:
            msr cntps_ctl_el1, xzr
        3:
            ADDRESS x9, knix_tee_sdk
            ldr w0, [x9, #KNIX_SDK_TIMER_HANDLED]
            ldr x30, [sp], #16
            ret
        END knix_tee_timer_interrupt

        FUNCTION knix_tee_timer_ready
            ADDRESS x9, .Ltimer_ready
            ldrb w0, [x9]
            ret
        END knix_tee_timer_ready

        FUNCTION knix_tee_timer_claim
            stp x19, x20, [sp, #-32]!
            str x30, [sp, #16]
            mov x19, x0
            mov w20, w1
            bl .Ltimer_slot
            ldr w9, [x0, #12]
            cbnz w9, 1f
            str x19, [x0]
            str w20, [x0, #8]
            mov w9, #1
            str w9, [x0, #12]
            mov w0, #1
            b 2f
        1:  mov w0, #0
        2:
            ldr x30, [sp, #16]
            ldp x19, x20, [sp], #32
            ret
        END knix_tee_timer_claim

        FUNCTION knix_tee_timer_release
            str x30, [sp, #-16]!
            bl .Ltimer_slot
            str wzr, [x0, #12]
            ldr x30, [sp], #16
            ret
        END knix_tee_timer_release

        FUNCTION knix_tee_set_foreign_interrupts
            b thread_set_foreign_intr
        END knix_tee_set_foreign_interrupts

        .bss
        .balign 16
        .Lgate: .zero 80
        .Ltimer_ready: .zero 1
        .section .rodata
        .Ltimer_error: .asciz "Knix OP-TEE core index outside timer slots"
        #if defined(ENABLE_MDBG)
        .Lallocation_file: .asciz "Knix OP-TEE execution"
        #endif
        .section .note.GNU-stack,"",%progbits
        """);
}
