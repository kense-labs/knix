import os;

fn main() {
    write_stdout("""
        .text
        #define START_NAME(version) k_rt_start_##version
        #define START(version) START_NAME(version)
        .global START(KNIX_PROBE_K_VERSION), calloc, k_panic, k_idxfail
        START(KNIX_PROBE_K_VERSION):
            orr x5, x5, x6
            cbnz x5, k_panic
            ret
        calloc:
            cmp x0, #1
            b.ne k_panic
            cmp x1, #64
            b.hi k_panic
            adr x0, probe_allocation
            ret
        k_panic:
        k_idxfail:
            mov w0, #127
            b admission_failed

        .global memcpy, knix_probe_copy, knix_probe_store_request, knix_probe_load_request
        memcpy:
        knix_probe_copy:
        knix_probe_store_request:
        knix_probe_load_request:
            mov x3, x0
            cbz x2, 2f
        1:  ldrb w4, [x1], #1
            strb w4, [x3], #1
            subs x2, x2, #1
            b.ne 1b
        2:  ret

        .global memset, knix_probe_fill
        memset:
        knix_probe_fill:
            mov x3, x0
            cbz x2, 2f
        1:  strb w1, [x3], #1
            subs x2, x2, #1
            b.ne 1b
        2:  ret

        .global knix_probe_byte, knix_probe_ticks, knix_probe_frequency, knix_probe_image
        knix_probe_byte:
            ldrb w0, [x0]
            ret
        knix_probe_ticks:
            isb
            mrs x0, cntpct_el0
            ret
        knix_probe_frequency:
            mrs x0, cntfrq_el0
            ret
        knix_probe_image:
            cmp w0, #8
            b.hs k_panic
            adr x2, probe_images
            add x2, x2, x0, lsl #4
            ldp x3, x4, [x2]
            sub x4, x4, x3
            stp x3, x4, [x1]
            ret

        .bss
        .balign 16
        probe_allocation:
            .zero 64

        .section .rodata,"a"
        .balign 8
        probe_images:
            .xword fixture_start, fixture_end
        #if defined(KNIX_EXECUTION)
            .xword run_image_start, run_image_end
            .xword loop_image_start, loop_image_end
            .xword resource_io_start, resource_io_end
            .xword resource_denied_start, resource_denied_end
            .xword resource_empty_start, resource_empty_end
            .xword resource_timeout_start, resource_timeout_end
            .xword resource_fault_start, resource_fault_end
        #else
            .zero 7 * 16
        #endif
        .section .note.GNU-stack,"",%progbits
        """);
}
