#include <arm.h>
#include <initcall.h>
#include <keep.h>
#include <kernel/interrupt.h>
#include <kernel/misc.h>
#include <kernel/thread.h>
#include <platform_config.h>

#include "deadline.h"

#if !defined(ARM64) || !defined(PLATFORM_FLAVOR_qemu_armv8a) || \
    !defined(CFG_ARM_GICV3) || defined(CFG_CALLOUT) || defined(CFG_WITH_PAGER) || defined(CFG_NS_VIRTUALIZATION)
#error The Knix deadline transport requires the dedicated QEMU secure timer profile
#endif

enum { TIMER_ENABLED = 1, TIMER_ASSERTED = 4 };

static struct guest_deadline *active[CFG_TEE_CORE_NB_CORE];
static bool timer_ready;

static bool expired(const struct guest_deadline *deadline) {
    return (int64_t)(barrier_read_counter_timer() - deadline->end) >= 0;
}

static enum itr_return deadline_interrupt(struct itr_handler *handler __unused) {
    const struct guest_deadline *deadline = active[get_core_pos()];
    uint64_t saved_state = 0;

    if (!(read_cntps_ctl() & TIMER_ASSERTED))
        return ITRR_HANDLED;
    if (!deadline) {
        write_cntps_ctl(0);
        return ITRR_HANDLED;
    }

    asm volatile ("mrs %0, spsr_el1" : "=r" (saved_state));
    if ((saved_state & 0x1f) == SPSR_64_MODE_EL0) {
        write_cntps_ctl(0);
        /* The fixed S-EL0 continuation uses the normal Knix SVC unwind path. */
        asm volatile ("msr elr_el1, %0" :: "r" (deadline->continuation) : "memory");
    } else {
        /* Leave an interrupted S-EL1 stack intact and retry after kernel work. */
        write_cntps_tval(deadline->retry_ticks);
    }
    return ITRR_HANDLED;
}
DECLARE_KEEP_PAGER(deadline_interrupt);

static struct itr_handler timer_interrupt __nex_bss;

static TEE_Result register_timer(void) {
    struct itr_chip *chip = interrupt_get_main_chip();
    TEE_Result res = TEE_SUCCESS;

    timer_interrupt = ITR_HANDLER(chip, IT_SEC_PHY_TIMER, ITRF_TRIGGER_LEVEL, deadline_interrupt, NULL);
    res = interrupt_add_handler(&timer_interrupt);
    if (!res) {
        interrupt_enable(chip, timer_interrupt.it);
        timer_ready = true;
    }
    return res;
}
nex_early_init(register_timer);

static void restore_exceptions(const struct guest_deadline *deadline) {
    thread_set_foreign_intr(deadline->foreign_interrupts);
    thread_set_exceptions(deadline->exception_mask);
}

TEE_Result guest_deadline_start(struct guest_deadline *deadline, vaddr_t continuation, uint32_t milliseconds) {
    const uint32_t ticks_per_ms = read_cntfrq() / 1000;
    size_t cpu = 0;

    if (!timer_ready || !ticks_per_ms || !milliseconds)
        return TEE_ERROR_BAD_STATE;

    deadline->exception_mask = thread_get_exceptions();
    /* A local secure physical timer follows one CPU through the entire entry. */
    thread_restore_foreign_intr();
    deadline->foreign_interrupts = !thread_foreign_intr_disabled();
    thread_set_foreign_intr(false);
    thread_mask_exceptions(THREAD_EXCP_NATIVE_INTR);
    cpu = get_core_pos();
    if (active[cpu]) {
        restore_exceptions(deadline);
        return TEE_ERROR_BUSY;
    }
    deadline->continuation = continuation;
    deadline->end = barrier_read_counter_timer() + (uint64_t)milliseconds * ticks_per_ms;
    deadline->retry_ticks = ticks_per_ms;
    active[cpu] = deadline;
    write_cntps_cval(deadline->end);
    write_cntps_ctl(TIMER_ENABLED);
    isb();
    thread_set_exceptions((deadline->exception_mask | THREAD_EXCP_FOREIGN_INTR) & ~THREAD_EXCP_NATIVE_INTR);
    return TEE_SUCCESS;
}

bool guest_deadline_expired(void) {
    const struct guest_deadline *deadline = active[get_core_pos()];

    return deadline && expired(deadline);
}

bool guest_deadline_stop(struct guest_deadline *deadline) {
    bool timed_out = false;

    thread_mask_exceptions(THREAD_EXCP_NATIVE_INTR);
    timed_out = expired(deadline);
    write_cntps_ctl(0);
    isb();
    active[get_core_pos()] = NULL;
    restore_exceptions(deadline);
    return timed_out;
}
