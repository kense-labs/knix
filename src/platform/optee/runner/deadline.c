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

enum { TIMER_ASSERTED = 4 };

struct armed_deadline {
    vaddr_t continuation;
    uint32_t retry_ticks;
    bool active;
};

static struct armed_deadline deadlines[CFG_TEE_CORE_NB_CORE];
static bool timer_ready;

static enum itr_return deadline_interrupt(struct itr_handler *handler __unused) {
    const struct armed_deadline *deadline = &deadlines[get_core_pos()];
    uint64_t saved_state = 0;

    if (!(read_cntps_ctl() & TIMER_ASSERTED))
        return ITRR_HANDLED;
    if (!deadline->active) {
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

uint8_t knix_tee_timer_ready(void) {
    return timer_ready;
}

/* K masks native and foreign interrupts before updating the local IRQ slot. */
uint8_t knix_tee_timer_claim(uint64_t continuation, uint32_t retry_ticks) {
    struct armed_deadline *deadline = &deadlines[get_core_pos()];

    if (deadline->active)
        return false;
    *deadline = (struct armed_deadline){ .continuation = continuation, .retry_ticks = retry_ticks, .active = true };
    return true;
}

void knix_tee_timer_release(void) {
    deadlines[get_core_pos()].active = false;
}

void knix_tee_set_foreign_interrupts(uint8_t enabled) {
    thread_set_foreign_intr(enabled != 0);
}
