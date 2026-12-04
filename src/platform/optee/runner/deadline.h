#ifndef KNIX_OPTEE_DEADLINE_H
#define KNIX_OPTEE_DEADLINE_H

#include <stdbool.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <types_ext.h>

struct guest_deadline {
    uint64_t end;
    vaddr_t continuation;
    uint32_t exception_mask;
    uint32_t retry_ticks;
    bool foreign_interrupts;
};

TEE_Result guest_deadline_start(struct guest_deadline *deadline, vaddr_t continuation,
                                uint64_t ticks, uint32_t retry_ticks);
uint64_t guest_deadline_counter(void);
uint64_t guest_deadline_stop(struct guest_deadline *deadline);

#endif
