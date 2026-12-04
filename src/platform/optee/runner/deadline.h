#ifndef KNIX_OPTEE_DEADLINE_H
#define KNIX_OPTEE_DEADLINE_H

#include <stdint.h>

uint64_t knix_tee_timer_counter(void);
uint8_t knix_tee_timer_ready(void);
uint8_t knix_tee_timer_claim(uint64_t continuation, uint32_t retry_ticks);
void knix_tee_timer_release(void);
void knix_tee_set_foreign_interrupts(uint8_t enabled);

#endif
