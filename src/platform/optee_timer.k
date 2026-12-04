namespace knix_tee_timer;

extern fn frequency() -> u32 = "knix_tee_timer_frequency";
extern fn counter() -> u64 = "knix_tee_timer_counter";
extern fn ready() -> bool = "knix_tee_timer_ready";
extern fn claim(continuation: u64, retry_ticks: u32) -> bool = "knix_tee_timer_claim";
extern fn release() = "knix_tee_timer_release";
extern fn program(end: u64) = "knix_tee_timer_program";
extern fn disarm() = "knix_tee_timer_disarm";

extern fn get_exceptions() -> u32 = "thread_get_exceptions";
extern fn set_exceptions(mask: u32) = "thread_set_exceptions";
extern fn mask_exceptions(mask: u32) -> u32 = "thread_mask_exceptions";
extern fn restore_foreign_interrupts() = "thread_restore_foreign_intr";
extern fn set_foreign_interrupts(enabled: bool) = "knix_tee_set_foreign_interrupts";
