namespace knix_tee_ta;

// The AArch64 TEE allocator and copy ABI pass addresses in 64-bit registers.
extern fn allocate(size: u64, hint: u32) -> u64 = "TEE_Malloc";
extern fn release(address: u64) = "TEE_Free";
extern fn snapshot(target: u64, source: u64, length: u64) = "TEE_MemMove";
extern fn knix_tee_read_memory(target: u8&, source: u64, length: u64);
