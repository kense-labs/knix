namespace knix_tee_platform;

extern fn knix_tee_map_guest(address: u64, size: u64) -> u32;
extern fn knix_tee_protect_guest(address: u64, size: u64, permissions: u32) -> u32;
extern fn knix_tee_copy_from_guest(address: u64, bytes: u8[:]) -> i32;
extern fn knix_tee_copy_to_guest(address: u64, bytes: const u8[:]) -> u32;
