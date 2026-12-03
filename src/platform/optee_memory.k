namespace knix_tee_platform;

extern fn knix_tee_new_mapping(pages: u64) -> u64;
extern fn knix_tee_put_mapping(mapping: u64);
extern fn knix_tee_map_guest(address: u64, size: u64, attributes: u32, mapping: u64) -> u32;
extern fn knix_tee_clear_guest(address: u64, size: u64) -> u32;
extern fn knix_tee_protect_guest(address: u64, size: u64, attributes: u32) -> u32;
extern fn knix_tee_copy_from_guest(address: u64, bytes: u8[:]) -> i32;
extern fn knix_tee_copy_to_guest(address: u64, bytes: const u8[:]) -> u32;
extern fn knix_tee_get_entropy(bytes: u8[:]) -> u32;
extern fn knix_tee_get_user_range(base: u64&, size: u64&);
extern fn knix_tee_open_context(execution: u64) -> u32;
extern fn knix_tee_close_context(execution: u64);
extern fn knix_tee_new_execution() -> u64;
extern fn knix_tee_allocate(size: u64) -> u64;
extern fn knix_tee_release(address: u64);
extern fn knix_tee_copy_memory(target: u64, source: u64, size: u64);
extern fn knix_tee_get_fixture(command: u32, address: u64&, size: u64&, argument: u64&) -> u32;
