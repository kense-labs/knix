namespace knix_tee_platform;

let TAGGED_MEMORY: u32 = 3;
let NONSECURE_SHARED_MEMORY: u32 = 14;
let TEE_ERROR_BAD_PARAMETERS: u32 = 0xffff0006;
let TEE_ERROR_BAD_STATE: u32 = 0xffff0007;

extern fn knix_tee_allocate_pages(count: u32) -> u64;
extern fn knix_tee_put_pages(pages: u64);
extern fn create_memory_object(pages: u64, file: u64, memory_type: u32) -> u64 = "mobj_with_fobj_alloc";
extern fn knix_tee_put_mapping(mapping: u64);
extern fn map_private(context: u64, address: u64&, size: u64, attributes: u32, flags: u32,
                      mapping: u64, offset: u64, pad_begin: u64, pad_end: u64, alignment: u64) -> u32 = "vm_map_pad";
extern fn knix_tee_clear_guest(address: u64, size: u64) -> u32;
extern fn protect_private(context: u64, address: u64, size: u64, attributes: u32) -> u32 = "vm_set_prot";
extern fn knix_tee_copy_from_private(bytes: u8[:], address: u64) -> u32;
extern fn knix_tee_copy_to_private(address: u64, bytes: const u8[:]) -> u32;
extern fn copy_private_address(address: u64, source: u64, size: u64) -> u32 = "copy_to_user_private";
extern fn knix_tee_get_entropy(bytes: u8[:]) -> u32;
extern fn knix_tee_get_user_range(base: u64&, size: u64&) = "core_mmu_get_user_va_range";
extern fn knix_tee_bind_context(execution: u64, memory: u64&, service: u64&, session: u64&);
extern fn init_context(memory: u64, service: u64) -> u32 = "vm_info_init";
extern fn release_context(memory: u64) = "vm_info_final";
extern fn clear_user_vfp(context: u64) = "knix_tee_clear_user_vfp";
extern fn push_session(session: u64) = "ts_push_current_session";
extern fn pop_session() -> u64 = "ts_pop_current_session";
extern fn knix_tee_new_execution() -> u64;
extern fn knix_tee_allocate(size: u64) -> u64;
extern fn knix_tee_release(address: u64);
extern fn knix_tee_copy_memory(target: u64, source: u64, size: u64);
extern fn knix_tee_read_snapshot(target: u8&, source: u64, size: u64);
extern fn knix_tee_fixture_bounds(payload: u64&, records: u64&, end: u64&);
extern fn get_memory_range(kind: u32, start: u64&, end: u64&) = "core_mmu_get_mem_by_type";

fn knix_tee_new_mapping(count: u64) -> u64 {
    let pages = knix_tee_allocate_pages(count as u32);
    if pages == 0 { return 0; }
    defer knix_tee_put_pages(pages);
    return create_memory_object(pages, 0, TAGGED_MEMORY);
}

fn knix_tee_open_context(execution: u64, context: u64&) -> u32 {
    var memory: u64 = 0;
    var service: u64 = 0;
    var session: u64 = 0;
    knix_tee_bind_context(execution, memory, service, session);
    let result = init_context(memory, service);
    if result == 0 {
        push_session(session);
        context = memory;
    }
    return result;
}

fn knix_tee_close_context(context: u64) {
    if context == 0 { return; }
    pop_session();
    release_context(context);
}

fn knix_tee_map_guest(context: u64, address: u64, size: u64, attributes: u32, mapping: u64) -> u32 {
    var base = address;
    let result = map_private(context, base, size, attributes, 0, mapping, 0, 0, 0, 0);
    return if result == 0 && base != address { TEE_ERROR_BAD_STATE } else { result };
}

fn knix_tee_protect_guest(context: u64, address: u64, size: u64, attributes: u32) -> u32 {
    return protect_private(context, address, size, attributes);
}

fn copy_range_valid(address: u64, length: i64) -> bool {
    return length >= 0 && (length as u64) <= 0xffffffffffffffff - address;
}

fn knix_tee_copy_from_guest(address: u64, bytes: u8[:]) -> i32 {
    if !copy_range_valid(address, bytes.len) { return -1; }
    return if knix_tee_copy_from_private(bytes, address) == 0 { 0 } else { -1 };
}

fn knix_tee_copy_to_guest(address: u64, bytes: const u8[:]) -> u32 {
    if !copy_range_valid(address, bytes.len) { return TEE_ERROR_BAD_PARAMETERS; }
    return knix_tee_copy_to_private(address, bytes);
}

fn copy_snapshot_to_guest(address: u64, source: u64, size: u64) -> u32 {
    if source == 0 || size > 0xffffffffffffffff - source ||
       size > 0xffffffffffffffff - address { return TEE_ERROR_BAD_PARAMETERS; }
    return copy_private_address(address, source, size);
}
