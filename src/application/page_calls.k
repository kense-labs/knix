import domain.execution.address_space;
import domain.execution.page_arena;
import shim.linux_x86_64.syscall;
import platform.native;

namespace knix_pages;

let MAP: i32 = 0;
let PROTECT: i32 = 1;
let UNMAP: i32 = 2;

fn apply(pid: i32, memory: knix_execution::GuestMemory&, frame: const u64[:], deadline: i64) -> i64, i32 {
    let address = frame[1];
    let length = frame[2];
    var native_protection: u64 = 0;
    var action = UNMAP;
    if frame[0] == knix_abi::SYS_MMAP { action = MAP; }
    else if frame[0] == knix_abi::SYS_MPROTECT { action = PROTECT; }

    if action != UNMAP {
        native_protection = frame[3];
        if native_protection > 7 { return knix_abi::ERR_INVAL, 0; }
    }
    let permissions = (((native_protection & 1) << 2) | (native_protection & 2) |
                       ((native_protection & 4) >> 2)) as u32;
    if !knix_execution::valid_permissions(permissions) { return knix_abi::ERR_ACCES, 0; }

    if length == 0 {
        if action == PROTECT && address % knix_execution::PAGE_SIZE == 0 { return 0, 0; }
        return knix_abi::ERR_INVAL, 0;
    }
    var next = knix_execution::PageArena {};
    var range = knix_execution::PageRange {};
    if action == MAP {
        // This service provides anonymous, private mappings. It chooses a
        // free guest address even when libc supplies a hint.
        if frame[4] != 0x22 || (frame[5] & 0xffffffff) != 0xffffffff || frame[6] != 0 {
            return knix_abi::ERR_INVAL, 0;
        }
        range = knix_execution::next_range(memory.arena, address, length);
        if range.limit == 0 || !knix_execution::with_mapping(memory.arena, range, permissions, next) {
            return knix_abi::ERR_NOMEM, 0;
        }
    } else {
        range = knix_execution::arena_range(address, length);
        if range.limit == 0 { return knix_abi::ERR_INVAL, 0; }
        if action == PROTECT &&
           knix_execution::arena_access(memory.arena, range.start, 0) < range.limit - range.start {
            return knix_abi::ERR_NOMEM, 0;
        }
        if !knix_execution::with_page_change(memory.arena, range, permissions, action == UNMAP, next) {
            return knix_abi::ERR_NOMEM, 0;
        }
    }

    var result: i64 = 0;
    let status = knix_platform::knix_native_pages(pid, action, range.start, range.limit - range.start,
                                                  native_protection, deadline, result);
    if status < 0 { return 0, status; }
    // A failed change can have affected some VMAs. Terminate the worker
    // instead of resuming it with a page table that may differ from ours.
    if action != MAP && result < 0 { return 0, result as i32; }
    if result >= 0 { memory.arena = next; }
    return result, 0;
}
