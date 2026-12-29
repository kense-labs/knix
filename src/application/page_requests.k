import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;

namespace knix_pages;

let MAP = knix_execution::MAP_PAGES;
let PROTECT = knix_execution::PROTECT_PAGES;
let UNMAP = knix_execution::UNMAP_PAGES;

struct PageChange {
    action: i32 = UNMAP,
    range: knix_execution::PageRange = knix_execution::PageRange {},
    permissions: u32 = 0,
    file: i32 = -1,
    offset: u64 = 0,
    replace: i32 = 0,
    workspace: u64 = 0,
    shared: bool = false,
    writable: bool = false,
    host_ro_slot: i64 = -1,
    memfd: i64 = -1,
}

fn plan_change(memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
               frame: const u64[:], proposed: knix_execution::GuestMemory&, workspace_files: bool = false,
               anonymous_shared: bool = false, workspace_exec: bool = false, staged_code: bool = false) -> PageChange, i64 {
    proposed = memory;
    let address = frame[1];
    let length = frame[2];
    var native_protection: u64 = 0;
    var action = UNMAP;
    if frame[0] == knix_abi::SYS_MMAP { action = MAP; }
    else if frame[0] == knix_abi::SYS_MPROTECT { action = PROTECT; }

    if action != UNMAP {
        native_protection = frame[3];
        if native_protection > 7 { return PageChange {}, knix_abi::ERR_INVAL; }
    }
    // A translating backend can stage generated code as writable data.
    // Execution is unavailable until the guest explicitly seals the bytes RX.
    if staged_code && action == PROTECT && native_protection == 7 &&
       knix_execution::private_anonymous(memory.arena,
           knix_execution::arena_range(address, length, knix_execution::arena_end(memory))) {
        native_protection = 3;
    }
    let permissions = (((native_protection & 1) << 2) | (native_protection & 2) |
                       ((native_protection & 4) >> 2)) as u32;
    if !knix_execution::valid_permissions(permissions) { return PageChange {}, knix_abi::ERR_ACCES; }

    if length == 0 {
        if action == PROTECT && address % knix_execution::PAGE_SIZE == 0 { return PageChange {}, 0; }
        return PageChange {}, knix_abi::ERR_INVAL;
    }
    var next = knix_execution::PageArena {};
    var range = knix_execution::PageRange {};
    var file: i32 = -1;
    var offset: u64 = 0;
    var replace: i32 = 0;
    var workspace: u64 = 0;
    var shared = false;
    var writable = false;
    var host_ro_slot: i64 = -1;
    var memfd: i64 = -1;
    if action == MAP {
        let flags = frame[4];
        let fixed = (flags & 0x10) != 0;
        let exclusive = (flags & 0x100000) != 0;
        let sharing = flags & 0xf;
        let anonymous = (flags & 0x20) != 0;
        let id = knix_resources::GuestFd { (frame[5] & 0xffffffff) as i64 };
        let description, found = knix_resources::describe(table, id);
        let device = anonymous_shared && !anonymous && found && description.kind == .Character;
        let zero = device && description.resource == knix_devices::ZERO;
        let memfd_desc = anonymous_shared && !anonymous && found && description.kind == .MemFd;
        shared = sharing == 1 && (if anonymous || device || memfd_desc { anonymous_shared } else { workspace_files });
        if (flags & ~0x12d833) != 0 || (!shared && sharing != 2) || (fixed && exclusive) {
            return PageChange {}, knix_abi::ERR_INVAL;
        }
        if anonymous && shared {
            if (permissions & knix_execution::CAN_EXEC) != 0 { return PageChange {}, knix_abi::ERR_ACCES; }
            writable = true;
        }
        if !anonymous {
            if !found || (description.status_flags & knix_workspace_abi::O_PATH) != 0 { return PageChange {}, knix_abi::ERR_BADF; }
            if !shared && description.kind == .File {
                file = description.resource as i32;
            } else if description.kind == .HostRoFile && (!shared || workspace_files) {
                if (description.status_flags & knix_workspace_abi::O_ACCMODE) == 1 { return PageChange {}, knix_abi::ERR_ACCES; }
                writable = (description.status_flags & knix_workspace_abi::O_ACCMODE) == 2;
                if shared && !writable && (permissions & knix_execution::CAN_WRITE) != 0 {
                    return PageChange {}, knix_abi::ERR_ACCES;
                }
                if shared && (permissions & knix_execution::CAN_EXEC) != 0 {
                    return PageChange {}, knix_abi::ERR_ACCES;
                }
                host_ro_slot = description.resource;
            } else if zero || (workspace_files && description.kind == .WorkspaceFile) {
                if (description.status_flags & knix_workspace_abi::O_ACCMODE) == 1 ||
                   ((permissions & knix_execution::CAN_EXEC) != 0 && (zero || shared || !workspace_exec)) { return PageChange {}, knix_abi::ERR_ACCES; }
                writable = (description.status_flags & knix_workspace_abi::O_ACCMODE) == 2;
                if shared && !writable && (permissions & knix_execution::CAN_WRITE) != 0 {
                    return PageChange {}, knix_abi::ERR_ACCES;
                }
                if !zero { workspace = description.resource as u64; }
            } else if description.kind == .MemFd {
                if (description.status_flags & knix_workspace_abi::O_ACCMODE) == 1 ||
                   (permissions & knix_execution::CAN_EXEC) != 0 { return PageChange {}, knix_abi::ERR_ACCES; }
                writable = (description.status_flags & knix_workspace_abi::O_ACCMODE) == 2;
                if shared && !writable && (permissions & knix_execution::CAN_WRITE) != 0 {
                    return PageChange {}, knix_abi::ERR_ACCES;
                }
                memfd = description.resource;
            } else if device { return PageChange {}, knix_abi::ERR_NODEV; }
            else { return PageChange {}, knix_abi::ERR_ACCES; }
            offset = frame[6];
            if offset > 0x7fffffffffffffff || offset % knix_execution::PAGE_SIZE != 0 {
                return PageChange {}, knix_abi::ERR_INVAL;
            }
        }
        let limit = knix_execution::arena_end(memory);
        let cap_sparse = !anonymous && host_ro_slot >= 0 && !fixed && !exclusive &&
                         (permissions & (knix_execution::CAN_WRITE | knix_execution::CAN_EXEC)) == 0 &&
                         length > 256 * 1024 * 1024;
        let eff_len: u64 = if cap_sparse { 256 * 1024 * 1024 } else { length };
        let vlen: u64 = if cap_sparse { length } else { 0 };
        if fixed || exclusive {
            range = knix_execution::arena_range(address, eff_len, limit);
            if range.limit == 0 { return PageChange {}, knix_abi::ERR_INVAL; }
            if exclusive && !knix_execution::free_range(memory.arena, range) { return PageChange {}, knix_abi::ERR_EXIST; }
        } else {
            range = knix_execution::next_range(memory.arena, address, eff_len, limit);
            if range.limit == 0 { return PageChange {}, knix_abi::ERR_NOMEM; }
        }
        var available = memory.arena;
        if fixed {
            replace = 1;
            available = knix_execution::PageArena {};
            if !knix_execution::with_page_change(memory.arena, range, 0, true, available, limit) {
                return PageChange {}, knix_abi::ERR_NOMEM;
            }
        }
        let sparse_ro = !anonymous && host_ro_slot >= 0 &&
                        (permissions & (knix_execution::CAN_WRITE | knix_execution::CAN_EXEC)) == 0 &&
                        (range.limit - range.start) > 16 * 1024 * 1024;
        if !knix_execution::with_mapping(available, range, permissions, next, limit, sparse_ro, vlen, staged_code && anonymous && !shared) {
            return PageChange {}, knix_abi::ERR_NOMEM;
        }
    } else {
        let limit = knix_execution::arena_end(memory);
        let v_unmap = if action == UNMAP { knix_execution::virtual_region_len(memory.arena, address, length) } else { 0 };
        let eff_len: u64 = if v_unmap > 0 { v_unmap } else { length };
        range = knix_execution::arena_range(address, eff_len, limit);
        if range.limit == 0 && action == PROTECT && native_protection == 1 {
            let sealed = knix_execution::seal_image(proposed, address, length);
            if sealed.limit == 0 { return PageChange {}, knix_abi::ERR_INVAL; }
            return PageChange { action: PROTECT, range: sealed, permissions: knix_execution::CAN_READ }, 0;
        }
        if range.limit == 0 { return PageChange {}, knix_abi::ERR_INVAL; }
        if action == PROTECT &&
           knix_execution::arena_access(memory.arena, range.start, 0) < range.limit - range.start {
            return PageChange {}, knix_abi::ERR_NOMEM;
        }
        if !knix_execution::with_page_change(memory.arena, range, permissions, action == UNMAP, next, limit) {
            return PageChange {}, knix_abi::ERR_NOMEM;
        }
    }

    if memory.arena_limit > 0 && knix_execution::committed_arena_bytes(next) > memory.arena_limit {
        return PageChange {}, knix_abi::ERR_NOMEM;
    }
    proposed.arena = next;
    return PageChange { action, range, permissions, file, offset, replace, workspace, shared, writable, host_ro_slot, memfd }, 0;
}

fn is_page_call(operation: u64) -> bool {
    return operation == knix_abi::SYS_MMAP || operation == knix_abi::SYS_MPROTECT || operation == knix_abi::SYS_MUNMAP;
}
