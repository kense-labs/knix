import std;
import application.guest_memory;
import application.linux_calls;
import application.page_requests;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import platform.linux_ro_mounts;
import shim.linux_x86_64.syscall;

namespace knix_pages;

fn apply(pid: i32, memory: knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
         ro_mounts: const knix_ro_mount_io::HostMounts&, frame: const u64[:], deadline: i64, machine: u16,
         out_change: PageChange&) -> i64, i32 {
    out_change = PageChange {};
    var proposed = knix_execution::GuestMemory {};
    var change, validation = plan_change(memory, table, frame, proposed, true, true, false);
    if validation < 0 || change.range.limit == 0 { return validation, 0; }

    if change.action == MAP && change.host_ro_slot >= 0 {
        let slot = change.host_ro_slot;
        if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 {
            return knix_abi::ERR_BADF, 0;
        }
        let mount_idx = ro_mounts.open_mounts[slot];
        if !knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) &&
           (change.permissions & knix_execution::CAN_EXEC) != 0 {
            return knix_abi::ERR_ACCES, 0;
        }
        if change.shared && change.writable && knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) {
            return knix_abi::ERR_ACCES, 0;
        }
        if change.shared && mount_idx == knix_ro_mount_io::MEMFD_MOUNT {
            let seals = knix_linux_ro_mounts::fcntl_cmd(ro_mounts.open_fds[slot], 1034, 0);
            if seals >= 0 && (seals & 8) != 0 {
                if (change.permissions & knix_execution::CAN_WRITE) != 0 { return knix_abi::ERR_PERM, 0; }
                change.writable = false;
            }
        }
        let result, status = apply_host_ro_map(pid, ro_mounts, change, deadline, machine);
        if status < 0 { return 0, status; }
        if change.replace != 0 && result < 0 { return 0, result as i32; }
        if result >= 0 {
            memory = proposed;
            out_change = change;
        }
        return result, 0;
    }

    let result, status = apply_change(pid, change, deadline, machine);
    if status < 0 { return 0, status; }
    // A failed change can have affected some VMAs. Terminate the worker
    // instead of resuming it with a page table that may differ from ours.
    if (change.action != MAP || change.replace != 0) && result < 0 { return 0, result as i32; }
    if result >= 0 {
        memory = proposed;
        out_change = change;
    }
    return result, 0;
}

fn apply_host_ro_map(pid: i32, ro_mounts: const knix_ro_mount_io::HostMounts&,
                     change: PageChange, deadline: i64, machine: u16) -> i64, i32 {
    let slot = change.host_ro_slot;
    if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 {
        return knix_abi::ERR_BADF, 0;
    }
    let host_fd = ro_mounts.open_fds[slot];
    var st = knix_linux_ro_mounts::HostStat {};
    let st_rc = knix_ro_mount_io::refresh_stat(ro_mounts, slot, st);
    if st_rc < 0 { return st_rc as i64, 0; }
    let file_size = st.size;
    let length = change.range.limit - change.range.start;
    let native_protection = (((change.permissions & 1) << 2) | (change.permissions & 2) |
                             ((change.permissions & 4) >> 2)) as u64;
    var result: i64 = 0;
    // Map anonymous RW inside the arena (zero child fds, strict seccomp preserved), populate, then lock down.
    // Non-writable MAP_SHARED uses MAP_PRIVATE in the worker so controller FOLL_FORCE refreshes work on PROT_READ VMAs.
    let status = knix_linux_calls::pages(pid, machine, MAP, change.range.start, length, 3,
                                         -1, 0, change.replace, deadline, result, change.shared && change.writable);
    if status < 0 || result < 0 { return result, status; }
    if file_size > 0 && change.offset < (file_size as u64) {
        let to_copy = min(length, (file_size as u64) - change.offset);
        var chunk: u8[65536] = [0; 65536];
        var copied: u64 = 0;
        while copied < to_copy {
            let want = min(to_copy - copied, chunk.len) as i64;
            let got = knix_linux_ro_mounts::read_at(host_fd, chunk[..want], (change.offset + copied) as i64);
            if got == -4 { continue; }
            if got < 0 { return 0, got as i32; }
            if got == 0 { break; }
            if knix_memory::write(pid, change.range.start + copied, chunk[..got]) != got {
                return 0, knix_abi::ERR_IO as i32;
            }
            copied += got as u64;
        }
    }
    if native_protection != 3 {
        var prot_result: i64 = 0;
        let prot_status = knix_linux_calls::pages(pid, machine, PROTECT, change.range.start, length,
                                                  native_protection, -1, 0, 0, deadline, prot_result);
        if prot_status < 0 { return 0, prot_status; }
        if prot_result < 0 { return 0, prot_result as i32; }
    }
    return result, 0;
}

fn apply_change(pid: i32, change: PageChange, deadline: i64, machine: u16) -> i64, i32 {
    let length = change.range.limit - change.range.start;
    let native_protection = (((change.permissions & 1) << 2) | (change.permissions & 2) |
                             ((change.permissions & 4) >> 2)) as u64;
    var result: i64 = 0;
    let status = knix_linux_calls::pages(pid, machine, change.action, change.range.start, length, native_protection,
                                        change.file, change.offset, change.replace, deadline, result, change.shared);
    return result, status;
}
