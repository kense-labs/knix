import platform.host_file;
import platform.linux_file;
import platform.linux_kernel;

namespace knix_linux_memory;

fn read(pid: i32, address: u64, bytes: u8[:]) -> i64 {
    return transfer(knix_linux_kernel::number(310, 270), pid, address, bytes);
}

fn write(pid: i32, address: u64, bytes: const u8[:]) -> i64 {
    return transfer(knix_linux_kernel::number(311, 271), pid, address, bytes);
}

fn write_addr(pid: i32, address: u64, local_addr: u64, length: u64) -> i64 {
    let number = knix_linux_kernel::number(311, 271);
    if number == 0 { return knix_linux_kernel::ERR_NOSYS; }
    if length == 0 { return 0; }
    let local: u64[2] = [local_addr, length];
    let remote: u64[2] = [address, length];
    let local_address = knix_linux_kernel::buffer_address(bytes_of(local));
    let remote_address = knix_linux_kernel::buffer_address(bytes_of(remote));
    return knix_linux_kernel::invoke(number, pid as! u64, local_address, 1, remote_address, 1);
}

// Reclaim interior 4 KiB pages of a temporary staging buffer back to Linux via madvise(MADV_DONTNEED).
fn release_pages(bytes: const u8[:]) {
    if bytes.len < 8192 { return; }
    let raw = knix_linux_kernel::buffer_address(bytes);
    let start = (raw + 4095) & ~4095;
    let end = (raw + (bytes.len as u64)) & ~4095;
    if end > start {
        let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(28, 233), start, end - start, 4);
    }
}

fn parse_hex_u64(buf: const u8[:], pos: i64&, out: u64&) -> bool {
    var val: u64 = 0;
    var digits: i64 = 0;
    while pos < buf.len {
        let c = buf[pos];
        var d: u64 = 16;
        if c >= 48 && c <= 57 { d = c - 48; }
        else if c >= 97 && c <= 102 { d = c - 87; }
        else if c >= 65 && c <= 70 { d = c - 55; }
        else { break; }
        val = (val << 4) | d;
        digits += 1;
        pos += 1;
    }
    out = val;
    return digits > 0;
}

fn page_is_all_zero(addr: u64) -> bool {
    var off: u64 = 0;
    while off < 4096 {
        let acc = knix_linux_kernel::load_u64(addr + off) |
                  knix_linux_kernel::load_u64(addr + off + 8) |
                  knix_linux_kernel::load_u64(addr + off + 16) |
                  knix_linux_kernel::load_u64(addr + off + 24);
        if acc != 0 { return false; }
        off += 32;
    }
    return true;
}

fn reclaim_anon_vma_zeros(start: u64, end: u64) {
    let mincore_nr = knix_linux_kernel::number(27, 232);
    let madvise_nr = knix_linux_kernel::number(28, 233);
    if mincore_nr == knix_linux_kernel::INVALID_SYSCALL || madvise_nr == knix_linux_kernel::INVALID_SYSCALL { return; }
    var vec: u8[256] = [0; 256];
    let vec_addr = knix_linux_kernel::buffer_address(vec[..]);
    var base = start;
    while base < end {
        let rem_pages = ((end - base) >> 12) as i64;
        let pages = if rem_pages > 256 { 256 } else { rem_pages };
        let chunk_bytes = (pages as u64) << 12;
        if knix_linux_kernel::invoke(mincore_nr, base, chunk_bytes, vec_addr) != 0 { break; }
        var run_start: u64 = 0;
        var run_len: u64 = 0;
        for p in pages {
            let pg = base + ((p as u64) << 12);
            if (vec[p] & 1) != 0 && page_is_all_zero(pg) {
                if run_len == 0 { run_start = pg; }
                run_len += 4096;
            } else if run_len > 0 {
                let _ = knix_linux_kernel::invoke(madvise_nr, run_start, run_len, 4);
                run_len = 0;
            }
        }
        if run_len > 0 {
            let _ = knix_linux_kernel::invoke(madvise_nr, run_start, run_len, 4);
        }
        base += chunk_bytes;
    }
}

fn process_maps_line(line: const u8[:]) {
    var pos: i64 = 0;
    var start: u64 = 0;
    var end: u64 = 0;
    if !parse_hex_u64(line, pos, start) || pos >= line.len || line[pos] != 45 { return; }
    pos += 1;
    if !parse_hex_u64(line, pos, end) || pos + 5 >= line.len || line[pos] != 32 { return; }
    pos += 1;
    // Require exact "rw-p " (private writable mapping).
    if line[pos] != 114 || line[pos + 1] != 119 || line[pos + 2] != 45 || line[pos + 3] != 112 || line[pos + 4] != 32 { return; }
    pos += 5;
    // Skip offset, dev, and inode fields; anonymous VMAs have no pathname after inode.
    for _ in 3 {
        while pos < line.len && line[pos] == 32 { pos += 1; }
        if pos >= line.len { return; }
        while pos < line.len && line[pos] != 32 { pos += 1; }
    }
    while pos < line.len && line[pos] == 32 { pos += 1; }
    if pos < line.len {
        let name = line[pos..];
        if name != "[heap]" && name != "[stack]" { return; }
    }
    if end <= start || (start & 4095) != 0 || (end & 4095) != 0 { return; }
    let size = end - start;
    if size < 8192 || size > 64 * 1024 * 1024 { return; }
    reclaim_anon_vma_zeros(start, end);
}

// Reclaim resident all-zero 4 KiB pages in private anonymous VMAs (semantically a no-op; drops dirty zero RAM).
fn reclaim_zero_pages() {
    let fd = knix_linux_file::open("/proc/self/maps\x00", knix_linux_kernel::CLOSE_ON_EXEC);
    if fd < 0 { return; }
    defer knix_host_file::close(fd);
    let read_nr = knix_linux_kernel::number(0, 63);
    if read_nr == knix_linux_kernel::INVALID_SYSCALL { return; }
    var chunk: u8[4096] = [0; 4096];
    let chunk_addr = knix_linux_kernel::buffer_address(chunk[..]);
    var line: u8[256] = [0; 256];
    var line_len: i64 = 0;
    var line_drop = false;
    loop {
        let got = knix_linux_kernel::invoke(read_nr, fd as! u64, chunk_addr, 4096);
        if got == knix_host_file::ERR_INTR { continue; }
        if got <= 0 { break; }
        for i in got {
            let b = chunk[i];
            if b == 10 {
                if !line_drop && line_len > 0 { process_maps_line(line[..line_len]); }
                line_len = 0;
                line_drop = false;
            } else if !line_drop {
                if line_len < 256 {
                    line[line_len] = b;
                    line_len += 1;
                } else {
                    line_drop = true;
                }
            }
        }
    }
    if !line_drop && line_len > 0 { process_maps_line(line[..line_len]); }
}

fn transfer(number: u32, pid: i32, address: u64, bytes: const u8[:]) -> i64 {
    if number == 0 { return knix_linux_kernel::ERR_NOSYS; }
    if bytes.len == 0 { return 0; }

    let length = bytes.len as u64;
    let local: u64[2] = [knix_linux_kernel::buffer_address(bytes), length];
    let remote: u64[2] = [address, length];
    let local_address = knix_linux_kernel::buffer_address(bytes_of(local));
    let remote_address = knix_linux_kernel::buffer_address(bytes_of(remote));
    return knix_linux_kernel::invoke(number, pid as! u64, local_address, 1, remote_address, 1);
}
