import std;
import os;
import application.inspect;
import domain.execution.address_space;
import domain.execution.program_budget;
import platform.host_file;
import platform.darwin_file;
import shim.elf64;

namespace knix_darwin_program;

fn limit() -> i64 {
    var value: u8[>..] = [];
    // File length alone does not determine resident memory. Large inputs
    // use positioned reads and bounded snapshots, even without a host cap.
    if !env("KNIX_PROGRAM_MIB", value) { return 0x7fffffffffffffff; }
    return knix_program_budget::parse(value[..]);
}

fn program_error(structured: bool, reason: const u8[:]) -> i64 {
    if structured { write_stdout(str("{\"schema\":1,\"error\":\"", reason, "\"}\n")); }
    else { write_stderr(str("knix: ", reason, "\n")); }
    return 2;
}

fn range(fd: i32, length: i64, base: i64, out: u8[:]) -> bool {
    if base < 0 || base > length || out.len > length-base { return false; }
    let read = fn[fd: i32, base: i64, buffer: u8[:] = out](offset: u64, count: u64) -> i64 {
        let result = knix_darwin_file::knix_darwin_pread(fd, buffer[offset as i64], count, base + (offset as i64));
        return if result < 0 { -(knix_darwin_file::knix_darwin_errno() as i64) } else { result };
    };
    return knix_host_file::transfer_all(out.len as u64, read);
}

fn open(path: const u8[:], length: i64&) -> i32 {
    var name: u8[knix_host_file::HOST_PATH_BYTES] = [0; knix_host_file::HOST_PATH_BYTES];
    if path.len == 0 || path.len >= name.len { return -1; }
    for i in path.len {
        if path[i] == 0 { return -1; }
        name[i] = path[i];
    }
    let fd = knix_darwin_file::knix_darwin_open(name[0], knix_darwin_file::OPEN_READ);
    if fd < 0 { return -1; }
    var stat = knix_darwin_file::FileStat {};
    if knix_darwin_file::knix_darwin_fstat(fd,stat) < 0 || stat.size < 0 ||
       knix_host_file::file_type(stat.mode) != knix_host_file::REGULAR {
        knix_darwin_file::close_file(fd);
        return -1;
    }
    length = stat.size;
    return fd;
}

fn inspect(path: const u8[:], structured: bool) -> i64 {
    let budget = limit();
    if budget == 0 { return program_error(structured, "invalid_program_budget"); }
    var size: i64 = 0;
    let fd = open(path,size);
    if fd < 0 { return knix_inspect::read_failed(structured); }
    defer knix_darwin_file::close_file(fd);
    if size > budget { return program_error(structured,"program_too_large"); }
    let read = fn[fd: i32, size: i64](offset: i64, out: u8[:]) -> bool {
        return range(fd,size,offset,out);
    };
    return knix_inspect::inspect_reader(size,read,structured,budget);
}

// Keep file offsets stable for the native loader. Ignore unreferenced tails
// such as appended debug data. Bounds for the ELF, program and section tables
// must be established before allocating a snapshot.
fn snapshot<Read>(size: i64, read: Read, budget: i64, image: u8[>..]&) -> bool {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    if knix_elf::plan_reader(size,read,plan,link,knix_elf::EXECUTABLE_BIAS,false,budget) != 0 ||
       link.machine != knix_elf::AARCH64 || plan.segments.len == 0 { return false; }
    let low = plan.segments[0].address.value;
    var header: u8[64] = [0;64];
    if !read(0,header[..]) { return false; }
    let ph = knix_elf::le64(header[..],32);
    let table = 56*plan.header_count;
    let sh = knix_elf::le64(header[..],40);
    let sections = 64*(knix_elf::le16(header[..],60) as u64);
    let length = size as u64;
    if ph < 64 || ph > length || table > length-ph { return false; }
    var last = ph+table;
    if sections != 0 {
        if knix_elf::le16(header[..],58) != 64 || sh > length || sections > length-sh { return false; }
        last = max(last,sh+sections);
    }
    if link.interpreter_length > 0 {
        last = max(last,(link.interpreter_start+link.interpreter_length+1) as u64);
    }
    let span_limit = (knix_program_budget::MAX_PROGRAM_MIB * knix_program_budget::MIB) as u64;
    for seg in plan.segments {
        if seg.address.value+seg.memory_size-low > span_limit { return false; }
        last = max(last,seg.file_offset+seg.file_size);
    }
    // A sparse file cannot force an unbounded hole in the staging buffer.
    if last > span_limit { return false; }
    image.resize(last as i64,0);
    if !read(0,image[..64]) || !read(ph as i64,image[(ph as i64)..((ph+table) as i64)]) { return false; }
    if sections != 0 && !read(sh as i64,image[(sh as i64)..((sh+sections) as i64)]) { return false; }
    if link.interpreter_length > 0 {
        let start = link.interpreter_start;
        if !read(start,image[start..(start+link.interpreter_length+1)]) { return false; }
    }
    for seg in plan.segments {
        let start = seg.file_offset as i64;
        if seg.file_size != 0 && !read(start,image[start..(start+(seg.file_size as i64))]) { return false; }
    }
    // Validate the exact in-memory snapshot again after all positioned reads.
    var final_plan = knix_execution::LoadPlan {};
    var final_link = knix_elf::LinkInfo {};
    if knix_elf::plan_elf(image[..],final_plan,final_link,knix_elf::EXECUTABLE_BIAS,false,budget) != 0 ||
       final_link.machine != link.machine || final_link.interpreter_start != link.interpreter_start ||
       final_link.interpreter_length != link.interpreter_length || final_plan.segments.len != plan.segments.len { return false; }
    for i in plan.segments.len {
        let a = plan.segments[i];
        let b = final_plan.segments[i];
        if a.address.value != b.address.value || a.memory_size != b.memory_size ||
           a.file_offset != b.file_offset || a.file_size != b.file_size || a.permissions != b.permissions { return false; }
    }
    return true;
}

// 0 lets the caller resolve a guest mount. A policy denial is terminal.
fn read_program(path: const u8[:], image: u8[>..]&) -> i32 {
    let budget = limit();
    if budget == 0 { write_stderr("knix: KNIX_PROGRAM_MIB must be 64..512\n"); return -1; }
    var size: i64 = 0;
    let fd = open(path,size);
    if fd < 0 { return 0; }
    defer knix_darwin_file::close_file(fd);
    if size > budget {
        write_stderr(str("knix: program_too_large (",size," bytes, budget ",budget," bytes)\n"));
        return -1;
    }
    if size <= knix_execution::MAX_IMAGE_BYTES {
        image.resize(size,0);
        if range(fd,size,0,image[..]) { return 1; }
    } else {
        let read = fn[fd: i32, size: i64](offset: i64, out: u8[:]) -> bool {
            return range(fd,size,offset,out);
        };
        if snapshot(size,read,budget,image) { return 1; }
    }
    write_stderr("knix: failed to read or plan program segments\n");
    return -1;
}

// The mapped segments have independent storage before the guest starts.
fn release(image: u8[>..]&) {
    let large = image.len > knix_execution::MAX_IMAGE_BYTES;
    image.clear();
    if large { let _ = trim_memory(); }
}
