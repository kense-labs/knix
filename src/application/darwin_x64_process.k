import application.darwin_x64_mail;
import domain.execution.timers;
import std;
import application.darwin_fs;
import application.darwin_x64_files;
import application.darwin_x64_mounts;
import application.program_image;
import domain.execution.page_arena;
import domain.execution.address_space;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import platform.darwin_runtime;
import platform.darwin_x64;
import shim.initial_stack;
import shim.linux_stat;
import shim.elf64;
import shim.x86_64.user_mode;

namespace knix_darwin_x64_process;
namespace mail = knix_darwin_x64_mail;
namespace rt = knix_darwin_rt;
namespace fs = knix_resources;
namespace mem = knix_execution;
namespace host = knix_darwin_fs;
namespace io = knix_darwin_x64_files;
namespace mounts = knix_darwin_x64_mounts;

let REPLACED: i64 = 256;

struct Family {
    pid: i32 = 1,
    parent: i32 = 0,
    // Guest jobs never leave the carrier process group.
    session: i32 = 1,
    group: i32 = 1,
    carrier_parent: i32 = 0,
    parent_signal: i32 = 0,
    dumpable: u64 = 1,
    slots: i32[2] = [-1,-1],
    deadline: i64 = 0,
    quota: u64 = 0,
    inbox: mail::Inbox = mail::Inbox {},
    alarm: knix_timers::Schedule = knix_timers::Schedule {},
}

// A single non-blocking pipe bounds the entire process tree. A token is
// held until waitpid removes the corresponding zombie.
fn initialize(family: Family&, limit: i64, timeout: u32, output: u64) -> bool {
    if limit < 1 || limit > 64 || rt::sys_pipe(family.slots) != 0 { return false; }
    if rt::knix_darwin_fcntl_arg(family.slots[0],rt::D_F_SETFL,rt::D_O_NONBLOCK) != 0 { return false; }
    var tokens: u8[64] = [1;64];
    if limit > 1 && rt::sys_write(family.slots[1],tokens[0],(limit-1) as u64) != limit-1 { return false; }
    if timeout != 0 { family.deadline = rt::monotonic_ms() + timeout; }
    family.quota = rt::sys_mmap(0,4096,rt::PROT_READ | rt::PROT_WRITE,rt::MAP_SHARED | rt::MAP_ANON,-1,0);
    if family.quota == rt::MAP_FAILED { return false; }
    mail::initialize(family.inbox,family.quota+8);
    let _ = knix_darwin_x64::adjust_quota(family.quota,output as i64);
    return true;
}

fn return_slot(family: const Family&) {
    let byte: u8[1] = [1];
    let _ = rt::sys_write(family.slots[1],byte[0],1);
}

fn spawn(memory: const mem::GuestMemory&, family: Family&, flags: u64, child_stack: u64,
         child_tid: u64, frame: u64[:]) -> i64 {
    // fork and the Linux vfork convention. Shared-address-space threads
    // require a separate scheduler and cannot be modelled as a host fork.
    if (flags & 255) != 17 || (flags & ~0x12041ff) != 0 ||
       ((flags & 0x4100) != 0 && (flags & 0x4100) != 0x4100) { return -38; }
    if child_stack != 0 && (child_stack < 8 ||
       mem::accessible(memory,mem::GuestAddress {child_stack-8},mem::CAN_WRITE) < 8) { return -14; }
    if (flags & 0x1000000) != 0 && mem::accessible(memory,mem::GuestAddress {child_tid},mem::CAN_WRITE) < 4 { return -14; }
    var token: u8[1] = [0];
    if rt::sys_read(family.slots[0],token[0],1) != 1 { return -11; }
    let record = mail::reserve(family.inbox);
    if record == 0 { return_slot(family); return -11; }
    let parent_pid = rt::sys_getpid();
    let pid = rt::sys_fork();
    if pid < 0 { mail::publish(record,0); return_slot(family); return -11; }
    family.inbox.shared = true;
    if pid != 0 { mail::publish(record,pid); return pid; }
    family.inbox.current = record;
    family.inbox.notified = 0;
    mail::publish(record,rt::sys_getpid());
    family.alarm = knix_timers::Schedule {};
    family.carrier_parent = parent_pid;
    family.parent_signal = 0;
    family.parent = family.pid;
    family.pid = rt::sys_getpid();
    if family.deadline != 0 {
        let left = family.deadline - rt::monotonic_ms();
        if left <= 0 { rt::sys_fast_exit(124); }
        let timer = knix_darwin_x64::RealTimer { sec: left/1000, usec: ((left%1000)*1000) as i32 };
        if knix_darwin_x64::set_timer(0,timer,0) != 0 { rt::sys_fast_exit(125); }
    }
    if child_stack != 0 { frame[0] = child_stack; }
    if (flags & 0x1000000) != 0 {
        var bytes: u8[4] = [0;4];
        knix_stat::put_field(bytes[..],0,family.pid as u64,4);
        if !io::copy_out(memory,child_tid,bytes[..]) { rt::sys_fast_exit(125); }
    }
    return 0;
}

fn wait(memory: const mem::GuestMemory&, family: const Family&, which: u64, address: u64, flags: u64, usage: u64) -> i64 {
    let pid = (which as! u32) as! i32;
    if pid < -1 || (flags & ~11) != 0 { return -22; }
    if address != 0 && mem::accessible(memory,mem::GuestAddress {address},mem::CAN_WRITE) < 4 { return -14; }
    if usage != 0 && mem::accessible(memory,mem::GuestAddress {usage},mem::CAN_WRITE) < 144 { return -14; }
    var status: i32 = 0;
    var stats: u8[144] = [0;144];
    let got = knix_darwin_x64::wait_child(pid,status,((flags & 3) | ((flags & 8) << 1)) as i32,stats[0]);
    if got < 0 { return rt::last_linux_errno(); }
    if got == 0 { return 0; }
    if (status & 127) != 127 { mail::reap(family.inbox,got); return_slot(family); }
    if address != 0 {
        var bytes: u8[4] = [0;4];
        knix_stat::put_field(bytes[..],0,status as! u32,4);
        if !io::copy_out(memory,address,bytes[..]) { return -14; }
    }
    if usage != 0 && !io::copy_out(memory,usage,stats[..]) { return -14; }
    return got;
}

root struct Replacement {
    program: knix_program::ProgramImage = knix_program::ProgramImage {},
    image: u8[>..] = [],
    text: u8[>..] = [],
    argc: i64 = 0,
}

fn capture(memory: const mem::GuestMemory&, address: u64, buf: u8[>..]&) -> i64 {
    if address == 0 { return 0; }
    for i in knix_stack::MAX_ARG_COUNT+1 {
        let at = address + (i as u64)*8;
        if at < address || mem::accessible(memory,mem::GuestAddress {at},mem::CAN_READ) < 8 { return -14; }
        var ptr: u8[8] = [0;8];
        let _ = rt::knix_darwin_read_mem(ptr[0],io::backing(at),8);
        let p = knix_x64_user::unsigned_imm(ptr[..],8);
        if p == 0 { return i; }
        if i == knix_stack::MAX_ARG_COUNT { return -7; }
        let room = knix_stack::MAX_ARG_BYTES-buf.len;
        let limit = min(room as u64,mem::accessible(memory,mem::GuestAddress {p},mem::CAN_READ));
        if limit == 0 { return if room == 0 {-7} else {-14}; }
        var tmp: u8[knix_stack::MAX_ARG_BYTES] = [0;knix_stack::MAX_ARG_BYTES];
        let _ = rt::knix_darwin_read_mem(tmp[0],io::backing(p),limit);
        var n: i64 = 0;
        while n < (limit as i64) && tmp[n] != 0 { n += 1; }
        if n == (limit as i64) { return if n == room {-7} else {-14}; }
        buf.append(tmp[..n+1]);
    }
    return -7;
}

fn stage(next: Replacement&, memory: const mem::GuestMemory&, files: const fs::VirtualFiles&,
         tree: host::DarwinFs&, handles: fs::DescriptorTable&, name: u64, args: u64, env: u64) -> i64 {
    var raw: u8[>..] = [];
    if !io::path_at(memory,name,raw) { return -14; }
    var path: u8[>..] = [];
    let err = mounts::normalize(tree,handles,mounts::CWD,raw[..],path);
    if err < 0 { return err; }
    var rel: u8[>..] = [];
    let index = host::follow_mount(tree,path[..],rel);
    if index < 0 { return -2; }
    if !tree.mounts[index].read_only { return -13; }
    next.image.clear();
    next.text.clear();
    next.program = knix_program::ProgramImage {};
    if !host::read_mount_whole_file(tree,path[..],mem::MAX_IMAGE_BYTES,next.image) { return -2; }
    let read_interp = fn[fs: const host::DarwinFs& = tree](key: const u8[:], bytes: u8[>..]&) -> bool {
        var component: u8[>..] = [];
        let i = host::follow_mount(fs,key,component);
        return i >= 0 && fs.mounts[i].read_only && host::read_mount_whole_file(fs,key,mem::MAX_IMAGE_BYTES,bytes);
    };
    let problem = knix_program::plan_program_with(next.image,files,knix_elf::X86_64,next.program,
                                                  read_interp,mem::MAX_IMAGE_BYTES,0x480000000000);
    if problem != 0 { return if problem == knix_program::MISSING_INTERPRETER {-2} else {-8}; }
    next.argc = capture(memory,args,next.text);
    if next.argc < 0 { return next.argc; }
    if next.argc == 0 { next.text.push(0); next.argc = 1; }
    let count = capture(memory,env,next.text);
    if count < 0 { return count; }
    // Publish only after the complete executable, loader and vectors pass.
    host::fstr_set(tree.exe_path,path[..]);
    for i in fs::FD_LIMIT {
        if handles.close_on_exec[i] {
            let _, old = fs::close_and_release(handles,fs::GuestFd {i});
            mounts::release(tree,old);
        }
    }
    return 0;
}
