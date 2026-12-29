import shim.linux_clock;
import domain.execution.signal_mask;
import shim.linux_x86_64.signal_fd;
import platform.darwin_x64;
import shim.x86_64.user_mode;
import application.darwin_x64_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.event_counters;
import domain.resources.event_polls;
import platform.darwin_runtime;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.readiness;

namespace knix_darwin_x64_events;
namespace io = knix_darwin_x64_files;
namespace fs = knix_resources;
namespace mem = knix_execution;
namespace rt = knix_darwin_rt;
namespace ep = knix_event_polls;
namespace abi = knix_ready_abi;
namespace counters = knix_event_counters;

fn signal_fd(memory: const mem::GuestMemory&, handles: fs::DescriptorTable&, descriptor: u64,
             pointer: u64, size: u64, flags: u64) -> i64 {
    if size != 8 || (flags & ~0x80800) != 0 { return -22; }
    if mem::accessible(memory,mem::GuestAddress {pointer},mem::CAN_READ) < 8 { return -14; }
    var bytes: u8[8] = [0;8];
    let _ = rt::knix_darwin_read_mem(bytes[0],io::backing(pointer),8);
    let mask = mem::signal_mask_after(0,knix_elf::le64(bytes[..],0),mem::SET_MASK);
    var fd = ((descriptor & 0xffffffff) as! i32) as i64;
    if fd == -1 {
        fd = fs::open_resource(handles,.SignalFd,0,(flags & 0x80000) != 0,2 | (flags & 0x800));
        if fd < 0 { return -24; }
    }
    let index = fs::slot(handles,fs::GuestFd {fd});
    if index < 0 { return -9; }
    if handles.descriptions[index].kind != .SignalFd { return -22; }
    handles.descriptions[index].signal_mask = mask;
    return fd;
}

fn read_signals(memory: const mem::GuestMemory&, state: mem::SignalState&, actions: const mem::SignalActions&,
                file: fs::OpenFileDescription, ptr: u64, count: u64) -> i64 {
    let width = knix_x64_signal_fd::RECORD_SIZE;
    if count < (width as u64) { return -22; }
    var used: i64 = 0;
    while (file.signal_mask & mem::pending_mask(state)) != 0 && ((used+width) as u64) <= count {
        let address = ptr + (used as u64);
        if address < ptr || mem::accessible(memory,mem::GuestAddress {address},mem::CAN_WRITE) < (width as u64) {
            return if used == 0 {-14} else {used};
        }
        let item = mem::take_pending(state,actions,~file.signal_mask,true);
        if item.number == 0 { break; }
        var record: u8[knix_x64_signal_fd::RECORD_SIZE] = [0;knix_x64_signal_fd::RECORD_SIZE];
        knix_x64_signal_fd::write_record(record[..],item);
        if !io::copy_out(memory,address,record[..]) { return -14; }
        used += width;
    }
    return if used != 0 {used} else if (file.status_flags & 0x800) != 0 {-11} else {-35};
}

fn create(handles: fs::DescriptorTable&, number: u64, arg: u64, second: u64) -> i64 {
    let event = number == 284 || number == 290;
    if number == 213 && ((arg & 0xffffffff) as! i32) <= 0 { return -22; }
    let flags = if number == 290 { second & 0xffffffff } else if number == 291 { arg & 0xffffffff } else { 0 as u64 };
    if event && (flags & ~0x80801) != 0 || !event && (flags & ~0x80000) != 0 { return -22; }
    let id = fs::open_resource(handles, if event { fs::ResourceKind.EventCounter } else { fs::ResourceKind.EventPoll }, 0,
                               (flags & 0x80000) != 0, 2 | (flags & 0x800));
    if id < 0 { return -24; }
    if event {
        let index = fs::slot(handles, fs::GuestFd { id });
        handles.descriptions[index].event_counter = counters::Counter {
            count: arg & 0xffffffff, semaphore: (flags & 1) != 0
        };
    }
    return id;
}

fn transfer(memory: const mem::GuestMemory&, handles: fs::DescriptorTable&, fd: u64,
            read: bool, address: u64, length: u64) -> i64 {
    if length < 8 { return -22; }
    let slot = fs::slot(handles, fs::GuestFd { (fd & 0xffffffff) as i64 });
    if slot < 0 || handles.descriptions[slot].kind != .EventCounter { return -9; }
    let blocked: i64 = if (handles.descriptions[slot].status_flags & 0x800) != 0 { -11 } else { -35 };
    let counter: counters::Counter& = handles.descriptions[slot].event_counter;
    var data: u8[8] = [0; 8];
    if read {
        if counter.count == 0 { return blocked; }
        if mem::accessible(memory, mem::GuestAddress { address }, mem::CAN_WRITE) < 8 { return -14; }
        knix_stat::put_field(data[..], 0, counters::take(counter), 8);
        if !io::copy_out(memory, address, data[..]) { return -14; }
    } else {
        if mem::accessible(memory, mem::GuestAddress { address }, mem::CAN_READ) < 8 { return -14; }
        let _ = rt::knix_darwin_read_mem(data[0], io::backing(address), 8);
        let value = knix_elf::le64(data[..], 0);
        if value == counters::INVALID_VALUE { return -22; }
        if !counters::try_add(counter, value) { return blocked; }
    }
    return 8;
}

fn control(memory: const mem::GuestMemory&, handles: const fs::DescriptorTable&, polls: ep::EventPolls&,
           epfd: u64, op: u64, fd: u64, address: u64) -> i64 {
    let owner = fs::slot(handles, fs::GuestFd { (epfd & 0xffffffff) as i64 });
    let descriptor = (fd & 0xffffffff) as i64;
    let target = fs::slot(handles, fs::GuestFd { descriptor });
    if owner < 0 || target < 0 { return -9; }
    if owner == target || handles.descriptions[owner].kind != .EventPoll { return -22; }
    let kind = handles.descriptions[target].kind;
    if kind != .EventCounter && kind != .SignalFd && !fs::is_pipe(kind) && kind != .NetSocket && kind != .UnixSocket { return -1; }
    ep::purge(polls, handles);
    let index = ep::find(polls, owner, descriptor, target);
    if op == abi::EPOLL_CTL_DEL {
        if index < 0 { return -2; }
        ep::remove(polls, index);
        return 0;
    }
    if op != abi::EPOLL_CTL_ADD && op != abi::EPOLL_CTL_MOD { return -22; }
    var bytes: u8[12] = [0; 12];
    if mem::accessible(memory, mem::GuestAddress { address }, mem::CAN_READ) < 12 { return -14; }
    let _ = rt::knix_darwin_read_mem(bytes[0], io::backing(address), 12);
    let interest = knix_elf::le32(bytes[..], 0);
    let exclusive = (interest & abi::EPOLL_EXCLUSIVE) != 0;
    if exclusive {
        let allowed = abi::EPOLL_EXCLUSIVE | abi::EPOLL_EDGE | abi::POLLIN | abi::POLLOUT | abi::POLLERR | abi::POLLHUP;
        if op != abi::EPOLL_CTL_ADD || kind != .NetSocket || (interest & ~allowed) != 0 { return -22; }
    }
    if op == abi::EPOLL_CTL_MOD && index >= 0 && polls.registrations[index].exclusive { return -22; }
    let watch = ep::Registration {
        owner: owner, owner_identity: handles.descriptions[owner].identity, descriptor: descriptor,
        target: target, target_identity: handles.descriptions[target].identity, nested: false,
        interest: interest | abi::POLLERR | abi::POLLHUP,
        edge: (interest & abi::EPOLL_EDGE) != 0, oneshot: (interest & abi::EPOLL_ONESHOT) != 0,
        data: knix_elf::le64(bytes[..], 4), exclusive: exclusive
    };
    if op == abi::EPOLL_CTL_ADD {
        if index >= 0 { return -17; }
        if polls.registrations.len >= ep::WATCH_LIMIT { return -28; }
        polls.registrations.push(watch);
    } else {
        if index < 0 { return -2; }
        polls.registrations[index] = watch;
    }
    return 0;
}

fn collect(memory: const mem::GuestMemory&, handles: const fs::DescriptorTable&,
        polls: ep::EventPolls&, epfd: u64, output: u64, limit: u64, pending: u64) -> i64 {
    let owner = fs::slot(handles, fs::GuestFd { (epfd & 0xffffffff) as i64 });
    if owner < 0 { return -9; }
    if handles.descriptions[owner].kind != .EventPoll || limit == 0 || limit > 0xaaaaaaa { return -22; }
    ep::purge(polls, handles);
    for i in polls.registrations.len {
        let watch = polls.registrations[i];
        if watch.owner != owner || !watch.enabled { continue; }
        let desc = handles.descriptions[watch.target];
        var ready: u32 = 0;
        var reads: u64 = 0;
        var writes: u64 = 0;
        if desc.kind == .SignalFd {
            if (desc.signal_mask & pending) != 0 { ready |= abi::READABLE; }
        } else if desc.kind == .EventCounter {
            if desc.event_counter.count > 0 { ready |= abi::READABLE; }
            if desc.event_counter.count < counters::MAX_COUNT { ready |= abi::WRITABLE; }
            reads = desc.event_counter.writes;
            writes = desc.event_counter.reads;
        } else if fs::is_pipe(desc.kind) || desc.kind == .NetSocket || desc.kind == .UnixSocket {
            let reading = desc.kind == .PipeRead;
            var event = rt::DarwinPollFd { fd: desc.resource as i32, events: if reading {1} else if desc.kind == .PipeWrite {4} else {5} };
            if rt::sys_poll(event,1,0) < 0 { return rt::last_linux_errno(); }
            let bits = if fs::is_pipe(desc.kind) {pipe_events(event.fd,reading,event.revents)} else {event.revents as! u16};
            if (bits & 1) != 0 { ready |= abi::READABLE; }
            if (bits & 4) != 0 { ready |= abi::WRITABLE; }
            if (bits & 8) != 0 { ready |= abi::POLLERR; }
            if (bits & 16) != 0 { ready |= abi::POLLHUP; }
        }
        ep::refresh(polls, i, ready, abi::READABLE, abi::WRITABLE, reads, writes);
    }
    let through = polls.sequence;
    var count: i64 = 0;
    while count < (limit as i64) {
        let index = ep::next(polls, owner, through);
        if index < 0 { break; }
        var item: u8[12] = [0; 12];
        knix_stat::put_field(item[..], 0, polls.registrations[index].current, 4);
        knix_stat::put_field(item[..], 4, polls.registrations[index].data, 8);
        let at = output + (count as u64) * 12;
        if at < output || !io::copy_out(memory, at, item[..]) { return if count == 0 { -14 } else { count }; }
        ep::delivered(polls, index);
        count += 1;
    }
    return count;
}

// Wait on the host descriptors for this epoll instance. Registering all
// sockets for write would spin on connections interested only in reads.
fn wait(memory: const mem::GuestMemory&, handles: const fs::DescriptorTable&,
        polls: ep::EventPolls&, epfd: u64, output: u64, limit: u64, timeout: u64, pending: u64) -> i64 {
    let found = collect(memory,handles,polls,epfd,output,limit,pending);
    let ms = timeout as! i32;
    if found != 0 || ms == 0 { return found; }
    let owner = fs::slot(handles,fs::GuestFd {(epfd & 0xffffffff) as i64});
    var fds: rt::DarwinPollFd[ep::WATCH_LIMIT] = [rt::DarwinPollFd {};ep::WATCH_LIMIT];
    var n: i64 = 0;
    for watch in polls.registrations {
        if watch.owner != owner || !watch.enabled { continue; }
        let desc = handles.descriptions[watch.target];
        if !fs::is_pipe(desc.kind) && desc.kind != .NetSocket && desc.kind != .UnixSocket { continue; }
        let interest = if watch.edge { watch.interest & ~watch.current } else { watch.interest };
        if (interest & 5) == 0 && watch.edge && watch.current != 0 { continue; }
        fds[n] = rt::DarwinPollFd {fd: desc.resource as i32,events: (interest & 5) as i16};
        n += 1;
    }
    let rc = rt::sys_poll(fds[0],n as u32,ms);
    if rc < 0 { return rt::last_linux_errno(); }
    if rc == 0 { return 0; }
    return collect(memory,handles,polls,epfd,output,limit,pending);
}

// Darwin also advertises a readable EOF on an empty pipe. Linux separates
// data readiness from the last writer closing.
fn pipe_events(fd: i32, reading: bool, mask: i16) -> u16 {
    var bits = (mask as! u16) & 0x3f;
    if (bits & 16) != 0 {
        if !reading { return (bits & ~16) | 8; }
        var count: i32 = 0;
        if knix_darwin_x64::pipe_bytes(fd,0x4004667f,count) == 0 && count == 0 { bits &= ~1; }
    }
    return bits;
}

fn poll_list(memory: const mem::GuestMemory&, handles: const fs::DescriptorTable&, ptr: u64, count: u64, timeout: u64, pending: u64) -> i64 {
    if count > (handles.allocation_limit as u64) || count > 256 { return -22; }
    if count > 0 && mem::accessible(memory,mem::GuestAddress {ptr},mem::CAN_READ | mem::CAN_WRITE) < count*8 { return -14; }
    var data: u8[2048] = [0;2048];
    if count > 0 { let _ = rt::knix_darwin_read_mem(data[0],io::backing(ptr),count*8); }
    let ready = poll_buffer(handles,data[..],count,timeout,pending);
    if ready < 0 || count == 0 { return ready; }
    return if io::copy_out(memory,ptr,data[..(count*8) as i64]) {ready} else {-14};
}

fn poll_buffer(handles: const fs::DescriptorTable&, data: u8[:], count: u64, timeout: u64, pending: u64) -> i64 {
    var fds: rt::DarwinPollFd[256] = [rt::DarwinPollFd {};256];
    var ready: i64 = 0;
    for i in count as i64 {
        let at = i*8;
        let fd = knix_x64_user::unsigned_imm(data[at..],4) as! i32;
        let request = knix_x64_user::unsigned_imm(data[at+4..],2) & 7;
        fds[i].fd = -1;
        var bits: u64 = 0;
        if fd >= 0 {
            let desc, valid = fs::describe(handles,fs::GuestFd {fd});
            if !valid { bits = 32; }
            else if fs::is_pipe(desc.kind) || desc.kind == .NetSocket || desc.kind == .UnixSocket {
                fds[i] = rt::DarwinPollFd { fd: desc.resource as i32, events: request as i16 };
            } else if desc.kind == .SignalFd {
                if (desc.signal_mask & pending) != 0 { bits |= request & 1; }
            } else if desc.kind == .EventCounter {
                if desc.event_counter.count > 0 { bits |= request & 1; }
                if desc.event_counter.count < counters::MAX_COUNT { bits |= request & 4; }
            } else { bits = request & 5; }
        }
        knix_stat::put_field(data[..],at+6,bits,2);
        if bits != 0 { ready += 1; }
    }
    let ms = if ready != 0 {0} else {timeout as! i32};
    if rt::sys_poll(fds[0],count as u32,ms) < 0 { return rt::last_linux_errno(); }
    for i in count as i64 {
        if fds[i].fd < 0 || fds[i].revents == 0 { continue; }
        let id = knix_x64_user::unsigned_imm(data[i*8..],4);
        let desc, _ = fs::describe(handles,fs::GuestFd {id as i64});
        let bits = if fs::is_pipe(desc.kind) {pipe_events(fds[i].fd,desc.kind == .PipeRead,fds[i].revents)} else {fds[i].revents as! u16};
        if bits != 0 { ready += 1; }
        knix_stat::put_field(data[..],i*8+6,bits,2);
    }
    return ready;
}

// select counts ready bits, unlike poll which counts descriptors. Preserve
// all three input sets until a complete result is available.
fn select_sets(memory: const mem::GuestMemory&, handles: const fs::DescriptorTable&, nfds: u64,
               read: u64, write: u64, except: u64, timeout: u64, pending: u64, cap: i64, nanoseconds: bool) -> i64 {
    if nfds > 256 { return -22; }
    let pointers: u64[3] = [read,write,except];
    let requests: u64[3] = [1,4,2];
    let reported: u64[3] = [25,12,2];
    let size = ((nfds+63)/64)*8;
    var input: u8[96] = [0;96];
    var output: u8[96] = [0;96];
    for address,k in pointers {
        if address == 0 || size == 0 { continue; }
        if mem::accessible(memory,mem::GuestAddress {address},mem::CAN_READ|mem::CAN_WRITE) < size { return -14; }
        let _ = rt::knix_darwin_read_mem(input[k*32],io::backing(address),size);
    }
    var duration: i64 = -1;
    var time: u8[16] = [0;16];
    if timeout != 0 {
        if mem::accessible(memory,mem::GuestAddress {timeout},mem::CAN_READ|mem::CAN_WRITE) < 16 { return -14; }
        let _ = rt::knix_darwin_read_mem(time[0],io::backing(timeout),16);
        duration = knix_linux_clock::decode_duration(time[..],!nanoseconds);
        if duration < 0 { return -22; }
    }
    var poll: u8[2048] = [0;2048];
    for i in nfds as i64 {
        var interest: u64 = 0;
        for k in 3 {
            if (input[k*32+i/8] & (1 << (i%8))) != 0 { interest |= requests[k]; }
        }
        knix_stat::put_field(poll[..],i*8,if interest != 0 {i as u64} else {0xffffffff},4);
        knix_stat::put_field(poll[..],i*8+4,interest,2);
    }
    let started = rt::monotonic_ms();
    let ms = if duration < 0 {cap} else {min(cap,knix_linux_clock::ceil_milliseconds(duration))};
    let result = poll_buffer(handles,poll[..],nfds,ms as u64,pending);
    if result < 0 { return result; }
    if timeout != 0 {
        let elapsed = max(0,rt::monotonic_ms()-started);
        duration = max(0,duration-elapsed*1000000);
        knix_linux_clock::encode_time(time[..],duration,!nanoseconds);
        if !io::copy_out(memory,timeout,time[..]) { return -14; }
    }
    if result == 0 && duration != 0 { return -115; }
    var bits: i64 = 0;
    for i in nfds as i64 {
        let events = knix_x64_user::unsigned_imm(poll[i*8+6..],2);
        if (events & 32) != 0 { return -9; }
        for k in 3 {
            let at = k*32+i/8;
            let bit = (1 as u8) << (i%8);
            if (input[at] & bit) != 0 && (events & reported[k]) != 0 {
                output[at] |= bit;
                bits += 1;
            }
        }
    }
    for address,k in pointers {
        if address != 0 && size > 0 && !io::copy_out(memory,address,output[k*32..k*32+(size as i64)]) { return -14; }
    }
    return bits;
}
