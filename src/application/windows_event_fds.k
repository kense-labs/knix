import application.file_calls;
import application.windows_code;
import application.windows_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.event_counters;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_event_fds;

let SEMAPHORE: u64 = 1;
let FIONBIO: u64 = 0x5421;
let FIONCLEX: u64 = 0x5450;
let FIOCLEX: u64 = 0x5451;
let VALUE_BYTES: i64 = 8;

fn create(table: knix_resources::DescriptorTable&, initial: u64, flags: u64) -> i64 {
    if (flags & ~(knix_io::O_CLOEXEC | knix_io::O_NONBLOCK | SEMAPHORE)) != 0 { return knix_abi::ERR_INVAL; }
    let opened = knix_resources::open_resource(table, .EventCounter, 0, (flags & knix_io::O_CLOEXEC) != 0,
                                               2 | (flags & knix_io::O_NONBLOCK));
    if opened < 0 { return knix_io::fd_result(opened); }
    table.descriptions[table.entries[opened]].event_counter = knix_event_counters::Counter {
        initial & 0xffffffff, (flags & SEMAPHORE) != 0
    };
    return opened;
}

fn description(table: const knix_resources::DescriptorTable&, operation: u64, fd: u64) -> i64 {
    if operation != knix_abi::SYS_READ && operation != knix_abi::SYS_READV &&
       operation != knix_abi::SYS_WRITE && operation != knix_abi::SYS_WRITEV && operation != knix_abi::SYS_IOCTL { return -1; }
    let index = knix_resources::slot(table, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
    return if index >= 0 && table.descriptions[index].kind == .EventCounter { index } else { -1 };
}

fn reading(operation: u64) -> bool {
    return operation == knix_abi::SYS_READ || operation == knix_abi::SYS_READV;
}

fn submit(requests: knix_windows_io::IoRequests&, slot: i64, table: knix_resources::DescriptorTable&,
          memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
          index: i64, operation: u64, address: u64, count: u64) -> i64 {
    var request = knix_windows_io::IoRequest { index, operation, address, count };
    if operation == knix_abi::SYS_READV || operation == knix_abi::SYS_WRITEV {
        var spans: knix_windows_io::WriteSpan[>..] = [];
        let status = knix_windows_io::load_vectors(memory, code, address, count, spans);
        if status < 0 { return status; }
        for span in spans {
            if span.address >= knix_execution::USER_END || span.size > knix_execution::USER_END - span.address {
                return knix_abi::ERR_FAULT;
            }
        }
        request.length = knix_windows_io::save_vectors(requests, slot, spans[..]);
        if request.length == 0 { return 0; }
        request.vector_count = spans.len;
    } else if address >= knix_execution::USER_END || count > knix_execution::USER_END - address {
        return knix_abi::ERR_FAULT;
    }
    knix_windows_io::hold(requests, slot, table, request);
    return resume(requests, slot, table, memory, code, true);
}

fn ioctl(table: knix_resources::DescriptorTable&, memory: const knix_execution::GuestMemory&,
         code: const knix_x64_code::CodeMap&, fd: knix_resources::GuestFd, request: u64, address: u64) -> i64 {
    if request == FIOCLEX || request == FIONCLEX {
        knix_resources::set_close_on_exec(table, fd, request == FIOCLEX);
        return 0;
    }
    if request != FIONBIO { return knix_abi::ERR_NOTTY; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < 4 {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[4] = [0; 4];
    knix_windows_code::read(code, address, bytes[..]);
    let file: knix_resources::OpenFileDescription& = table.descriptions[knix_resources::slot(table, fd)];
    file.status_flags &= ~knix_io::O_NONBLOCK;
    if knix_elf::le32(bytes[..], 0) != 0 { file.status_flags |= knix_io::O_NONBLOCK; }
    return 0;
}

fn ready(request: knix_windows_io::IoRequest, file: const knix_resources::OpenFileDescription&) -> bool {
    if reading(request.operation) { return file.event_counter.count != 0; }
    return knix_event_counters::has_room(file.event_counter, request.event_value);
}

fn resume(requests: knix_windows_io::IoRequests&, slot: i64, table: knix_resources::DescriptorTable&,
          memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, initial: bool = false) -> i64 {
    let request: knix_windows_io::IoRequest& = requests.entries[slot];
    let file: knix_resources::OpenFileDescription& = table.descriptions[request.description];
    let single: knix_windows_io::WriteSpan[1] = [knix_windows_io::WriteSpan { request.address, request.length }];
    let begin = slot * knix_windows_io::MAX_IOV;
    let spans: const knix_windows_io::WriteSpan[:] = if request.vector_count != 0 {
        requests.vectors[begin..begin + request.vector_count]
    } else { single[..] };
    let nonblocking = (file.status_flags & knix_io::O_NONBLOCK) != 0;
    let result = if reading(request.operation) {
        read(memory, file.event_counter, spans, request.length, initial && nonblocking)
    } else { write(memory, code, file.event_counter, spans, request, nonblocking) };
    if result != knix_windows_io::WAIT { knix_windows_io::finish(requests, slot, table); }
    return result;
}

fn read(memory: const knix_execution::GuestMemory&, counter: knix_event_counters::Counter&,
        spans: const knix_windows_io::WriteSpan[:], length: u64, nonblocking: bool) -> i64 {
    if length < VALUE_BYTES { return knix_abi::ERR_INVAL; }
    let value = knix_event_counters::take(counter);
    if value == 0 { return if nonblocking { knix_abi::ERR_AGAIN } else { knix_windows_io::WAIT }; }
    var bytes: u8[VALUE_BYTES] = [0; VALUE_BYTES];
    knix_stat::put_field(bytes[..], 0, value, VALUE_BYTES);
    return if knix_windows_io::copy_to_guest(memory, spans, 0, bytes[..]) { VALUE_BYTES } else { knix_abi::ERR_FAULT };
}

fn write(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
         counter: knix_event_counters::Counter&, spans: const knix_windows_io::WriteSpan[:],
         request: knix_windows_io::IoRequest&, nonblocking: bool) -> i64 {
    // The kernel copies each word before waiting for space. Later vectors are read as they are reached.
    for index in request.completed / VALUE_BYTES..spans.len {
        let span = spans[index];
        let captured = request.event_value != knix_event_counters::INVALID_VALUE;
        if !captured {
            let value, status = read_value(memory, code, span);
            if status < 0 { return if request.completed != 0 { request.completed } else { status }; }
            request.event_value = value;
        }
        if !knix_event_counters::try_add(counter, request.event_value) {
            if captured || !nonblocking { return knix_windows_io::WAIT; }
            return if request.completed != 0 { request.completed } else { knix_abi::ERR_AGAIN };
        }
        request.event_value = knix_event_counters::INVALID_VALUE;
        request.completed += VALUE_BYTES;
    }
    return request.completed;
}

fn read_value(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
              span: knix_windows_io::WriteSpan) -> u64, i64 {
    if span.size != VALUE_BYTES { return 0, knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_READ) < VALUE_BYTES {
        return 0, knix_abi::ERR_FAULT;
    }
    var bytes: u8[VALUE_BYTES] = [0; VALUE_BYTES];
    knix_windows_code::read(code, span.address, bytes[..]);
    let value = knix_elf::le64(bytes[..], 0);
    return value, if value == knix_event_counters::INVALID_VALUE { knix_abi::ERR_INVAL } else { 0 };
}
