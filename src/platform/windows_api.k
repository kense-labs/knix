namespace knix_win;

// Win64 layouts used by the operating system calls below.
struct SecurityAttributes {
    size: u32 = 24,
    alignment: u32 = 0,
    descriptor: u64 = 0,
    inherit: i32 = 0,
    tail: u32 = 0,
}

struct ConsoleInput {
    kind: u16 = 0,
    alignment: u16 = 0,
    down: i32 = 0,
    repeat: u16 = 0,
    virtual_key: u16 = 0,
    scan_code: u16 = 0,
    character: u16 = 0,
    controls: u32 = 0,
}

struct ConsoleBuffer {
    width: i16 = 0,
    height: i16 = 0,
    cursor_x: i16 = 0,
    cursor_y: i16 = 0,
    attributes: u16 = 0,
    left: i16 = 0,
    top: i16 = 0,
    right: i16 = 0,
    bottom: i16 = 0,
    max_width: i16 = 0,
    max_height: i16 = 0,
}

struct SecurityCapabilities {
    sid: u64 = 0,
    capabilities: u64 = 0,
    count: u32 = 0,
    reserved: u32 = 0,
}

struct StartupInfo {
    size: u32 = 112,
    reserved: u8[56] = [0; 56],
    flags: u32 = 0x100,
    display_and_reserved: u8[16] = [0; 16],
    input: u64 = 0,
    output: u64 = 0,
    diagnostics: u64 = 0,
    attributes: u64 = 0,
}

struct ProcessInformation {
    process: u64 = 0,
    thread: u64 = 0,
    pid: u32 = 0,
    tid: u32 = 0,
}

struct JobLimits {
    user_time: u64[2] = [0; 2],
    flags: u32 = 0x2008,
    first_alignment: u32 = 0,
    working_set: u64[2] = [0; 2],
    active_processes: u32 = 1,
    second_alignment: u32 = 0,
    affinity: u64 = 0,
    priority_class: u32 = 0,
    scheduling_class: u32 = 0,
    io_counts: u64[6] = [0; 6],
    memory_limits_and_peaks: u64[4] = [0; 4],
}

struct MemoryInfo {
    base: u64 = 0,
    allocation: u64 = 0,
    allocation_protection: u32 = 0,
    partition_and_alignment: u32 = 0,
    size: u64 = 0,
    state: u32 = 0,
    protection: u32 = 0,
    kind: u32 = 0,
    tail: u32 = 0,
}

struct TokenSid {
    sid: u64 = 0,
    data: u8[80] = [0; 80],
}

extern fn knix_windows_compare_exchange_word(address: u64, expected: u32, desired: u32) -> u32;
extern fn knix_windows_byte_address(byte: const u8&) -> u64;

fn wide_ptr(s: const u16[:]) -> u64 { return if s.len == 0 { 0 } else { knix_windows_byte_address(bytes_of(s)[0]) }; }
fn words_ptr(s: const u64[:]) -> u64 { return if s.len == 0 { 0 } else { knix_windows_byte_address(bytes_of(s)[0]) }; }
fn dwords_ptr(s: const u32[:]) -> u64 { return if s.len == 0 { 0 } else { knix_windows_byte_address(bytes_of(s)[0]) }; }

extern "kernel32.dll" {
    fn last_error() -> u32 = "GetLastError";
    fn current_process() -> u64 = "GetCurrentProcess";
    fn module_handle_raw(name: u64) -> u64 = "GetModuleHandleW";
    fn procedure(module: u64, name: const u8&) -> u64 = "GetProcAddress";
    fn close_handle(handle: u64) -> i32 = "CloseHandle";
    fn heap() -> u64 = "GetProcessHeap";
    fn heap_alloc(heap: u64, flags: u32, size: u64) -> u64 = "HeapAlloc";
    fn heap_free(heap: u64, flags: u32, memory: u64) -> i32 = "HeapFree";
    fn local_free(memory: u64) -> u64 = "LocalFree";
    fn wide_length(text: u64) -> i32 = "lstrlenW";
    fn utf8_to_wide_raw(page: u32, flags: u32, input: const u8&, length: i32,
                        output: u64, capacity: i32) -> i32 = "MultiByteToWideChar";
    fn open_file_by_id_raw(volume: u64, identity: u64, access: u32, share: u32, attributes: u64,
                           flags: u32) -> u64 = "OpenFileById";
    fn final_path_raw(handle: u64, path: u64, capacity: u32, flags: u32) -> u32 = "GetFinalPathNameByHandleW";
    fn wide_to_utf8_raw(page: u32, flags: u32, source: u64, length: i32,
                        destination: u8&, capacity: i32, fallback: u64, used_fallback: u64) -> i32 = "WideCharToMultiByte";
    fn reopen_file(handle: u64, access: u32, share: u32, flags: u32) -> u64 = "ReOpenFile";
    fn precise_file_time(time: u64&) = "GetSystemTimePreciseAsFileTime";
    fn set_file_time(handle: u64, created: u64, accessed: const u64&, modified: const u64&) -> i32 = "SetFileTime";
    fn file_information_ex_raw(handle: u64, kind: u32, info: u64, size: u32) -> i32 = "GetFileInformationByHandleEx";
    fn file_information_raw(handle: u64, info: u64) -> i32 = "GetFileInformationByHandle";
    fn open_file_raw(path: u64, access: u32, share: u32, security: u64,
                     creation: u32, flags: u32, template: u64) -> u64 = "CreateFileW";
    fn open_inherited_file_raw(path: u64, access: u32, share: u32, security: const SecurityAttributes&,
                               creation: u32, flags: u32, template: u64) -> u64 = "CreateFileW";
    fn file_type(file: u64) -> u32 = "GetFileType";
    fn file_size(file: u64, size: i64&) -> i32 = "GetFileSizeEx";
    fn lock_file(file: u64, flags: u32, reserved: u32, low: u32, high: u32, overlap: u64[4]&) -> i32 = "LockFileEx";
    fn unlock_file(file: u64, reserved: u32, low: u32, high: u32, overlap: u64[4]&) -> i32 = "UnlockFileEx";
    fn seek_file(file: u64, distance: i64, position: i64&, method: u32) -> i32 = "SetFilePointerEx";
    fn read_bytes(file: u64, buffer: u8&, size: u32, read: u32&, overlapped: u64) -> i32 = "ReadFile";
    fn read_words_raw(file: u64, buffer: u64, size: u32, read: u32&, overlapped: u64) -> i32 = "ReadFile";
    fn write_bytes(file: u64, buffer: const u8&, size: u32, written: u32&, overlapped: u64) -> i32 = "WriteFile";
    fn write_words_raw(file: u64, buffer: u64, size: u32, written: u32&, overlapped: u64) -> i32 = "WriteFile";
    fn peek_pipe(pipe: u64, buffer: u64, capacity: u32, read: u64, available: u32&, remaining: u64) -> i32 = "PeekNamedPipe";
    fn create_pipe(read: u64&, write: u64&, security: const SecurityAttributes&, size: u32) -> i32 = "CreatePipe";
    fn set_handle_information(handle: u64, mask: u32, flags: u32) -> i32 = "SetHandleInformation";
    fn console_mode(handle: u64, mode: u32&) -> i32 = "GetConsoleMode";
    fn set_console_mode(handle: u64, mode: u32) -> i32 = "SetConsoleMode";
    fn console_input_count(handle: u64, count: u32&) -> i32 = "GetNumberOfConsoleInputEvents";
    fn read_console_input(handle: u64, record: ConsoleInput&, count: u32, read: u32&) -> i32 = "ReadConsoleInputW";
    fn console_buffer(handle: u64, info: ConsoleBuffer&) -> i32 = "GetConsoleScreenBufferInfo";
    fn console_output_page() -> u32 = "GetConsoleOutputCP";
    fn set_console_output_page(page: u32) -> i32 = "SetConsoleOutputCP";
    fn standard_handle(which: i32) -> u64 = "GetStdHandle";
    fn temp_path_raw(capacity: u32, output: u64) -> u32 = "GetTempPathW";
    fn module_path_raw(module: u64, output: u64, capacity: u32) -> u32 = "GetModuleFileNameW";
    fn create_directory_raw(path: u64, security: const SecurityAttributes&) -> i32 = "CreateDirectoryW";
    fn remove_directory_raw(path: u64) -> i32 = "RemoveDirectoryW";
    fn copy_file_raw(source: u64, target: u64, exclusive: i32) -> i32 = "CopyFileW";
    fn delete_file_raw(path: u64) -> i32 = "DeleteFileW";
    fn create_file_mapping(file: u64, security: u64, protection: u32, size_high: u32,
                           size_low: u32, name: u64) -> u64 = "CreateFileMappingW";
    fn map_view(mapping: u64, access: u32, offset_high: u32, offset_low: u32, size: u64) -> u64 = "MapViewOfFile";
    fn unmap_view(address: u64) -> i32 = "UnmapViewOfFile";
    fn query_memory(address: u64, info: MemoryInfo&, length: u64) -> u64 = "VirtualQuery";
    fn virtual_alloc(address: u64, size: u64, flags: u32, protection: u32) -> u64 = "VirtualAlloc";
    fn virtual_free(address: u64, size: u64, flags: u32) -> i32 = "VirtualFree";
    fn virtual_protect(address: u64, size: u64, protection: u32, previous: u32&) -> i32 = "VirtualProtect";
    fn flush_instructions(process: u64, address: u64, size: u64) -> i32 = "FlushInstructionCache";
    fn duplicate_handle(parent: u64, source: u64, target: u64, out: u64&, access: u32,
                        inherit: i32, options: u32) -> i32 = "DuplicateHandle";
    fn create_job(security: u64, name: u64) -> u64 = "CreateJobObjectW";
    fn set_job_limits(job: u64, kind: i32, limits: const JobLimits&, size: u32) -> i32 = "SetInformationJobObject";
    fn process_in_job(process: u64, job: u64, result: i32&) -> i32 = "IsProcessInJob";
    fn initialize_attributes(list: u64, count: u32, flags: u32, bytes: u64&) -> i32 = "InitializeProcThreadAttributeList";
    fn delete_attributes(list: u64) = "DeleteProcThreadAttributeList";
    fn set_capabilities(list: u64, flags: u32, kind: u64, value: const SecurityCapabilities&, size: u64,
                        previous: u64, returned: u64) -> i32 = "UpdateProcThreadAttribute";
    fn set_handle_list_raw(list: u64, flags: u32, kind: u64, first: u64, bytes: u64,
                           previous: u64, returned: u64) -> i32 = "UpdateProcThreadAttribute";
    fn environment_value_raw(name: u64, value: u64, capacity: u32) -> u32 = "GetEnvironmentVariableW";
    fn windows_directory_raw(buffer: u64, capacity: u32) -> u32 = "GetWindowsDirectoryW";
    fn create_process_raw(image: u64, command: u64, process_security: u64, thread_security: u64,
                          inherit: i32, flags: u32, environment: u64, directory: u64,
                          startup: const StartupInfo&, result: ProcessInformation&) -> i32 = "CreateProcessW";
    fn resume_thread(thread: u64) -> u32 = "ResumeThread";
    fn create_thread(security: u64, stack_size: u64, start: u64, argument: u64,
                     flags: u32, tid: u64) -> u64 = "CreateThread";
    fn terminate_thread(thread: u64, code: u32) -> i32 = "TerminateThread";
    fn terminate_process(process: u64, code: u32) -> i32 = "TerminateProcess";
    fn exit_process(code: u32) = "ExitProcess";
    fn thread_exit_code(thread: u64, result: u32&) -> i32 = "GetExitCodeThread";
    fn thread_times(thread: u64, created: u64&, exited: u64&, kernel: u64&, user: u64&) -> i32 = "GetThreadTimes";
    fn create_event(security: u64, manual_reset: i32, signaled: i32, name: u64) -> u64 = "CreateEventW";
    fn create_inherited_event(security: const SecurityAttributes&, manual_reset: i32, signaled: i32, name: u64) -> u64 = "CreateEventW";
    fn create_mutex(security: const SecurityAttributes&, owner: i32, name: u64) -> u64 = "CreateMutexW";
    fn release_mutex(mutex: u64) -> i32 = "ReleaseMutex";
    fn signal_event(event: u64) -> i32 = "SetEvent";
    fn signal_and_wait(signal: u64, waiting: u64, timeout: u32, alertable: i32) -> u32 = "SignalObjectAndWait";
    fn wait_for_handles_raw(count: u32, first: u64, all: i32, timeout: u32) -> u32 = "WaitForMultipleObjects";
    fn add_exception_handler(first: u32, address: u64) -> u64 = "AddVectoredExceptionHandler";
    fn remove_exception_handler(handler: u64) -> u32 = "RemoveVectoredExceptionHandler";
    fn wait(handle: u64, timeout: u32) -> u32 = "WaitForSingleObject";
    fn tick_count() -> u64 = "GetTickCount64";
    fn exit_code(process: u64, result: u32&) -> i32 = "GetExitCodeProcess";
}

extern "api-ms-win-core-realtime-l1-1-0.dll" {
    fn interrupt_time(time: u64&) = "QueryInterruptTimePrecise";
    fn unbiased_interrupt_time(time: u64&) = "QueryUnbiasedInterruptTimePrecise";
}

extern "ntdll.dll" {
    fn query_system_information_raw(kind: u32, buffer: u64, capacity: u32, length: u32&) -> i32 = "NtQuerySystemInformation";
}

extern "advapi32.dll" {
    fn open_process_token(process: u64, access: u32, token: u64&) -> i32 = "OpenProcessToken";
    fn token_value(token: u64, class: i32, value: i32&, size: u32, needed: u32&) -> i32 = "GetTokenInformation";
    fn token_sid(token: u64, class: i32, value: TokenSid&, size: u32, needed: u32&) -> i32 = "GetTokenInformation";
    fn equal_sid(left: u64, right: u64) -> i32 = "EqualSid";
    fn free_sid(sid: u64) -> u64 = "FreeSid";
    fn sid_string(sid: u64, output: u64&) -> i32 = "ConvertSidToStringSidW";
    fn security_descriptor_raw(sddl: u64, revision: u32, descriptor: u64&, size: u64) -> i32 = "ConvertStringSecurityDescriptorToSecurityDescriptorW";
    fn set_file_security_raw(path: u64, information: u32, descriptor: u64) -> i32 = "SetFileSecurityW";
}

extern "userenv.dll" {
    fn create_profile_raw(name: u64, display: u64, description: u64,
                          capabilities: u64, count: u32, sid: u64&) -> i32 = "CreateAppContainerProfile";
    fn delete_profile_raw(name: u64) -> i32 = "DeleteAppContainerProfile";
}

extern "bcrypt.dll" {
    fn random(provider: u64, buffer: u8&, count: u32, options: u32) -> i32 = "BCryptGenRandom";
}

extern "msvcrt.dll" {
    fn compare_native(left: u64, right: u64, size: u64) -> i32 = "memcmp";
    fn compare_native_bytes(left: u64, right: const u8&, size: u64) -> i32 = "memcmp";
    fn copy_native_range(destination: u64, source: u64, size: u64) -> u64 = "memcpy";
    fn copy_native_bytes(destination: u64, source: const u8&, size: u64) -> u64 = "memcpy";
    fn copy_native_words(destination: u64, source: const u64&, size: u64) -> u64 = "memcpy";
    fn copy_native_words2(destination: u64, source: const u64[2]&, size: u64) -> u64 = "memcpy";
    fn read_native_bytes(destination: u8&, source: u64, size: u64) -> u64 = "memcpy";
    fn read_native_words(destination: u64&, source: u64, size: u64) -> u64 = "memcpy";
    fn copy_native_wide32(destination: u64, source: const u16[32]&, size: u64) -> u64 = "memcpy";
    fn copy_native_wide4096(destination: u64, source: const u16[4096]&, size: u64) -> u64 = "memcpy";
}

// Slice-safe Pure-K Win32 wrappers (avoid K 0.8.3 scalar-ref bounce copy on multi-element u16/u32/u64 buffers).
fn module_handle(name: const u16[:]) -> u64 { return module_handle_raw(wide_ptr(name)); }
fn utf8_to_wide(page: u32, flags: u32, input: const u8&, length: i32, output: u16[:], capacity: i32) -> i32 {
    return utf8_to_wide_raw(page, flags, input, length, wide_ptr(output), capacity);
}
fn open_file_by_id(volume: u64, identity: const u64[:], access: u32, share: u32, attributes: u64, flags: u32) -> u64 {
    return open_file_by_id_raw(volume, words_ptr(identity), access, share, attributes, flags);
}
fn final_path(handle: u64, path: u16[:], capacity: u32, flags: u32) -> u32 {
    return final_path_raw(handle, wide_ptr(path), capacity, flags);
}
fn wide_to_utf8(page: u32, flags: u32, source: const u16[:], length: i32,
                destination: u8&, capacity: i32, fallback: u64, used_fallback: u64) -> i32 {
    return wide_to_utf8_raw(page, flags, wide_ptr(source), length, destination, capacity, fallback, used_fallback);
}
fn file_information_ex(handle: u64, kind: u32, info: u64[:], size: u32) -> i32 {
    return file_information_ex_raw(handle, kind, words_ptr(info), size);
}
fn file_information(handle: u64, info: u32[:]) -> i32 {
    return file_information_raw(handle, dwords_ptr(info));
}
fn open_file(path: const u16[:], access: u32, share: u32, security: u64,
             creation: u32, flags: u32, template: u64) -> u64 {
    return open_file_raw(wide_ptr(path), access, share, security, creation, flags, template);
}
fn open_inherited_file(path: const u16[:], access: u32, share: u32, security: const SecurityAttributes&,
                       creation: u32, flags: u32, template: u64) -> u64 {
    return open_inherited_file_raw(wide_ptr(path), access, share, security, creation, flags, template);
}
fn read_words(file: u64, buffer: u64[:], size: u32, read: u32&, overlapped: u64) -> i32 {
    return read_words_raw(file, words_ptr(buffer), size, read, overlapped);
}
fn write_words(file: u64, buffer: const u64[:], size: u32, written: u32&, overlapped: u64) -> i32 {
    return write_words_raw(file, words_ptr(buffer), size, written, overlapped);
}
fn temp_path(capacity: u32, output: u16[:]) -> u32 { return temp_path_raw(capacity, wide_ptr(output)); }
fn module_path(module: u64, output: u16[:], capacity: u32) -> u32 { return module_path_raw(module, wide_ptr(output), capacity); }
fn temp_path_utf8(out: u8[>..]&) -> bool {
    var wide: u16[512] = [0; 512];
    let n = temp_path(512, wide[..]);
    if n <= 0 || n >= 511 { return false; }
    var bytes: u8[512] = [0; 512];
    let m = wide_to_utf8(65001, 0, wide[..], n as i32, bytes[0], 511, 0, 0);
    if m <= 0 { return false; }
    out.clear(); out.append(bytes[..m]);
    while out.len > 0 && (out[out.len - 1] == '\\' || out[out.len - 1] == '/') { out.pop(); }
    return out.len > 0;
}
fn create_directory(path: const u16[:], security: const SecurityAttributes&) -> i32 {
    return create_directory_raw(wide_ptr(path), security);
}
fn remove_directory(path: const u16[:]) -> i32 { return remove_directory_raw(wide_ptr(path)); }
fn copy_file(source: const u16[:], target: const u16[:], exclusive: i32) -> i32 {
    return copy_file_raw(wide_ptr(source), wide_ptr(target), exclusive);
}
fn delete_file(path: const u16[:]) -> i32 { return delete_file_raw(wide_ptr(path)); }
fn set_handle_list(list: u64, flags: u32, kind: u64, first: const u64[:], bytes: u64,
                   previous: u64, returned: u64) -> i32 {
    return set_handle_list_raw(list, flags, kind, words_ptr(first), bytes, previous, returned);
}
fn environment_value(name: const u16[:], value: u16[:], capacity: u32) -> u32 {
    return environment_value_raw(wide_ptr(name), wide_ptr(value), capacity);
}
fn windows_directory(buffer: u16[:], capacity: u32) -> u32 { return windows_directory_raw(wide_ptr(buffer), capacity); }
fn create_process(image: const u16[:], command: u16[:], process_security: u64, thread_security: u64,
                  inherit: i32, flags: u32, environment: const u16[:], directory: const u16[:],
                  startup: const StartupInfo&, result: ProcessInformation&) -> i32 {
    return create_process_raw(wide_ptr(image), wide_ptr(command), process_security, thread_security,
                              inherit, flags, wide_ptr(environment), wide_ptr(directory), startup, result);
}
fn wait_for_handles(count: u32, first: const u64[:], all: i32, timeout: u32) -> u32 {
    return wait_for_handles_raw(count, words_ptr(first), all, timeout);
}
fn query_system_information(kind: u32, buffer: u64[:], capacity: u32, length: u32&) -> i32 {
    return query_system_information_raw(kind, words_ptr(buffer), capacity, length);
}
fn security_descriptor(sddl: const u16[:], revision: u32, descriptor: u64&, size: u64) -> i32 {
    return security_descriptor_raw(wide_ptr(sddl), revision, descriptor, size);
}
fn set_file_security(path: const u16[:], information: u32, descriptor: u64) -> i32 {
    return set_file_security_raw(wide_ptr(path), information, descriptor);
}
fn create_profile(name: const u16[:], display: const u16[:], description: const u16[:],
                  capabilities: u64, count: u32, sid: u64&) -> i32 {
    return create_profile_raw(wide_ptr(name), wide_ptr(display), wide_ptr(description), capabilities, count, sid);
}
fn delete_profile(name: const u16[:]) -> i32 { return delete_profile_raw(wide_ptr(name)); }
fn copy_native_word_slice(destination: u64, source: const u64[:], size: u64) -> u64 {
    return copy_native_range(destination, words_ptr(source), size);
}
fn read_native_word_slice(destination: u64[:], source: u64, size: u64) -> u64 {
    return copy_native_range(words_ptr(destination), source, size);
}
fn copy_native_wide(destination: u64, source: const u16[:], size: u64) -> u64 {
    return copy_native_range(destination, wide_ptr(source), size);
}
fn read_native_wide(destination: u16[:], source: u64, size: u64) -> u64 {
    return copy_native_range(wide_ptr(destination), source, size);
}

extern "ws2_32.dll" {
    fn wsa_startup(version: u16, data: u8&) -> i32 = "WSAStartup";
    fn wsa_last_error() -> i32 = "WSAGetLastError";
    fn wsa_socket(af: i32, stype: i32, proto: i32) -> u64 = "socket";
    fn wsa_closesocket(s: u64) -> i32 = "closesocket";
    fn wsa_connect(s: u64, name: const u8&, namelen: i32) -> i32 = "connect";
    fn wsa_bind(s: u64, name: const u8&, namelen: i32) -> i32 = "bind";
    fn wsa_listen(s: u64, backlog: i32) -> i32 = "listen";
    fn wsa_accept(s: u64, addr: u8&, addrlen: i32&) -> u64 = "accept";
    fn wsa_send(s: u64, buf: const u8&, len: i32, flags: i32) -> i32 = "send";
    fn wsa_recv(s: u64, buf: u8&, len: i32, flags: i32) -> i32 = "recv";
    fn wsa_sendto(s: u64, buf: const u8&, len: i32, flags: i32, to: const u8&, tolen: i32) -> i32 = "sendto";
    fn wsa_recvfrom(s: u64, buf: u8&, len: i32, flags: i32, from: u8&, fromlen: i32&) -> i32 = "recvfrom";
    fn wsa_setsockopt(s: u64, level: i32, optname: i32, optval: const u8&, optlen: i32) -> i32 = "setsockopt";
    fn wsa_getsockopt(s: u64, level: i32, optname: i32, optval: u8&, optlen: i32&) -> i32 = "getsockopt";
    fn wsa_getsockname(s: u64, name: u8&, namelen: i32&) -> i32 = "getsockname";
    fn wsa_getpeername(s: u64, name: u8&, namelen: i32&) -> i32 = "getpeername";
    fn wsa_shutdown(s: u64, how: i32) -> i32 = "shutdown";
    fn wsa_ioctlsocket(s: u64, cmd: i32, argp: u32&) -> i32 = "ioctlsocket";
    fn wsa_poll(fds: u8&, nfds: u32, timeout_ms: i32) -> i32 = "WSAPoll";
}
