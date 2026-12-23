import os;
import application.file_calls;
import application.program_image;
import application.windows_code;
import application.windows_paths;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.identity;
import domain.policy.credentials;
import domain.resources.virtual_files;
import domain.resources.descriptor_table;
import platform.windows_workspace_transport;
import shim.elf64;
import shim.initial_stack;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_exec;

// Only the host-selected executable and executables on read-only mounts
// can use this envelope. Standalone interpreter, virtual files, mmap and
// ordinary programs keep their existing independent limits.
let MAX_PROGRAM_BYTES: i64 = 512 * 1024 * 1024;

fn program_budget(size: i64) -> i64 {
    if size <= knix_execution::MAX_IMAGE_BYTES { return knix_execution::MAX_IMAGE_BYTES; }
    // Include page alignment, the dynamic loader and zero-initialized data.
    return min(MAX_PROGRAM_BYTES, min(size, MAX_PROGRAM_BYTES) + 16 * 1024 * 1024);
}

let UNSUPPORTED_CODE: u64 = 258;
let INVALID_ARGUMENTS: u64 = 259;
let STACK_ENTROPY_FAILED: u64 = 266;

root struct Executable {
    image: u8[>..] = [],
    program: knix_program::ProgramImage = knix_program::ProgramImage {},
    ranges: u64[..66] = [],
    stack: u8[>..] = [],
    stack_pointer: u64 = 0,
    stack_base: u64 = knix_execution::STACK_BASE,
    resolved_path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH],
    resolved_len: i64 = 0,
}

// The mapped pages and the active code map own their bytes. Drop the ELF
// before copying the prepared code so both large copies need not coexist.
// Keep the plan and entry metadata until the worker installs the registers.
fn discard_image(executable: Executable&, released_code_bytes: i64 = 0) {
    let large = max(executable.image.len, released_code_bytes) > knix_execution::MAX_IMAGE_BYTES;
    executable.image.clear();
    executable.stack.clear();
    if large { let _ = trim_memory(); }
}

// Also runs on failed exec, where the previous image is still active.
fn discard_staging(executable: Executable&, prepared: knix_x64_code::CodeMap&) {
    let size = prepared.original.len;
    knix_x64_code::reset(prepared);
    discard_image(executable, size);
}

fn unpack_strings(packed: const u8[:], strings: const u8[:][>..]&) -> bool {
    var start: i64 = 0;
    for index in packed.len {
        if packed[index] != 0 { continue; }
        if strings.len == knix_stack::MAX_ARG_COUNT { return false; }
        strings.push(packed[start..index]);
        start = index + 1;
    }
    return start == packed.len;
}

fn prepare_cached_stack(executable: Executable&, packed_args: u8[:], packed_env: u8[:],
                        credentials: knix_policy::Credentials = knix_policy::Credentials {},
                        path: const u8[:] = "", stack_limit: u64 = knix_execution::STACK_SIZE) -> u64 {
    let plan = executable.program.plan;
    var argv: const u8[:][>..] = [];
    var env: const u8[:][>..] = [];
    if !unpack_strings(packed_args, argv) || !unpack_strings(packed_env, env) { return INVALID_ARGUMENTS; }
    let size = knix_stack::stack_size(argv[..], env[..], path);
    let stack_size = min(stack_limit, knix_execution::STACK_SIZE);
    if size == 0 || (size as u64) > stack_size { return INVALID_ARGUMENTS; }
    let pages = (stack_size + knix_execution::PAGE_SIZE - 1) & ~(knix_execution::PAGE_SIZE - 1);
    executable.stack_base = knix_execution::STACK_TOP - pages;
    var entropy: u8[16] = [0; 16];
    if !random_bytes(entropy[..]) { return STACK_ENTROPY_FAILED; }
    executable.stack.resize(size, 0);
    executable.stack_pointer = knix_stack::build_into(argv[..], plan, entropy[..], knix_execution::STACK_TOP,
                                                      executable.stack[..], env[..], path, credentials);
    return if executable.stack_pointer == 0 { INVALID_ARGUMENTS } else { 0 };
}

fn prepare_with<ReadInterp>(executable: Executable&, code: knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
                            packed_args: u8[:], packed_env: u8[:], read_interp: ReadInterp,
                            credentials: knix_policy::Credentials = knix_policy::Credentials {},
                            path: const u8[:] = "", stack_limit: u64 = knix_execution::STACK_SIZE) -> u64 {
    let problem = knix_program::plan_program_with(executable.image, files, knix_elf::X86_64, executable.program, read_interp,
                                                   program_budget(executable.image.len));
    if problem != 0 { return problem as u64; }
    let plan = executable.program.plan;
    knix_x64_code::reset(code);
    executable.ranges.clear();
    for segment in plan.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) == 0 { continue; }
        let start = segment.file_offset as i64;
        let end = start + (segment.file_size as i64);
        if segment.file_size != segment.memory_size ||
           !knix_x64_code::index(code, segment.address.value, executable.image[start..end]) {
            return UNSUPPORTED_CODE;
        }
        executable.ranges.push(segment.address.value);
        executable.ranges.push(segment.address.value + segment.file_size);
    }
    if !knix_x64_code::permits_entry(code, plan.entry.value) ||
       !knix_x64_code::permits_entry(code, executable.program.transfer.value) || !knix_x64_code::seal(code, false) {
        return UNSUPPORTED_CODE;
    }
    executable.ranges.push(knix_execution::ARENA_START);
    executable.ranges.push(knix_execution::ARENA_END);

    var argv: const u8[:][>..] = [];
    var env: const u8[:][>..] = [];
    if !unpack_strings(packed_args, argv) || !unpack_strings(packed_env, env) { return INVALID_ARGUMENTS; }
    let size = knix_stack::stack_size(argv[..], env[..], path);
    let stack_size = min(stack_limit, knix_execution::STACK_SIZE);
    if size == 0 || (size as u64) > stack_size { return INVALID_ARGUMENTS; }
    let pages = (stack_size + knix_execution::PAGE_SIZE - 1) & ~(knix_execution::PAGE_SIZE - 1);
    executable.stack_base = knix_execution::STACK_TOP - pages;
    var entropy: u8[16] = [0; 16];
    if !random_bytes(entropy[..]) { return STACK_ENTROPY_FAILED; }
    executable.stack.resize(size, 0);
    executable.stack_pointer = knix_stack::build_into(argv[..], plan, entropy[..], knix_execution::STACK_TOP,
                                                      executable.stack[..], env[..], path, credentials);
    return if executable.stack_pointer == 0 { INVALID_ARGUMENTS } else { 0 };
}

fn prepare(executable: Executable&, code: knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
           packed_args: u8[:], packed_env: u8[:], credentials: knix_policy::Credentials = knix_policy::Credentials {},
           path: const u8[:] = "", stack_limit: u64 = knix_execution::STACK_SIZE) -> u64 {
    return prepare_with(executable, code, files, packed_args, packed_env,
                        fn(_p: const u8[:], _out: u8[>..]&) -> bool { return false; },
                        credentials, path, stack_limit);
}

fn capture_vector(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                  vector: u64, packed: u8[>..]&, remaining: i64&) -> i64 {
    if vector == 0 { return 0; }
    if vector >= knix_execution::USER_END { return knix_abi::ERR_FAULT; }
    var pointer: u8[8] = [0; 8];
    var bytes: u8[>..] = [];
    bytes.resize(remaining, 0);
    for i in knix_stack::MAX_ARG_COUNT + 1 {
        let slot = vector + (i as u64) * 8;
        if knix_execution::accessible(memory, knix_execution::GuestAddress { slot }, knix_execution::CAN_READ) < 8 {
            return knix_abi::ERR_FAULT;
        }
        knix_windows_code::read(code, slot, pointer[..]);
        let address = knix_elf::le64(pointer[..], 0);
        if address == 0 { return 0; }
        if i == knix_stack::MAX_ARG_COUNT || remaining == 0 { return knix_abi::ERR_2BIG; }
        let length = knix_windows_paths::read_path(memory, code, address, bytes[..remaining]);
        if length == knix_abi::ERR_NAMETOOLONG { return knix_abi::ERR_2BIG; }
        if length < 0 { return length; }
        packed.append(bytes[..length + 1]);
        remaining -= length + 1;
    }
    return knix_abi::ERR_2BIG;
}

fn errno(problem: u64) -> i64 {
    if problem == 0 { return 0; }
    if problem == (knix_program::MISSING_INTERPRETER as u64) { return knix_abi::ERR_NOENT; }
    if problem == (knix_program::INVALID_INTERPRETER as u64) { return knix_abi::ERR_LIBBAD; }
    if problem == INVALID_ARGUMENTS { return knix_abi::ERR_2BIG; }
    if problem == STACK_ENTROPY_FAILED { return knix_abi::ERR_IO; }
    if problem == (knix_program::IMAGE_LIMIT as u64) { return knix_abi::ERR_NOMEM; }
    return knix_abi::ERR_NOEXEC;
}

fn parse_shebang(image: const u8[:], interp: u8[>..]&, opt_arg: u8[>..]&) -> bool {
    interp.clear();
    opt_arg.clear();
    if image.len < 2 || image[0] != 35 || image[1] != 33 { return false; }
    var end: i64 = 2;
    let lim = min(image.len, 256);
    while end < lim && image[end] != 10 && image[end] != 0 { end += 1; }
    while end > 2 && (image[end - 1] == 13 || image[end - 1] == 32 || image[end - 1] == 9) { end -= 1; }
    var i: i64 = 2;
    while i < end && (image[i] == 32 || image[i] == 9) { i += 1; }
    if i >= end { return false; }
    let istart = i;
    while i < end && image[i] != 32 && image[i] != 9 { i += 1; }
    interp.append(image[istart..i]);
    while i < end && (image[i] == 32 || image[i] == 9) { i += 1; }
    if i < end { opt_arg.append(image[i..end]); }
    return interp.len > 0;
}

fn load_exec_file(files: const knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&,
                  table: const knix_resources::DescriptorTable&, cwd: knix_resources::PathEntry,
                  raw_path: const u8[:], out: u8[>..]&, dirfd: u64 = knix_io::AT_FDCWD) -> i64 {
    if raw_path.len == 0 || raw_path.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NOENT; }
    var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    for i in raw_path.len { path[i] = raw_path[i]; }
    let location, problem = knix_windows_paths::locate(files, mount, table, cwd, dirfd, path[..], raw_path.len);
    if problem < 0 { return problem; }
    defer knix_workspace_files::close_directory(mount, location.owned);
    let entry = location.entry;
    out.clear();
    if entry.kind == .WorkspaceDirectory {
        let status = knix_workspace_files::stat(mount, entry.resource as u64, path[location.start..location.end], true, location.require_directory);
        if status.result < 0 { return status.result; }
        if (status.attributes & knix_workspace_transport::MOUNT_READ_ONLY) == 0 ||
           (status.attributes & knix_workspace_transport::DIRECTORY) != 0 {
            return knix_abi::ERR_ACCES;
        }
        if !knix_workspace_files::read_at(mount, entry.resource as u64, path[location.start..location.end],
                                          MAX_PROGRAM_BYTES, out) {
            return knix_abi::ERR_NOEXEC;
        }
        return 0;
    }
    if entry.kind != .File { return knix_abi::ERR_ACCES; }
    if entry.resource < 0 { return knix_abi::ERR_NOENT; }
    out.append(knix_resources::file_bytes(files, knix_resources::FileId { entry.resource },
                                          0, knix_execution::MAX_IMAGE_BYTES));
    return 0;
}

fn load_exec_fd(files: const knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&,
                table: const knix_resources::DescriptorTable&, dirfd: u64,
                out: u8[>..]&, out_path: u8[>..]&) -> i64 {
    let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (dirfd & 0xffffffff) as i64 });
    if !found { return knix_abi::ERR_BADF; }
    out.clear();
    out_path.clear();
    if desc.kind == .File {
        out.append(knix_resources::file_bytes(files, knix_resources::FileId { desc.resource },
                                              0, knix_execution::MAX_IMAGE_BYTES));
        let p = knix_resources::file_path(files, knix_resources::FileId { desc.resource });
        out_path.append(if p.len != 0 { p } else { "/exec" });
        return 0;
    }
    if desc.kind == .WorkspaceFile {
        if !knix_workspace_files::is_ro_token(mount, desc.resource as u64) { return knix_abi::ERR_ACCES; }
        let st = knix_workspace_files::stat(mount, desc.resource as u64, "", false, false);
        if st.result < 0 { return st.result; }
        if st.size > (MAX_PROGRAM_BYTES as u64) { return knix_abi::ERR_NOMEM; }
        let lrc = knix_workspace_files::load_mapping(mount, desc.resource as u64, 0, st.size, out);
        if lrc < 0 { return lrc; }
        out_path.append("/exec");
        return 0;
    }
    return knix_abi::ERR_ACCES;
}

// Keep the syscall pathname for AT_EXECFN. Only change the lookup path,
// which still goes through the normal virtual file and mount checks.
fn resolve_exec_alias(path: u8[>..]&, pid: i32, exe: const u8[:], nofollow: bool) -> i64 {
    var fd: i64 = -1;
    if knix_windows_paths::match_proc_special(path[..], pid, fd) != 3 { return 0; }
    if path[path.len-1] == '/' { return knix_abi::ERR_NOTDIR; }
    if nofollow { return knix_abi::ERR_LOOP; }
    if exe.len == 0 || exe[0] != '/' { return knix_abi::ERR_NOENT; }
    path.clear();
    path.append(exe);
    return 0;
}

fn replace(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           files: const knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&,
           table: const knix_resources::DescriptorTable&, cwd: knix_resources::PathEntry, pathname: u64, argv: u64, env: u64,
           executable: Executable&, prepared_code: knix_x64_code::CodeMap&, stack_limit: u64,
           credentials: knix_policy::Credentials, pid: i32, exe: const u8[:],
           is_execveat: bool = false, dirfd: u64 = knix_io::AT_FDCWD, exec_flags: u64 = 0) -> i64 {
    if is_execveat && (exec_flags & ~0x1100) != 0 { return knix_abi::ERR_INVAL; }
    var original: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = knix_windows_paths::read_path(memory, code, pathname, original[..]);
    if length < 0 { return length; }
    var args: u8[>..] = [];
    var environment: u8[>..] = [];
    var remaining = knix_stack::MAX_ARG_BYTES - length - 1;
    let args_status = capture_vector(memory, code, argv, args, remaining);
    if args_status < 0 { return args_status; }
    if args.len == 0 {
        args.push(0);
        remaining -= 1;
    }
    let env_status = capture_vector(memory, code, env, environment, remaining);
    if env_status < 0 { return env_status; }

    var cur_path: u8[>..] = [];
    cur_path.append(original[..length]);
    let empty_fd = is_execveat && (exec_flags & 0x1000) != 0 && length == 0;
    for depth in 4 {
        let alias = resolve_exec_alias(cur_path, pid, exe, depth == 0 && is_execveat && (exec_flags & 0x100) != 0);
        if alias < 0 { return alias; }
        let rc = if depth == 0 && empty_fd {
            load_exec_fd(files, mount, table, dirfd, executable.image, cur_path)
        } else {
            load_exec_file(files, mount, table, cwd, cur_path[..], executable.image,
                           if depth == 0 && is_execveat { dirfd } else { knix_io::AT_FDCWD })
        };
        if rc < 0 { return rc; }
        var interp: u8[>..] = [];
        var opt_arg: u8[>..] = [];
        if !parse_shebang(executable.image[..], interp, opt_arg) { break; }
        if depth == 3 { return knix_abi::ERR_LOOP; }
        var next_args: u8[>..] = [];
        next_args.append(interp[..]);
        next_args.push(0);
        if opt_arg.len > 0 {
            next_args.append(opt_arg[..]);
            next_args.push(0);
        }
        next_args.append(cur_path[..]);
        next_args.push(0);
        var skip: i64 = 0;
        while skip < args.len && args[skip] != 0 { skip += 1; }
        if skip < args.len { skip += 1; }
        if skip < args.len { next_args.append(args[skip..]); }
        if next_args.len + environment.len + length + 1 > knix_stack::MAX_ARG_BYTES {
            return knix_abi::ERR_2BIG;
        }
        args.clear();
        args.append(next_args[..]);
        cur_path.clear();
        cur_path.append(interp[..]);
    }
    executable.resolved_len = min(cur_path.len, executable.resolved_path.len);
    for i in executable.resolved_len { executable.resolved_path[i] = cur_path[i]; }
    let read_interp = fn[mount: const knix_workspace_files::Mount&](interp: const u8[:], out: u8[>..]&) -> bool {
        return knix_workspace_files::read_whole_file(mount, interp, knix_execution::MAX_IMAGE_BYTES, out);
    };
    return errno(prepare_with(executable, prepared_code, files, args[..], environment[..], read_interp, credentials, original[..length], stack_limit));
}
