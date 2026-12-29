import platform.darwin_x64;
import shim.linux_statfs;
import application.darwin_fs;
import application.darwin_x64_files;
import domain.execution.page_arena;
import domain.execution.address_space;
import domain.policy.identity;
import domain.resources.descriptor_table;
import domain.resources.file_metadata;
import domain.resources.virtual_files;
import platform.darwin_runtime;
import shim.elf64;
import shim.linux_stat;
import std;

namespace knix_darwin_x64_mounts;
namespace rt = knix_darwin_rt;
namespace host = knix_darwin_fs;
namespace io = knix_darwin_x64_files;
namespace mem = knix_execution;
namespace fs = knix_resources;

let CWD: u64 = 0xffffff9c;

fn mounted(kind: fs::ResourceKind) -> bool {
    return kind == .WorkspaceDirectory || kind == .WorkspaceFile;
}

// The host entry belongs to the open file description, not a guest fd.
// dup and dup2 retain it until the final descriptor is closed.
fn release(tree: host::DarwinFs&, file: fs::OpenFileDescription) {
    if fs::is_pipe(file.kind) || file.kind == .NetSocket || file.kind == .UnixSocket { let _ = rt::sys_close(file.resource as i32); return; }
    if !mounted(file.kind) { return; }
    let entry: host::FdEntry& = tree.fds[file.resource];
    if entry.dir_ptr != 0 { let _ = rt::sys_closedir(entry.dir_ptr); }
    let _ = rt::sys_close(entry.host_fd);
    entry = host::FdEntry {};
}

fn normalize(tree: const host::DarwinFs&, table: const fs::DescriptorTable&, dir: u64,
             path: const u8[:], norm: u8[>..]&) -> i64 {
    if path.len == 0 { return -2; }
    if path[0] != 47 && (dir & 0xffffffff) != CWD {
        let file, found = fs::describe(table, fs::GuestFd { (dir & 0xffffffff) as i64 });
        if !found { return -9; }
        if file.kind != .WorkspaceDirectory { return -20; }
        if !host::normalize_guest_path(host::fstr_view(tree.fds[file.resource].guest_path), path, norm) { return -2; }
    } else if !host::normalize_guest_path(host::fstr_view(tree.cwd), path, norm) { return -2; }
    return if norm.len > host::MAX_PATH_LEN { -36 } else { 0 };
}

// Resolve only within the supplied volume. Never pass a guest absolute
// pathname to libSystem. Pin the parent of every name-based operation.
fn pin(tree: const host::DarwinFs&, path: const u8[:], follow: bool, leaf: u8[>..]&, ro: bool&) -> i32 {
    var rel: u8[>..] = [];
    let idx = if follow { host::follow_mount(tree, path, rel) } else { host::resolve_mount(tree, path, rel) };
    if idx < 0 || rel.len == 0 { return -2; }
    ro = tree.mounts[idx].read_only;
    var split = rel.len;
    while split > 0 && rel[split-1] != 47 { split -= 1; }
    host::cstr(rel[split..], leaf);
    let root = tree.mounts[idx].root_fd;
    var parent: u8[>..] = [];
    if split == 0 { parent.append("."); } else { parent.append(rel[..split-1]); }
    parent.push(0);
    let fd = rt::knix_darwin_openat(root, parent[0], rt::D_O_DIRECTORY | rt::D_O_CLOEXEC | rt::D_O_NOFOLLOW_ANY, 0);
    return if fd < 0 { rt::last_linux_errno() as i32 } else { fd };
}

fn set_cwd(tree: host::DarwinFs&, path: const u8[:]) -> i64 {
    var norm: u8[>..] = [];
    if !host::normalize_guest_path("/", path, norm) { return -2; }
    if norm.len > host::MAX_PATH_LEN { return -36; }
    if norm[..] != "/" {
        var name: u8[>..] = [];
        var ro = true;
        let parent = pin(tree, norm[..], true, name, ro);
        if parent < 0 { return parent; }
        defer rt::sys_close(parent);
        let fd = rt::knix_darwin_openat(parent, name[0], rt::D_O_DIRECTORY | rt::D_O_CLOEXEC | rt::D_O_NOFOLLOW_ANY, 0);
        if fd < 0 { return rt::last_linux_errno(); }
        let _ = rt::sys_close(fd);
    }
    host::fstr_set(tree.cwd, norm[..]);
    return 0;
}

fn metadata(st: const rt::DarwinStat&, user: knix_policy::Identity) -> fs::FileMetadata {
    return fs::FileMetadata {
        device: st.dev as! u32, inode: st.ino,
        size: st.size as u64, blocks: st.blocks as u64, mode: st.mode, links: st.nlink,
        uid: user.uid, gid: user.gid, block_size: st.blksize as u32,
        accessed: fs::FileTime { st.atime_sec, st.atime_nsec as u32 },
        modified: fs::FileTime { st.mtime_sec, st.mtime_nsec as u32 },
        changed: fs::FileTime { st.ctime_sec, st.ctime_nsec as u32 },
        created: fs::FileTime { st.birthtime_sec, st.birthtime_nsec as u32 },
        file_times: true, birth_time: true,
    };
}

fn put_stat(memory: const mem::GuestMemory&, st: const rt::DarwinStat&, user: knix_policy::Identity,
            dest: u64, extended: bool) -> i64 {
    var buf: u8[256] = [0; 256];
    if extended { knix_stat::encode_statx(buf[..], metadata(st, user)); }
    else { let _ = knix_stat::encode_metadata(buf[..144], knix_elf::X86_64, metadata(st, user)); }
    let n = if extended { 256 } else { 144 };
    return if io::copy_out(memory,dest,buf[..n]) { 0 } else { -14 };
}

fn open(tree: host::DarwinFs&, table: fs::DescriptorTable&, parent: i32, leaf: const u8[:],
        norm: const u8[:], flags: u64, mode: u64, ro: bool) -> i64 {
    if (flags & 3) == 3 { return -22; }
    if ro && (flags & 0x243) != 0 { return -30; }
    if fs::next_fd(table) < 0 { return -24; }
    let slot = host::alloc_fd(tree);
    if slot < 0 { return -24; }
    // The shared converter expects arm64's O_DIRECTORY / O_NOFOLLOW.
    var options = host::linux_to_darwin_oflags(flags & ~0xc000) | rt::D_O_NOFOLLOW_ANY;
    if (flags & 0x10000) != 0 { options |= rt::D_O_DIRECTORY; }
    let fd = rt::knix_darwin_openat(parent, leaf[0], options, ((mode & 0x1ff) as u32) & ~tree.umask);
    if fd < 0 { return rt::last_linux_errno(); }
    var st = rt::DarwinStat {};
    if rt::sys_fstat(fd,st) < 0 { let _ = rt::sys_close(fd); return -5; }
    let dir = (st.mode & 0xf000) == 0x4000;
    if !dir && (st.mode & 0xf000) != 0x8000 { let _ = rt::sys_close(fd); return -13; }
    let result = fs::open_resource(table, if dir { fs::ResourceKind.WorkspaceDirectory } else { fs::ResourceKind.WorkspaceFile },
                                  slot, (flags & 0x80000) != 0, 0x8000 | (flags & 0x10c03));
    if result < 0 { let _ = rt::sys_close(fd); return -24; }
    tree.fds[slot] = host::FdEntry { kind: if dir { host::FdKind.HostDir } else { host::FdKind.HostFile },
                                     host_fd: fd, flags: flags, read_only: ro };
    host::fstr_set(tree.fds[slot].guest_path, norm);
    return result;
}

fn transfer(memory: const mem::GuestMemory&, tree: const host::DarwinFs&, table: fs::DescriptorTable&,
            fd: fs::GuestFd, file: fs::OpenFileDescription, op: u64, address: u64, count: u64, off: u64) -> i64 {
    if file.kind == .WorkspaceDirectory { return -21; }
    let write = op == 1 || op == 18;
    if (file.status_flags & 3) == (if write { 0 } else { 1 }) { return -9; }
    if count == 0 { return 0; }
    let size = min(count, mem::accessible(memory,mem::GuestAddress {address},if write {mem::CAN_READ} else {mem::CAN_WRITE}));
    if size == 0 { return -14; }
    if file.kind == .Input {
        let pos = if op == 17 {off} else {file.offset};
        if pos >= (tree.stdin_bytes.len as u64) { return 0; }
        let n = min(size, (tree.stdin_bytes.len as u64)-pos);
        if !io::copy_out(memory,address,tree.stdin_bytes[(pos as i64)..(pos+n) as i64]) { return -14; }
        if op == 0 { let _ = fs::seek(table,fd,pos+n); }
        return n as i64;
    }
    let h = tree.fds[file.resource].host_fd;
    let n = min(size, 65536);
    var buf: u8[65536] = [0;65536];
    if write { let _ = rt::knix_darwin_read_mem(buf[0],io::backing(address),n); }
    let rc = if op == 0 { rt::sys_read(h,buf[0],n) } else if op == 1 { rt::sys_write(h,buf[0],n) }
             else if op == 17 { rt::sys_pread(h,buf[0],n,off as! i64) }
             else { rt::sys_pwrite(h,buf[0],n,off as! i64) };
    if rc < 0 { return rt::last_linux_errno(); }
    if !write && !io::copy_out(memory,address,buf[..rc]) { return -14; }
    return rc;
}

// Translate Linux struct flock to Darwin. The kernel associates these locks
// with the process, so independent Knix runs contend on the same file.
fn record_lock(memory: const mem::GuestMemory&, fd: i32, cmd: u64, addr: u64) -> i64 {
    if mem::accessible(memory,mem::GuestAddress {addr},mem::CAN_READ) < 32 { return -14; }
    var guest: u8[32] = [0;32];
    var lock: u8[24] = [0;24];
    let _ = rt::knix_darwin_read_mem(guest[0],io::backing(addr),32);
    let kind = guest[0];
    if kind > 2 || guest[1] != 0 || guest[2] > 2 || guest[3] != 0 || (kind == 2 && cmd == 5) { return -22; }
    for i in 16 { lock[i] = guest[i+8]; }
    lock[20] = if kind == 0 { 1 } else if kind == 1 { 3 } else { 2 };
    lock[22] = guest[2];
    if rt::knix_darwin_fcntl_lock(fd,(cmd+2) as i32,lock[0]) < 0 { return rt::last_linux_errno(); }
    if cmd == 5 {
        guest[0] = if lock[20] == 1 { 0 } else if lock[20] == 3 { 1 } else { 2 };
        if guest[0] != 2 {
            guest[2] = lock[22];
            for i in 20 { guest[i+8] = lock[i]; }
        }
        if !io::copy_out(memory,addr,guest[..]) { return -14; }
    }
    return 0;
}

fn directory_entries(memory: const mem::GuestMemory&, entry: host::FdEntry&, addr: u64, size: u64) -> i64 {
    if entry.kind != .HostDir { return -20; }
    if size == 0 { return -22; }
    if entry.dir_ptr == 0 {
        let fd = rt::sys_dup(entry.host_fd);
        if fd < 0 { return rt::last_linux_errno(); }
        entry.dir_ptr = rt::sys_fdopendir(fd);
        if entry.dir_ptr == 0 {
            let err = rt::last_linux_errno();
            let _ = rt::sys_close(fd);
            return err;
        }
    }
    var used: u64 = 0;
    while used < size {
        if entry.pending_dirent == 0 { entry.pending_dirent = rt::sys_readdir(entry.dir_ptr); }
        let at = entry.pending_dirent;
        if at == 0 { break; }
        var header: u8[21] = [0;21];
        let _ = rt::knix_darwin_read_mem(header[0],at,21);
        let len = header[18] | ((header[19] as u64) << 8);
        let record = (len + 27) & ~7;
        if len > 255 || record > size - used { return if used == 0 {-22} else {used as i64}; }
        var data: u8[280] = [0;280];
        for i in 16 { data[i] = header[i]; }
        host::put_le16(data[..],16,record);
        data[18] = header[20];
        let _ = rt::knix_darwin_read_mem(data[19],at+21,len);
        if addr+used < addr || !io::copy_out(memory,addr+used,data[..record as i64]) {
            return if used == 0 {-14} else {used as i64};
        }
        entry.pending_dirent = 0;
        used += record;
    }
    return used as i64;
}

fn move_name(tree: const host::DarwinFs&, table: const fs::DescriptorTable&, memory: const mem::GuestMemory&,
             op: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> i64 {
    let at = op >= 257;
    if (op == 316 || op == 265) && e != 0 { return -22; }
    var src: u8[>..] = [];
    var dest: u8[>..] = [];
    if !io::path_at(memory,if at {b} else {a},src) || !io::path_at(memory,if at {d} else {b},dest) { return -14; }
    var from: u8[>..] = [];
    var to: u8[>..] = [];
    let err = normalize(tree,table,if at {a} else {CWD},src[..],from);
    if err != 0 { return err; }
    let other = normalize(tree,table,if at {c} else {CWD},dest[..],to);
    if other != 0 { return other; }
    var first: u8[>..] = [];
    var second: u8[>..] = [];
    let index = host::resolve_mount(tree,from[..],first);
    if index < 0 { return -2; }
    if host::resolve_mount(tree,to[..],second) != index { return -18; }
    if tree.mounts[index].read_only { return -30; }
    if first[..] == "." || second[..] == "." { return -16; }
    var old: u8[>..] = [];
    var new_name: u8[>..] = [];
    var ro = true;
    let x = pin(tree,from[..],false,old,ro);
    if x < 0 { return x; }
    defer rt::sys_close(x);
    let y = pin(tree,to[..],false,new_name,ro);
    if y < 0 { return y; }
    defer rt::sys_close(y);
    let rc = if op == 86 || op == 265 { rt::sys_linkat(x,old[0],y,new_name[0],0) }
             else { rt::sys_renameat(x,old[0],y,new_name[0]) };
    return if rc < 0 { rt::last_linux_errno() } else { 0 };
}

fn named(op: u64) -> bool {
    return op == 2 || op == 4 || op == 6 || op == 21 || op == 80 || op == 83 ||
           op == 84 || op == 87 || op == 89 || op == 90 || op == 257 || op == 258 ||
           op == 262 || op == 263 || op == 267 || op == 268 || op == 269 || op == 332 || op == 439;
}

// x86-64 preadv/pwritev use the offset register without advancing the
// open file description. Return partial success across guest iovec entries.
fn positioned(memory: const mem::GuestMemory&, tree: const host::DarwinFs&, table: fs::DescriptorTable&,
              fd: fs::GuestFd, file: fs::OpenFileDescription, op: u64, ptr: u64, count: u64, offset: u64) -> i64 {
    if count > 1024 || offset > 0x7fffffffffffffff { return -22; }
    if count == 0 { return 0; }
    if mem::accessible(memory,mem::GuestAddress {ptr},mem::CAN_READ) < count*16 { return -14; }
    var used: i64 = 0;
    for i in count as i64 {
        var pair: u8[16] = [0;16];
        let _ = rt::knix_darwin_read_mem(pair[0],io::backing(ptr+(i as u64)*16),16);
        let base = knix_elf::le64(pair[..],0);
        let length = knix_elf::le64(pair[..],8);
        if length > 0x7fffffffffffffff { return if used == 0 {-22} else {used}; }
        var done: u64 = 0;
        while done < length && used < 0x7ffff000 {
            let n = min(min(length-done,65536),0x7ffff000-(used as u64));
            if base+done < base { return if used == 0 {-14} else {used}; }
            let result = transfer(memory,tree,table,fd,file,if op == 295 {17} else {18},
                                  base+done,n,offset+(used as u64));
            if result < 0 { return if used == 0 {result} else {used}; }
            used += result;
            if (result as u64) != n { return used; }
            done += n;
        }
    }
    return used;
}

fn call(tree: host::DarwinFs&, table: fs::DescriptorTable&, memory: const mem::GuestMemory&,
        user: knix_policy::Identity, op: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> i64, bool {
    let fd = fs::GuestFd { (a & 0xffffffff) as i64 };
    let file, found = fs::describe(table, fd);
    if op == 277 {
        if !found || (file.status_flags & 0x200000) != 0 { return -9,true; }
        let flags = d & 0xffffffff;
        if (flags & ~7) != 0 || b > 0x7fffffffffffffff || c > 0x7fffffffffffffff - b { return -22,true; }
        if file.kind == .File || file.kind == .MemFd { return 0,true; }
        if file.kind != .WorkspaceFile { return -29,true; }
        if flags == 0 { return 0,true; }
        // Darwin can flush the complete file synchronously. Keep the
        // current file offset and propagate writeback errors to the caller.
        let h = tree.fds[file.resource].host_fd;
        return if rt::sys_fsync(h) < 0 {rt::last_linux_errno()} else {0},true;
    }
    if op == 3 {
        let ok, previous = fs::close_and_release(table,fd);
        release(tree,previous);
        return if ok {0} else {-9}, true;
    }
    if op == 33 || op == 292 {
        if !found { return -9,true; }
        if op == 292 && ((c & ~0x80000) != 0 || (b & 0xffffffff) == (a & 0xffffffff)) { return -22,true; }
        let target = fs::GuestFd { (b & 0xffffffff) as i64 };
        let dup, old = fs::duplicate_to_and_release(table,fd,target,op == 292 && c != 0);
        release(tree,old);
        return if dup < 0 { -9 } else { dup }, true;
    }
    if op == 82 || op == 86 || op == 264 || op == 265 || op == 316 {
        return move_name(tree,table,memory,op,a,b,c,d,e),true;
    }
    if op == 79 {
        var dir: u8[>..] = [];
        host::cstr(host::fstr_view(tree.cwd),dir);
        if b < (dir.len as u64) { return -34,true; }
        return if io::copy_out(memory,a,dir[..]) {dir.len} else {-14},true;
    }
    if op == 95 {
        let old = tree.umask;
        tree.umask = (a & 511) as u32;
        return old,true;
    }
    if found && (mounted(file.kind) || file.kind == .Input) {
        if op == 0 || op == 1 || op == 17 || op == 18 {
            return transfer(memory,tree,table,fd,file,op,b,c,d),true;
        }
        if mounted(file.kind) {
            let h = tree.fds[file.resource].host_fd;
            let readonly = tree.fds[file.resource].read_only;
            if op == 72 && b >= 5 && b <= 7 { return record_lock(memory,h,b,c),true; }
            if op == 295 || op == 296 { return positioned(memory,tree,table,fd,file,op,b,c,d),true; }
            if op == 73 {
                if (b & ~15) != 0 { return -22,true; }
                return if rt::sys_flock(h,b as i32) < 0 {rt::last_linux_errno()} else {0},true;
            }
            if op == 217 { return directory_entries(memory,tree.fds[file.resource],b,c),true; }
            if op == 5 {
                var st = rt::DarwinStat {};
                if rt::sys_fstat(h,st) != 0 { return rt::last_linux_errno(), true; }
                return put_stat(memory,st,user,b,false),true;
            }
            if op == 8 {
                if c > 2 { return -22,true; }
                if file.kind == .WorkspaceDirectory && b == 0 && c == 0 && tree.fds[file.resource].dir_ptr != 0 {
                    let _ = rt::sys_closedir(tree.fds[file.resource].dir_ptr);
                    tree.fds[file.resource].dir_ptr = 0;
                    tree.fds[file.resource].pending_dirent = 0;
                }
                let pos = rt::sys_lseek(h,b as! i64,c as i32);
                return if pos < 0 {rt::last_linux_errno()} else {pos},true;
            }
            if op == 74 || op == 75 { return if rt::sys_fsync(h) < 0 {rt::last_linux_errno()} else {0},true; }
            if op == 138 {
                var raw: u64[512] = [0;512];
                if knix_darwin_x64::filesystem_info(h,raw) < 0 { return rt::last_linux_errno(),true; }
                var data: u8[knix_statfs::BYTES] = [0;knix_statfs::BYTES];
                let flags = knix_statfs::VALID | knix_statfs::NO_DEV | knix_statfs::NO_SUID;
                let stats = knix_statfs::Statistics {
                    magic: 0, block_size: raw[0] & 0xffffffff, blocks: raw[1], free: raw[2], available: raw[3],
                    flags: if readonly {flags | knix_statfs::READ_ONLY} else {flags}
                };
                knix_statfs::encode(data[..],stats);
                knix_stat::put_field(data[..],40,raw[4],8);
                knix_stat::put_field(data[..],48,raw[5],8);
                return if io::copy_out(memory,b,data[..]) {0} else {-14},true;
            }
            // Darwin has no Linux fallocate operation. Tell posix_fallocate
            // to use its regular-file fallback, which actually writes pages.
            if op == 285 {
                if readonly { return -30,true; }
                if (file.status_flags & 3) == 0 { return -9,true; }
                if c > 0x7fffffffffffffff || d == 0 || d > 0x7fffffffffffffff { return -22,true; }
                return -95,true;
            }
            if op == 77 || op == 91 {
                if readonly { return -30,true; }
                let rc = if op == 77 { rt::sys_ftruncate(h,b as! i64) } else { rt::sys_fchmod(h,(b & 511) as u32) };
                return if rc < 0 {rt::last_linux_errno()} else {0},true;
            }
            if op == 81 {
                if file.kind != .WorkspaceDirectory { return -20,true; }
                tree.cwd = tree.fds[file.resource].guest_path;
                return 0,true;
            }
        }
    }
    if !named(op) { return 0,false; }
    let at = op >= 257;
    var raw: u8[>..] = [];
    if !io::path_at(memory,if at {b} else {a},raw) { return -14,true; }
    if raw.len == 0 && ((op == 262 && (d & 0x1000) != 0) || (op == 332 && (c & 0x1000) != 0)) {
        if !found || !mounted(file.kind) { return 0,false; }
        var st = rt::DarwinStat {};
        if rt::sys_fstat(tree.fds[file.resource].host_fd,st) < 0 { return rt::last_linux_errno(),true; }
        return put_stat(memory,st,user,if op == 332 {e} else {c},op == 332),true;
    }
    if tree.mount_count == 0 { return 0,false; }
    let dir = if at { a } else { CWD };
    var path: u8[>..] = [];
    let problem = normalize(tree,table,dir,raw[..],path);
    if problem != 0 { return problem,true; }
    if op == 80 { return set_cwd(tree,path[..]),true; }
    let arg = if at { c } else { b };
    let link = op == 89 || op == 267;
    if link && path[..] == "/proc/self/exe" {
        let data = host::fstr_view(tree.exe_path);
        let size = min(data.len as u64,if at {d} else {c}) as i64;
        if size == 0 { return -22,true; }
        return if io::copy_out(memory,arg,data[..size]) {size} else {-14},true;
    }
    var check: u8[>..] = [];
    if host::resolve_mount(tree,path[..],check) < 0 {
        if raw[0] != 47 && host::fstr_view(tree.cwd) != "/" { return -2,true; }
        return 0,false;
    }
    let opening = op == 2 || op == 257;
    let nofollow = op == 6 || link || (opening && ((arg & 0x20000) != 0 || (arg & 0xc0) == 0xc0)) ||
        (op == 262 && (d & 0x100) != 0) || (op == 332 && (c & 0x100) != 0) ||
        op == 83 || op == 84 || op == 87 || op == 258 || op == 263;
    var name: u8[>..] = [];
    var ro = true;
    let parent = pin(tree,path[..],!nofollow,name,ro);
    if parent < 0 { return parent,true; }
    defer rt::sys_close(parent);
    if opening { return open(tree,table,parent,name[..],path[..],arg,if at {d} else {c},ro),true; }
    if op == 90 || op == 268 || op == 83 || op == 258 || op == 84 || op == 87 || op == 263 {
        if ro { return -30,true; }
        let mode = (arg & 511) as u32;
        if op == 90 || op == 268 {
            let target = rt::knix_darwin_openat(parent,name[0],rt::D_O_CLOEXEC | rt::D_O_NOFOLLOW_ANY | rt::D_O_NONBLOCK,0);
            if target < 0 { return rt::last_linux_errno(),true; }
            defer rt::sys_close(target);
            return if rt::sys_fchmod(target,mode) < 0 {rt::last_linux_errno()} else {0},true;
        }
        let rc = if op == 83 || op == 258 { rt::sys_mkdirat(parent,name[0],mode & ~tree.umask) }
                 else { rt::sys_unlinkat(parent,name[0],if op == 84 || (op == 263 && (c & 0x200) != 0) {rt::AT_REMOVEDIR} else {0}) };
        return if rc < 0 {rt::last_linux_errno()} else {0},true;
    }
    if link {
        var data: u8[4096] = [0;4096];
        let n = min(if at {d} else {c},4096);
        if n == 0 { return -22,true; }
        let size = rt::sys_readlinkat(parent,name[0],data[0],n);
        if size < 0 { return rt::last_linux_errno(),true; }
        return if io::copy_out(memory,arg,data[..size]) {size} else {-14},true;
    }
    var st = rt::DarwinStat {};
    if rt::sys_fstatat(parent,name[0],st,rt::AT_SYMLINK_NOFOLLOW) != 0 { return rt::last_linux_errno(),true; }
    if op == 21 || op == 269 || op == 439 {
        if arg > 7 { return -22,true; }
        if ro && (arg & 2) != 0 { return -30,true; }
        return if fs::can_access(metadata(st,user),user.uid,user.gid,arg as u32) {0} else {-13},true;
    }
    return put_stat(memory,st,user,if op == 332 {e} else {arg},op == 332),true;
}
