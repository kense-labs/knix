import domain.resources.file_metadata;
import shim.elf64;

namespace knix_stat;

let DIRECTORY_NAME_OFFSET: i64 = 19;

fn put_field(out: u8[:], at: i64, value: u64, width: i64) {
    for i in width { out[at + i] = ((value >> (i * 8)) & 255) as u8; }
}

let STATX_BYTES: i64 = 256;
let AT_EMPTY_PATH: u64 = 0x1000;
let AT_SYMLINK_NOFOLLOW: u64 = 0x100;
let AT_NO_AUTOMOUNT: u64 = 0x800;
let AT_STATX_SYNC: u64 = 0x6000;
let AT_EACCESS: u64 = 0x200;
let STATX_RESERVED: u64 = 0x80000000;
let STATX_MNT_ID: u64 = 0x1000;

fn encode(buffer: u8[:], machine: u16, inode: u64, mode: u64, size: u64) -> i64 {
    return encode_metadata(buffer, machine, knix_resources::FileMetadata {
        inode: inode, size: size, blocks: (size + 511) / 512, mode: mode as u32,
    });
}

fn encode_metadata(buffer: u8[:], machine: u16, file: knix_resources::FileMetadata) -> i64 {
    let arm = machine == knix_elf::AARCH64;
    let length = if arm { 128 } else { 144 };
    let data = buffer[..length];
    for i in data.len { data[i] = 0; }
    put_field(data, 0, file.device, 8);
    put_field(data, 8, file.inode, 8);
    if arm {
        put_field(data, 16, file.mode, 4);
        put_field(data, 20, file.links, 4);
        put_field(data, 24, file.uid, 4);
        put_field(data, 28, file.gid, 4);
        put_field(data, 32, file.special_device, 8);
    } else {
        put_field(data, 16, file.links, 8);
        put_field(data, 24, file.mode, 4);
        put_field(data, 28, file.uid, 4);
        put_field(data, 32, file.gid, 4);
        put_field(data, 40, file.special_device, 8);
    }
    put_field(data, 48, file.size, 8);
    put_field(data, 56, file.block_size, 4);
    put_field(data, 64, file.blocks, 8);
    put_time(data, 72, file.accessed);
    put_time(data, 88, file.modified);
    put_time(data, 104, file.changed);
    return length;
}

fn put_time(buffer: u8[:], offset: i64, time: knix_resources::FileTime) {
    put_field(buffer, offset, time.seconds as! u64, 8);
    put_field(buffer, offset + 8, time.nanoseconds, 4);
}

fn device_major(device: u64) -> u64 { return ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000); }
fn device_minor(device: u64) -> u64 { return (device & 0xff) | ((device >> 12) & 0xffffff00); }

fn put_device(buffer: u8[:], offset: i64, device: u64) {
    put_field(buffer, offset, device_major(device), 4);
    put_field(buffer, offset + 4, device_minor(device), 4);
}

fn encode_statx(data: u8[:], file: knix_resources::FileMetadata) {
    for i in data.len { data[i] = 0; }
    let mask: u64 = 0x71f | (if file.file_times { 0xe0 } else { 0 }) | (if file.birth_time { 0x800 } else { 0 }) |
                    (if file.mount_id != 0 { STATX_MNT_ID } else { 0 });
    put_field(data, 0, mask, 4);
    put_field(data, 4, file.block_size, 4);
    put_field(data, 16, file.links, 4);
    put_field(data, 20, file.uid, 4);
    put_field(data, 24, file.gid, 4);
    put_field(data, 28, file.mode, 2);
    put_field(data, 32, file.inode, 8);
    put_field(data, 40, file.size, 8);
    put_field(data, 48, file.blocks, 8);
    put_time(data, 64, file.accessed);
    put_time(data, 80, file.created);
    put_time(data, 96, file.changed);
    put_time(data, 112, file.modified);
    put_device(data, 128, file.special_device);
    put_device(data, 136, file.device);
    put_field(data, 144, file.mount_id, 8);
}

fn directory_record_size(name: const u8[:]) -> i64 { return (DIRECTORY_NAME_OFFSET + name.len + 8) & ~7; }

fn encode_dirent64(record: u8[:], inode: u64, offset: u64, directory: bool, name: const u8[:]) {
    encode_typed_dirent64(record, inode, offset, if directory { 4 } else { 8 }, name);
}

fn encode_typed_dirent64(record: u8[:], inode: u64, offset: u64, kind: u8, name: const u8[:]) {
    for i in record.len { record[i] = 0; }
    put_field(record, 0, inode, 8);
    put_field(record, 8, offset, 8);
    put_field(record, 16, record.len as u64, 2);
    record[18] = kind;
    for i in name.len { record[DIRECTORY_NAME_OFFSET + i] = name[i]; }
}
