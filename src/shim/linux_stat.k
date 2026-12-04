import shim.elf64;

namespace knix_stat;

let DIRECTORY_NAME_OFFSET: i64 = 19;

fn put_field(out: u8[:], at: i64, value: u64, width: i64) {
    for i in width { out[at + i] = ((value >> (i * 8)) & 255) as u8; }
}

fn encode(buffer: u8[:], machine: u16, inode: u64, mode: u64, size: u64) -> i64 {
    var length: i64 = 144;
    if machine == knix_elf::AARCH64 { length = 128; }
    let data = buffer[..length];
    for i in data.len { data[i] = 0; }
    put_field(data, 8, inode, 8);
    if machine == knix_elf::AARCH64 {
        put_field(data, 16, mode, 4);
        put_field(data, 20, 1, 4);
    } else {
        put_field(data, 16, 1, 8);
        put_field(data, 24, mode, 4);
    }
    put_field(data, 48, size, 8);
    put_field(data, 56, 4096, 4);
    put_field(data, 64, (size + 511) / 512, 8);
    return length;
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
