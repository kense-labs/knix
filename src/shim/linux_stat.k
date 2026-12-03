import shim.elf64;

namespace knix_stat;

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
