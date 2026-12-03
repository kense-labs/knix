import domain.resources.virtual_files;
import shim.elf64;

namespace knix_file_snapshots;

let RECORD_BYTES: i64 = 8;
let MAX_PACKET_BYTES: i64 = knix_resources::MAX_FILE_BYTES +
                             knix_resources::MAX_FILES * (knix_resources::MAX_PATH + RECORD_BYTES);

fn pack(files: const knix_resources::VirtualFiles&, packet: u8[>..]&) {
    packet.clear();
    for i in knix_resources::snapshot_count(files) {
        let id = knix_resources::FileId { i };
        let name = knix_resources::file_path(files, id);
        let size = knix_resources::file_size(files, id);
        let lengths: i64[2] = [name.len, size];
        for length in lengths {
            for byte in 4 { packet.push(((length >> (byte * 8)) & 255) as u8); }
        }
        packet.append(name);
        packet.append(knix_resources::file_bytes(files, id, 0, size));
    }
}

fn unpack(packet: const u8[:], files: knix_resources::VirtualFiles&) -> bool {
    if packet.len > MAX_PACKET_BYTES { return false; }
    var offset: i64 = 0;
    while offset < packet.len {
        if packet.len - offset < RECORD_BYTES { return false; }
        let name_size = knix_elf::le32(packet, offset) as i64;
        let size = knix_elf::le32(packet, offset + 4) as i64;
        offset += RECORD_BYTES;
        if name_size <= 0 || name_size >= knix_resources::MAX_PATH || name_size > packet.len - offset ||
           size > packet.len - offset - name_size || packet[offset] != 47 { return false; }
        let data = offset + name_size;
        if !knix_resources::add_file(files, packet[offset..data], packet[data..data + size]) { return false; }
        offset = data + size;
    }
    return true;
}
