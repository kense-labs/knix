namespace knix_resources;

struct FileTime {
    seconds: i64 = 0,
    nanoseconds: u32 = 0,
}

struct FileMetadata {
    device: u64 = 0,
    inode: u64 = 0,
    special_device: u64 = 0,
    size: u64 = 0,
    blocks: u64 = 0,
    mode: u32 = 0,
    links: u32 = 1,
    uid: u32 = 0,
    gid: u32 = 0,
    block_size: u32 = 4096,
    accessed: FileTime = FileTime {},
    modified: FileTime = FileTime {},
    changed: FileTime = FileTime {},
    created: FileTime = FileTime {},
    file_times: bool = false,
    birth_time: bool = false,
    mount_id: u64 = 0,
}

fn can_access(file: FileMetadata, uid: u32, gid: u32, mode: u32) -> bool {
    if uid == 0 { return (mode & 1) == 0 || (file.mode & 0xf000) == 0x4000 || (file.mode & 0x49) != 0; }
    let shift = if file.uid == uid { 6 } else if file.gid == gid { 3 } else { 0 };
    return ((file.mode >> shift) & mode) == mode;
}
