import domain.execution.address_space;

namespace knix_elf;

let INVALID_ELF: i64 = 1;
let UNSUPPORTED_ELF: i64 = 2;
let UNSUPPORTED_LAYOUT: i64 = 3;
let ELF_HEADER_SIZE: i64 = 64;
let PROGRAM_HEADER_SIZE: i64 = 56;
let EXECUTABLE_BIAS: u64 = 0x400000000000;
let INTERPRETER_BIAS: u64 = 0x600000000000;
let X86_64: u16 = 62;
let AARCH64: u16 = 183;

struct LinkInfo {
    interpreter_start: i64 = 0,
    interpreter_length: i64 = 0,
    load_bias: u64 = 0,
    machine: u16 = 0,
}

fn le16(src: const u8[:], offset: i64) -> u16 {
    return src[offset] | ((src[offset + 1] as u16) << 8);
}

fn le32(src: const u8[:], offset: i64) -> u32 {
    var value: u32 = 0;
    for i in 4 { value |= (src[offset + i] as u32) << (i * 8); }
    return value;
}

fn le64(src: const u8[:], offset: i64) -> u64 {
    var value: u64 = 0;
    for i in 8 { value |= (src[offset + i] as u64) << (i * 8); }
    return value;
}

fn plan_load(image: const u8[:], plan: knix_execution::LoadPlan&) -> i64 {
    var link = LinkInfo {};
    return plan_elf(image, plan, link, EXECUTABLE_BIAS);
}

fn plan_elf(image: const u8[:], plan: knix_execution::LoadPlan&, link: LinkInfo&, dynamic_bias: u64,
            allow_entryless_object: bool = false, image_limit: i64 = knix_execution::MAX_IMAGE_BYTES) -> i64 {
    let read = fn[image: const u8[:]](offset: i64, out: u8[:]) -> bool {
        if offset < 0 || offset > image.len || out.len > image.len - offset { return false; }
        for i in out.len { out[i] = image[offset + i]; }
        return true;
    };
    return plan_reader(image.len, read, plan, link, dynamic_bias, allow_entryless_object, image_limit);
}

fn plan_reader<Read>(image_size: i64, read: Read, plan: knix_execution::LoadPlan&,
                     link: LinkInfo&, dynamic_bias: u64, allow_entryless_object: bool = false, image_limit: i64 = knix_execution::MAX_IMAGE_BYTES) -> i64 {
    plan = knix_execution::LoadPlan {};
    link = LinkInfo {};
    var header: u8[ELF_HEADER_SIZE] = [0; ELF_HEADER_SIZE];
    if image_size < ELF_HEADER_SIZE || !read(0, header[..]) || header[..4] != "\x7fELF" { return INVALID_ELF; }
    let image_type = le16(header[..], 16);
    let machine = le16(header[..], 18);
    if header[4] != 2 || header[5] != 1 || (image_type != 2 && image_type != 3) ||
       (machine != X86_64 && machine != AARCH64) {
        return UNSUPPORTED_ELF;
    }
    if header[6] != 1 || le32(header[..], 20) != 1 || le16(header[..], 52) != ELF_HEADER_SIZE ||
       le16(header[..], 54) != PROGRAM_HEADER_SIZE {
        return INVALID_ELF;
    }

    let phoff = le64(header[..], 32);
    let phnum = (le16(header[..], 56) as i64);
    let length = (image_size as u64);
    let table_size = ((phnum * PROGRAM_HEADER_SIZE) as u64);
    if phnum == 0 || phoff < (ELF_HEADER_SIZE as u64) || phoff > length || table_size > length - phoff {
        return INVALID_ELF;
    }
    if phnum > 128 || image_size > image_limit { return UNSUPPORTED_LAYOUT; }

    var candidate = knix_execution::LoadPlan {};
    var links = LinkInfo { machine: machine };
    if image_type == 3 { links.load_bias = dynamic_bias; }
    let entry = le64(header[..], 24);
    let entryless_object = image_type == 3 && entry == 0 && allow_entryless_object;
    if entry >= knix_execution::USER_END - links.load_bias { return UNSUPPORTED_LAYOUT; }
    if !entryless_object { candidate.entry = knix_execution::GuestAddress { entry + links.load_bias }; }
    candidate.header_count = phnum as u64;
    // Freestanding guests also import this reader without the standard prelude.
    var mapped_limit = knix_execution::MAX_MAPPED_BYTES;
    if (image_limit as u64) > mapped_limit { mapped_limit = image_limit as u64; }
    var last_address: u64 = 0;
    var program: u8[PROGRAM_HEADER_SIZE] = [0; PROGRAM_HEADER_SIZE];
    for index in phnum {
        let ph = (phoff as i64) + index * PROGRAM_HEADER_SIZE;
        if !read(ph, program[..]) { return INVALID_ELF; }
        let kind = le32(program[..], 0);
        let permissions = le32(program[..], 4);
        if kind == 3 {
            let offset = le64(program[..], 8);
            let count = le64(program[..], 32);
            if links.interpreter_length != 0 ||
               !valid_interpreter(length, read, offset, count) { return INVALID_ELF; }
            links.interpreter_start = offset as i64;
            links.interpreter_length = (count as i64) - 1;
        }
        if kind == 0x6474e551 && (permissions & knix_execution::CAN_EXEC) != 0 { return UNSUPPORTED_LAYOUT; }
        if kind != 1 { continue; }

        let offset = le64(program[..], 8);
        let virtual_address = le64(program[..], 16);
        if virtual_address >= knix_execution::USER_END - links.load_bias { return UNSUPPORTED_LAYOUT; }
        let address = virtual_address + links.load_bias;
        let file_size = le64(program[..], 32);
        let memory_size = le64(program[..], 40);
        let alignment = le64(program[..], 48);

        if file_size > memory_size || offset > length || file_size > length - offset ||
           address < last_address || (address & (knix_execution::PAGE_SIZE - 1)) != (offset & (knix_execution::PAGE_SIZE - 1)) {
            return INVALID_ELF;
        }
        if alignment > 1 && ((alignment & (alignment - 1)) != 0 ||
           (address & (alignment - 1)) != (offset & (alignment - 1))) {
            return INVALID_ELF;
        }
        last_address = address;
        if memory_size == 0 { continue; }
        if !knix_execution::add_segment(candidate, knix_execution::LoadSegment {
            knix_execution::GuestAddress { address }, memory_size, offset, file_size, permissions
        }, mapped_limit) { return UNSUPPORTED_LAYOUT; }
        if (permissions & knix_execution::CAN_READ) != 0 && phoff >= offset &&
           phoff - offset <= file_size && table_size <= file_size - (phoff - offset) {
            candidate.program_headers = knix_execution::GuestAddress { address + (phoff - offset) };
        }
    }

    if candidate.segments.len == 0 || (!entryless_object && !knix_execution::contains_entry(candidate)) {
        return INVALID_ELF;
    }
    plan = candidate;
    link = links;
    return 0;
}

fn valid_interpreter<Read>(length: u64, read: Read, start: u64, count: u64) -> bool {
    if count < 2 || count > 4096 || start > length || count > length - start { return false; }
    var chunk: u8[64] = [0; 64];
    let path_size = count as i64;
    var offset: i64 = 0;
    while offset < path_size {
        let remaining = path_size - offset;
        let size = if remaining < chunk.len { remaining } else { chunk.len };
        if !read((start as i64) + offset, chunk[..size]) { return false; }
        if offset == 0 && chunk[0] != 47 { return false; }
        for i in size {
            if (chunk[i] == 0) != (offset + i == path_size - 1) { return false; }
        }
        offset += size;
    }
    return true;
}

fn reason(result: i64) -> const u8[:] {
    if result == UNSUPPORTED_ELF { return "ELF ABI is outside the supported profile"; }
    if result == UNSUPPORTED_LAYOUT { return "ELF layout is outside the supported profile"; }
    return "malformed ELF image";
}
