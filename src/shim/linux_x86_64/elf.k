import domain.execution.address_space;

namespace knix_elf;

let INVALID_ELF: i64 = 1;
let UNSUPPORTED_ELF: i64 = 2;
let UNSUPPORTED_LAYOUT: i64 = 3;
let ELF_HEADER_SIZE: i64 = 64;
let PROGRAM_HEADER_SIZE: i64 = 56;
let EXECUTABLE_BIAS: u64 = 0x400000000000;
let INTERPRETER_BIAS: u64 = 0x600000000000;

struct LinkInfo {
    interpreter_start: i64 = 0,
    interpreter_length: i64 = 0,
    load_bias: u64 = 0,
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

fn plan_elf(image: const u8[:], plan: knix_execution::LoadPlan&, link: LinkInfo&, dynamic_bias: u64) -> i64 {
    plan = knix_execution::LoadPlan {};
    link = LinkInfo {};
    if image.len < ELF_HEADER_SIZE || image[..4] != "\x7fELF" { return INVALID_ELF; }
    let image_type = le16(image, 16);
    if image[4] != 2 || image[5] != 1 || (image_type != 2 && image_type != 3) || le16(image, 18) != 62 {
        return UNSUPPORTED_ELF;
    }
    if image[6] != 1 || le32(image, 20) != 1 || le16(image, 52) != ELF_HEADER_SIZE ||
       le16(image, 54) != PROGRAM_HEADER_SIZE {
        return INVALID_ELF;
    }

    let phoff = le64(image, 32);
    let phnum = (le16(image, 56) as i64);
    let length = (image.len as u64);
    let table_size = ((phnum * PROGRAM_HEADER_SIZE) as u64);
    if phnum == 0 || phoff < (ELF_HEADER_SIZE as u64) || phoff > length || table_size > length - phoff {
        return INVALID_ELF;
    }
    if phnum > 128 || image.len > knix_execution::MAX_IMAGE_BYTES { return UNSUPPORTED_LAYOUT; }

    var candidate = knix_execution::LoadPlan {};
    var links = LinkInfo {};
    if image_type == 3 { links.load_bias = dynamic_bias; }
    let entry = le64(image, 24);
    if entry >= knix_execution::USER_END - links.load_bias { return UNSUPPORTED_LAYOUT; }
    candidate.entry = knix_execution::GuestAddress { entry + links.load_bias };
    candidate.header_count = phnum as u64;
    var last_address: u64 = 0;
    for index in phnum {
        let ph = (phoff as i64) + index * PROGRAM_HEADER_SIZE;
        let kind = le32(image, ph);
        let permissions = le32(image, ph + 4);
        if kind == 3 {
            let offset = le64(image, ph + 8);
            let count = le64(image, ph + 32);
            if links.interpreter_length != 0 ||
               !valid_interpreter(image, offset, count) { return INVALID_ELF; }
            links.interpreter_start = offset as i64;
            links.interpreter_length = (count as i64) - 1;
        }
        if kind == 0x6474e551 && (permissions & knix_execution::CAN_EXEC) != 0 { return UNSUPPORTED_LAYOUT; }
        if kind != 1 { continue; }

        let offset = le64(image, ph + 8);
        let virtual_address = le64(image, ph + 16);
        if virtual_address >= knix_execution::USER_END - links.load_bias { return UNSUPPORTED_LAYOUT; }
        let address = virtual_address + links.load_bias;
        let file_size = le64(image, ph + 32);
        let memory_size = le64(image, ph + 40);
        let alignment = le64(image, ph + 48);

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
        if permissions > 7 || (permissions & (knix_execution::CAN_WRITE | knix_execution::CAN_EXEC)) == (knix_execution::CAN_WRITE | knix_execution::CAN_EXEC) {
            return UNSUPPORTED_LAYOUT;
        }
        if !knix_execution::add_segment(candidate, knix_execution::LoadSegment {
            knix_execution::GuestAddress { address }, memory_size, offset, file_size, permissions
        }) { return UNSUPPORTED_LAYOUT; }
        if (permissions & knix_execution::CAN_READ) != 0 && phoff >= offset &&
           phoff - offset <= file_size && table_size <= file_size - (phoff - offset) {
            candidate.program_headers = knix_execution::GuestAddress { address + (phoff - offset) };
        }
    }

    if !knix_execution::contains_entry(candidate) { return INVALID_ELF; }
    plan = candidate;
    link = links;
    return 0;
}

fn valid_interpreter(image: const u8[:], start: u64, count: u64) -> bool {
    let length = image.len as u64;
    if count < 2 || count > 4096 || start > length || count > length - start { return false; }
    let first = start as i64;
    let last = (start + count - 1) as i64;
    if image[first] != 47 || image[last] != 0 { return false; }
    for byte in image[first..last] {
        if byte == 0 { return false; }
    }
    return true;
}

fn reason(result: i64) -> const u8[:] {
    if result == UNSUPPORTED_ELF { return "ELF ABI is outside the supported profile"; }
    if result == UNSUPPORTED_LAYOUT { return "ELF layout is outside the supported profile"; }
    return "malformed ELF image";
}
