import platform.optee_memory;
import shim.elf64;
import shim.optee;

namespace knix_tee_fixtures;

// Each record holds two payload-relative offsets and a launch argument kind.
let RECORD_SIZE: i64 = 24;
let SHARED_MEMORY_ARGUMENT: u64 = 1;

struct FixtureTable {
    payload: u64 = 0,
    records: u64 = 0,
    count: u32 = 0,
}

fn describe_table(payload: u64, records: u64, end: u64) -> FixtureTable {
    if payload == 0 || records < payload || end < records { return FixtureTable {}; }
    let size = end - records;
    let stride = RECORD_SIZE as u64;
    let count = size / stride;
    if size % stride != 0 || count > 0xffffffff { return FixtureTable {}; }
    return FixtureTable { payload, records, count as u32 };
}

fn linked_table() -> FixtureTable {
    var payload: u64 = 0;
    var records: u64 = 0;
    var end: u64 = 0;
    knix_tee_platform::knix_tee_fixture_bounds(payload, records, end);
    return describe_table(payload, records, end);
}

fn image_range(table: const FixtureTable&, start: u64, end: u64) -> knix_tee_abi::MemoryReference {
    if table.payload == 0 || end <= start || end > table.records - table.payload {
        return knix_tee_abi::MemoryReference {};
    }
    return knix_tee_abi::MemoryReference { table.payload + start, end - start };
}

fn select(table: const FixtureTable&, command: u32, image: knix_tee_abi::MemoryReference&, argument: u64&) -> u32 {
    if command >= table.count { return knix_tee_abi::NOT_SUPPORTED; }
    let stride = RECORD_SIZE as u64;
    let source = table.records + command * stride;
    var record: u8[RECORD_SIZE] = [0; RECORD_SIZE];
    knix_tee_platform::knix_tee_read_snapshot(record[0], source, stride);
    image = image_range(table, knix_elf::le64(record[..], 0), knix_elf::le64(record[..], 8));
    if image.address == 0 { return knix_tee_abi::BAD_FORMAT; }

    let argument_kind = knix_elf::le64(record[..], 16);
    if argument_kind == 0 { return 0; }
    if argument_kind != SHARED_MEMORY_ARGUMENT { return knix_tee_abi::BAD_FORMAT; }
    var base: u64 = 0;
    var end: u64 = 0;
    knix_tee_platform::get_memory_range(knix_tee_platform::NONSECURE_SHARED_MEMORY, base, end);
    if base == 0 || end <= base { return knix_tee_abi::NOT_SUPPORTED; }
    argument = base;
    return 0;
}
