namespace knix_tee_abi;

let ACCESS_DENIED: u32 = 0xffff0001;
let CANCELLED: u32 = 0xffff0002;
let BAD_FORMAT: u32 = 0xffff0005;
let BAD_PARAMETERS: u32 = 0xffff0006;
let BAD_STATE: u32 = 0xffff0007;
let NOT_SUPPORTED: u32 = 0xffff000a;
let OUT_OF_MEMORY: u32 = 0xffff000c;
let TARGET_DEAD: u32 = 0xffff3024;

let VALUE_OUTPUT: u32 = 2;
let MEMREF_INPUT: u32 = 5;
let MEMREF_OUTPUT: u32 = 6;

// Prefix of the AArch64 TEE_Param array for a memref input and a value output.
struct AdmissionParams {
    address: u64 = 0,
    size: u64 = 0,
    entry_high: u32 = 0,
    entry_low: u32 = 0,
}

struct MemoryReference {
    address: u64 = 0,
    size: u64 = 0,
}

// Each AArch64 parameter holds a memory reference or two 32-bit value outputs.
struct Parameters {
    slots: MemoryReference[4] = [MemoryReference {}; 4],
}
