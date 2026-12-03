namespace knix_snp_crypto;

let CHIP_ID_SIZE: i64 = 64;
let TCB_SIZE: i64 = 8;
let MODEL_OFFSET: i64 = CHIP_ID_SIZE + TCB_SIZE;
let CERTIFICATE_CLAIMS_SIZE: i64 = MODEL_OFFSET + 33;

extern fn knix_snp_verify_crypto(report: const u8[:], chain: const u8[:], leaf: const u8[:],
                                 crl: const u8[:], root_pin: const u8[:], out: u8[:]) -> i32;
