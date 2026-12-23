namespace knix_attestation;

struct TcbVersion {
    bootloader: u8 = 0,
    tee: u8 = 0,
    snp: u8 = 0,
    microcode: u8 = 0,
}

fn meets_minimum(actual: TcbVersion, minimum: TcbVersion) -> bool {
    return actual.bootloader >= minimum.bootloader && actual.tee >= minimum.tee &&
           actual.snp >= minimum.snp && actual.microcode >= minimum.microcode;
}
