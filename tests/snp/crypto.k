import os;
import knix_core from "../../src";
import knix_core.platform.native;
import knix_core.platform.snp_crypto;

fn main() {
    let paths = args();
    if paths.len != 6 { exit(64); }
    var report: u8[>..] = [];
    var chain: u8[>..] = [];
    var leaf: u8[>..] = [];
    var crl: u8[>..] = [];
    var pin: u8[>..] = [];
    if !knix_platform::read_image(paths[1], knix_snp_crypto::REPORT_SIZE, report) ||
       !knix_platform::read_image(paths[2], knix_snp_crypto::MAX_CERTIFICATE_BYTES, chain) ||
       !knix_platform::read_image(paths[3], knix_snp_crypto::MAX_CERTIFICATE_BYTES, leaf) ||
       !knix_platform::read_image(paths[4], knix_snp_crypto::MAX_CRL_BYTES, crl) ||
       !knix_platform::read_image(paths[5], knix_snp_crypto::ROOT_PIN_BYTES, pin) { exit(65); }
    var claims = knix_snp_crypto::Claims {};
    exit(knix_snp_crypto::verify(report, chain, leaf, crl, pin, claims));
}
