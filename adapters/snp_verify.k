import std;
import os;
import application.snp_admission;
import kcli;

namespace knix_snp_verify_cli;

let USAGE: const u8[:] = "Usage: knix-snp-verify PRODUCT REPORT CHALLENGE MEASUREMENT CHAIN_PEM VCEK_DER CRL_DER VMPL MIN_BL MIN_TEE MIN_SNP MIN_UCODE\n";

fn run<Read>(read: Read) -> i64 {
    var app = kcli::AppSpec { .. };
    kcli::app_init(app, "knix-snp-verify", "", "Verify AMD SEV-SNP attestation report");
    app.commands[0].min_args = 12;
    app.commands[0].max_args = 12;
    app.commands[0].arguments = "PRODUCT REPORT CHALLENGE MEASUREMENT CHAIN_PEM VCEK_DER CRL_DER VMPL MIN_BL MIN_TEE MIN_SNP MIN_UCODE";

    let argv = args();
    var inv = kcli::Invocation { .. };
    let ok = kcli::parse_argv(app, argv[1..], inv);
    if ok && inv.action == kcli::ACTION_HELP {
        write_stdout(USAGE);
        return 0;
    }
    if !ok || inv.action != kcli::ACTION_EXECUTE {
        write_stderr(USAGE);
        return 2;
    }
    let vmpl, valid_vmpl = parse_uint(kcli::positional_text(inv, 7));
    if !valid_vmpl || vmpl > 3 {
        write_stderr("knix-snp-verify: expected a VMPL from 0 to 3\n");
        return 2;
    }
    var minimum: u8[4] = [0; 4];
    for i in minimum.len {
        let value, valid = parse_uint(kcli::positional_text(inv, 8 + i));
        if !valid || value > 255 {
            write_stderr("knix-snp-verify: expected four minimum TCB components from 0 to 255\n");
            return 2;
        }
        minimum[i] = value as u8;
    }
    var report: u8[>..] = [];
    var challenge: u8[>..] = [];
    var measurement: u8[>..] = [];
    var chain: u8[>..] = [];
    var vcek: u8[>..] = [];
    var crl: u8[>..] = [];
    if !read(kcli::positional_text(inv, 1), knix_snp_admission::REPORT_SIZE, report) ||
       !read(kcli::positional_text(inv, 2), knix_snp_admission::CHALLENGE_SIZE, challenge) ||
       !read(kcli::positional_text(inv, 3), knix_snp_admission::MEASUREMENT_SIZE, measurement) ||
       !read(kcli::positional_text(inv, 4), knix_snp_admission::MAX_CERTIFICATE_BYTES, chain) ||
       !read(kcli::positional_text(inv, 5), knix_snp_admission::MAX_CERTIFICATE_BYTES, vcek) ||
       !read(kcli::positional_text(inv, 6), knix_snp_admission::MAX_CRL_BYTES, crl) ||
       measurement.len != knix_snp_admission::MEASUREMENT_SIZE {
        write_stderr("knix-snp-verify: missing, unreadable or incorrectly sized input file\n");
        return 2;
    }
    let policy = knix_snp_admission::launch_policy(kcli::positional_text(inv, 0), challenge, measurement, vmpl as u32, minimum);
    let problem = knix_snp_admission::verify(report, chain, vcek, crl, policy);
    if problem.len != 0 {
        write_stderr(str("knix-snp-verify: ", problem, "\n"));
        return 1;
    }
    write_stdout("SEV-SNP report verified\n");
    return 0;
}
