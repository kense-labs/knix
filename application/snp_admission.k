import domain.attestation.launch;
import platform.snp_crypto;
import shim.sev_snp.report;

namespace knix_snp_admission;

let REPORT_SIZE: i64 = knix_snp_report::REPORT_SIZE;
let CHALLENGE_SIZE: i64 = knix_snp_report::CHALLENGE_SIZE;
let MEASUREMENT_SIZE: i64 = knix_snp_report::MEASUREMENT_SIZE;
let MAX_CERTIFICATE_BYTES: i64 = knix_snp_crypto::MAX_CERTIFICATE_BYTES;
let MAX_CRL_BYTES: i64 = knix_snp_crypto::MAX_CRL_BYTES;

let MILAN_ARK: const u8[:] = "\x69\xd0\x63\xb4\x53\x44\xd2\x6a\x2e\x94\xe1\xf4\x21\x0d\xe4\x9e\xf5\x55\x30\x82\x87\xd4\xc1\x74\x44\x5c\x95\x63\x9a\x54\x0b\xcd";
let GENOA_ARK: const u8[:] = "\x4c\x65\x98\xd1\x9c\x18\x71\x9c\x5d\xfd\x4a\x7d\x33\x5f\x67\x4e\x5b\xfe\x1d\x8f\x80\x0c\xea\x2c\xf2\x70\xc1\x0d\x10\x3d\xb2\xf1";
let CHIP_ID: i64 = 0x1a0;
let REPORTED_TCB: i64 = 0x180;
let CURRENT_TCB: i64 = 0x38;
let COMMITTED_TCB: i64 = 0x1e0;
let LAUNCH_TCB: i64 = 0x1f0;

struct Policy {
    product: const u8[:] = "",
    expected_challenge: const u8[:] = "",
    expected_measurement: const u8[:] = "",
    vmpl: u32 = 0,
    minimum: knix_attestation::TcbVersion = knix_attestation::TcbVersion {},
}

fn launch_policy(product: const u8[:], challenge: const u8[:], measurement: const u8[:],
                 vmpl: u32, minimum: u8[4]) -> Policy {
    return Policy {
        product: product,
        expected_challenge: challenge,
        expected_measurement: measurement,
        vmpl: vmpl,
        minimum: knix_attestation::TcbVersion { minimum[0], minimum[1], minimum[2], minimum[3] },
    };
}

fn root_pin(product: const u8[:]) -> const u8[:] {
    if product == "Milan" { return MILAN_ARK; }
    if product == "Genoa" { return GENOA_ARK; }
    return "";
}

fn tcb_at(report: const u8[:], start: i64) -> knix_attestation::TcbVersion {
    return knix_attestation::TcbVersion { report[start], report[start + 1], report[start + 6], report[start + 7] };
}

fn trust_error(code: i32) -> const u8[:] {
    if code == knix_snp_crypto::UNTRUSTED_ROOT { return "untrusted AMD root"; }
    if code == knix_snp_crypto::INVALID_CHAIN { return "invalid endorsement certificate chain"; }
    if code == knix_snp_crypto::INVALID_CRL { return "invalid, expired or revoking AMD CRL"; }
    if code == knix_snp_crypto::INVALID_SIGNATURE { return "invalid report signature"; }
    if code == knix_snp_crypto::INVALID_CLAIMS { return "invalid VCEK certificate claims"; }
    return "malformed endorsement certificates";
}

fn verify(report: const u8[:], chain: const u8[:], vcek: const u8[:], crl: const u8[:],
          policy: const Policy&) -> const u8[:] {
    let pin = root_pin(policy.product);
    if pin.len == 0 { return "unsupported AMD product"; }
    if !knix_snp_report::matched_report(report, policy.expected_challenge, policy.vmpl) {
        return "invalid report, unexpected challenge or VMPL";
    }
    if (knix_snp_report::word(report, 0x48) & 0x1e) != 0 { return "report does not identify a VCEK signer"; }

    var claims = knix_snp_crypto::Claims {};
    let verified = knix_snp_crypto::verify(report, chain, vcek, crl, pin, claims);
    if verified != 0 { return trust_error(verified); }

    if claims.model_length <= policy.product.len + 1 || claims.model_length > claims.model.len ||
       claims.model[..policy.product.len] != policy.product || claims.model[policy.product.len] != '-' {
        return "VCEK product does not match the expected AMD product";
    }
    if claims.chip_id[..] != report[CHIP_ID..CHIP_ID + knix_snp_crypto::CHIP_ID_SIZE] {
        return "VCEK chip ID does not match the report";
    }
    let masked: u8[64] = [0; 64];
    if claims.chip_id[..] == masked[..] { return "missing VCEK chip ID"; }
    if claims.tcb[..] != report[REPORTED_TCB..REPORTED_TCB + knix_snp_crypto::TCB_SIZE] {
        return "VCEK security versions do not match the reported TCB";
    }
    if report[knix_snp_report::MEASUREMENT..knix_snp_report::MEASUREMENT + knix_snp_report::MEASUREMENT_SIZE] !=
       policy.expected_measurement { return "unexpected launch measurement"; }

    let guest_policy = knix_snp_report::word(report, 8);
    if (guest_policy & (1 << 19)) != 0 { return "guest policy allows debugging"; }
    if (guest_policy & (1 << 18)) != 0 { return "guest policy allows a migration agent"; }
    for start in [REPORTED_TCB, CURRENT_TCB, COMMITTED_TCB, LAUNCH_TCB] {
        if knix_snp_report::word(report, start + 2) != 0 { return "unsupported platform TCB layout"; }
        if !knix_attestation::meets_minimum(tcb_at(report, start), policy.minimum) {
            return "platform security versions are below the configured minimum";
        }
    }
    return "";
}
