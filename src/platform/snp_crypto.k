import platform.openssl;

namespace knix_snp_crypto;

let CHIP_ID_SIZE: i64 = 64;
let TCB_SIZE: i64 = 8;
let MODEL_SIZE: i64 = 32;
let REPORT_SIZE: i64 = 0x4a0;
let SIGNED_SIZE: i64 = 0x2a0;
let MAX_CERTIFICATE_BYTES: i64 = 32768;
let MAX_CRL_BYTES: i64 = 1024 * 1024;
let ROOT_PIN_BYTES: i64 = 32;
let P384_SIZE: i32 = 48;
let COMPONENT_SIZE: i64 = 72;
let DIGITAL_SIGNATURE: u32 = 0x80;
let BIO_CTRL_INFO: i32 = 3;

let INVALID_CERTIFICATE: i32 = 1;
let UNTRUSTED_ROOT: i32 = 2;
let INVALID_CHAIN: i32 = 3;
let INVALID_CRL: i32 = 4;
let INVALID_SIGNATURE: i32 = 5;
let INVALID_CLAIMS: i32 = 6;

let TCB_FIELDS = [
    "1.3.6.1.4.1.3704.1.3.1\x00", "1.3.6.1.4.1.3704.1.3.2\x00",
    "1.3.6.1.4.1.3704.1.3.4\x00", "1.3.6.1.4.1.3704.1.3.5\x00",
    "1.3.6.1.4.1.3704.1.3.6\x00", "1.3.6.1.4.1.3704.1.3.7\x00",
    "1.3.6.1.4.1.3704.1.3.3\x00", "1.3.6.1.4.1.3704.1.3.8\x00",
];

struct Claims {
    chip_id: u8[CHIP_ID_SIZE] = [0; CHIP_ID_SIZE],
    tcb: u8[TCB_SIZE] = [0; TCB_SIZE],
    model_length: i64 = 0,
    model: u8[MODEL_SIZE] = [0; MODEL_SIZE],
}

fn decode_der(bytes: const u8[:], revocation_list: bool) -> u64, bool {
    let bio = knix_openssl::new_memory_view(bytes[0], bytes.len as i32);
    if bio == 0 { return 0, false; }
    defer knix_openssl::free_bio(bio);
    var cursor: u64 = 0;
    if knix_openssl::bio_control(bio, BIO_CTRL_INFO, 0, cursor) != bytes.len || cursor == 0 { return 0, false; }
    let end = cursor + (bytes.len as u64);
    let value = if revocation_list { knix_openssl::decode_crl(0, cursor, bytes.len) }
                else { knix_openssl::decode_certificate(0, cursor, bytes.len) };
    return value, value != 0 && cursor == end;
}

fn read_ca_chain(bytes: const u8[:], ask: u64&, ark: u64&) -> bool {
    let bio = knix_openssl::new_memory_view(bytes[0], bytes.len as i32);
    if bio == 0 { return false; }
    defer knix_openssl::free_bio(bio);
    ask = knix_openssl::read_pem_certificate(bio, 0, 0, 0);
    ark = knix_openssl::read_pem_certificate(bio, 0, 0, 0);
    if ask == 0 || ark == 0 { return false; }

    var tail: u8[128] = [0; 128];
    var count = knix_openssl::read_bio(bio, tail[0], tail.len as i32);
    while count > 0 {
        for byte in tail[..count] {
            if byte != 10 && byte != 13 && byte != 9 && byte != 32 { return false; }
        }
        count = knix_openssl::read_bio(bio, tail[0], tail.len as i32);
    }
    return true;
}

fn verify_chain(leaf: u64, ask: u64, ark: u64) -> bool {
    if knix_openssl::check_ca(ark) <= 0 || knix_openssl::check_ca(ask) <= 0 ||
       knix_openssl::check_ca(leaf) != 0 { return false; }
    let store = knix_openssl::new_store();
    if store == 0 { return false; }
    defer knix_openssl::free_store(store);
    let untrusted = knix_openssl::new_stack();
    if untrusted == 0 { return false; }
    defer knix_openssl::free_stack(untrusted);
    let context = knix_openssl::new_store_context();
    if context == 0 { return false; }
    defer knix_openssl::free_store_context(context);

    if knix_openssl::add_trusted_certificate(store, ark) != 1 || knix_openssl::stack_push(untrusted, ask) != 1 ||
       knix_openssl::init_store_context(context, store, leaf, untrusted) != 1 { return false; }
    knix_openssl::set_auth_level(knix_openssl::store_parameters(context), 3);
    if knix_openssl::verify_certificate(context) != 1 { return false; }
    let chain = knix_openssl::verified_chain(context);
    return knix_openssl::stack_size(chain) == 3 &&
           knix_openssl::compare_certificates(knix_openssl::stack_get(chain, 1), ask) == 0 &&
           knix_openssl::compare_certificates(knix_openssl::stack_get(chain, 2), ark) == 0;
}

fn verify_crl(crl: u64, ask: u64, ark: u64) -> bool {
    let issuer = knix_openssl::crl_issuer(crl);
    let subject = knix_openssl::subject(ark);
    let last = knix_openssl::crl_last_update(crl);
    let next = knix_openssl::crl_next_update(crl);
    if issuer == 0 || subject == 0 || knix_openssl::compare_names(issuer, subject) != 0 ||
       last == 0 || next == 0 || knix_openssl::compare_current_time(last) >= 0 ||
       knix_openssl::compare_current_time(next) <= 0 { return false; }
    for oid in ["2.5.29.27\x00", "2.5.29.28\x00"] {
        let nid = knix_openssl::object_nid(oid[0]);
        if nid == 0 || knix_openssl::find_crl_extension(crl, nid, -1) >= 0 { return false; }
    }
    for i in knix_openssl::crl_extension_count(crl) {
        let extension = knix_openssl::crl_extension(crl, i);
        if extension == 0 || knix_openssl::extension_critical(extension) != 0 { return false; }
    }
    let key = knix_openssl::public_key(ark);
    var revoked: u64 = 0;
    return key != 0 && knix_openssl::verify_crl_signature(crl, key) == 1 &&
           knix_openssl::crl_find_certificate(crl, revoked, ask) == 0 &&
           knix_openssl::crl_find_certificate(crl, revoked, ark) == 0;
}

fn verify_signature(leaf: u64, report: const u8[:]) -> bool {
    let key = knix_openssl::public_key(leaf);
    let key_type = "EC\x00";
    let group_name = "group\x00";
    var group: u8[32] = [0; 32];
    var size: u64 = 0;
    if key == 0 || knix_openssl::key_type_is(key, key_type[0]) != 1 ||
       (knix_openssl::certificate_key_usage(leaf) & DIGITAL_SIGNATURE) == 0 ||
       knix_openssl::key_string_parameter(key, group_name[0], group[0], group.len as u64, size) != 1 ||
       size >= (group.len as u64) { return false; }
    let curve = group[..(size as i64)];
    if curve != "secp384r1" && curve != "P-384" { return false; }

    let signature = knix_openssl::new_ecdsa_signature();
    if signature == 0 { return false; }
    defer knix_openssl::free_ecdsa_signature(signature);
    var r = knix_openssl::little_endian_integer(report[SIGNED_SIZE], P384_SIZE, 0);
    var s = knix_openssl::little_endian_integer(report[SIGNED_SIZE + COMPONENT_SIZE], P384_SIZE, 0);
    defer {
        knix_openssl::free_big_integer(r);
        knix_openssl::free_big_integer(s);
    }
    if r == 0 || s == 0 || knix_openssl::set_signature_components(signature, r, s) != 1 { return false; }
    r = 0;
    s = 0;

    var der: u64 = 0;
    let length = knix_openssl::encode_signature(signature, der);
    defer knix_openssl::free_buffer(der, 0, 0);
    if length <= 0 { return false; }
    let context = knix_openssl::new_digest_context();
    if context == 0 { return false; }
    defer knix_openssl::free_digest_context(context);
    return knix_openssl::init_digest_verify(context, 0, knix_openssl::sha384(), 0, key) == 1 &&
           knix_openssl::verify_digest(context, der, length as u64, report[0], SIGNED_SIZE as u64) == 1;
}

fn extension(certificate: u64, oid: const u8[:]) -> u64 {
    let object = knix_openssl::parse_oid(oid[0], 1);
    if object == 0 { return 0; }
    defer knix_openssl::free_oid(object);
    let first = knix_openssl::find_certificate_extension(certificate, object, -1);
    if first < 0 || knix_openssl::find_certificate_extension(certificate, object, first) >= 0 { return 0; }
    return knix_openssl::extension_data(knix_openssl::certificate_extension(certificate, first));
}

fn integer_extension(certificate: u64, oid: const u8[:], output: u8&) -> bool {
    let value = extension(certificate, oid);
    if value == 0 { return false; }
    let start = knix_openssl::asn1_data(value);
    let length = knix_openssl::asn1_length(value);
    if start == 0 || length <= 0 { return false; }
    var next = start;
    let integer = knix_openssl::decode_asn1_integer(0, next, length);
    if integer == 0 { return false; }
    defer knix_openssl::free_asn1_integer(integer);
    var number: u64 = 0;
    if next != start + (length as u64) || knix_openssl::asn1_integer_value(number, integer) != 1 || number > 255 {
        return false;
    }
    output = number as u8;
    return true;
}

fn copy_bytes(address: u64, out: u8[:]) -> bool {
    if address == 0 || out.len == 0 { return false; }
    let bio = knix_openssl::new_bio(knix_openssl::memory_method());
    if bio == 0 { return false; }
    defer knix_openssl::free_bio(bio);
    let length = out.len as i32;
    return knix_openssl::write_bio(bio, address, length) == length &&
           knix_openssl::read_bio(bio, out[0], length) == length;
}

fn read_chip(value: u64, out: u8[:]) -> bool {
    let start = knix_openssl::asn1_data(value);
    let length = knix_openssl::asn1_length(value);
    if start == 0 || length <= 0 { return false; }
    if length == out.len { return copy_bytes(start, out); }
    var next = start;
    let wrapped = knix_openssl::decode_octet_string(0, next, length);
    if wrapped == 0 { return false; }
    defer knix_openssl::free_octet_string(wrapped);
    return next == start + (length as u64) && knix_openssl::asn1_length(wrapped) == out.len &&
           copy_bytes(knix_openssl::asn1_data(wrapped), out);
}

fn read_model(value: u64, claims: Claims&) -> bool {
    let start = knix_openssl::asn1_data(value);
    let length = knix_openssl::asn1_length(value);
    if start == 0 || length <= 0 { return false; }
    var next = start;
    let model = knix_openssl::decode_ia5_string(0, next, length);
    if model == 0 { return false; }
    defer knix_openssl::free_ia5_string(model);
    let size = knix_openssl::asn1_length(model);
    if next != start + (length as u64) || size <= 0 || size > claims.model.len ||
       !copy_bytes(knix_openssl::asn1_data(model), claims.model[..size]) { return false; }
    claims.model_length = size;
    return true;
}

fn read_claims(certificate: u64, claims: Claims&) -> bool {
    let chip = extension(certificate, "1.3.6.1.4.1.3704.1.4\x00");
    let product = extension(certificate, "1.3.6.1.4.1.3704.1.2\x00");
    var format: u8 = 0;
    if chip == 0 || product == 0 || !integer_extension(certificate, "1.3.6.1.4.1.3704.1.1\x00", format) ||
       format != 0 || !read_chip(chip, claims.chip_id[..]) || !read_model(product, claims) { return false; }
    for i in TCB_FIELDS.len {
        if !integer_extension(certificate, TCB_FIELDS[i], claims.tcb[i]) { return false; }
    }
    return true;
}

fn verify(report: const u8[:], chain: const u8[:], leaf: const u8[:], revoked: const u8[:],
          root_pin: const u8[:], out: Claims&) -> i32 {
    if report.len != REPORT_SIZE || chain.len == 0 || chain.len > MAX_CERTIFICATE_BYTES ||
       leaf.len == 0 || leaf.len > MAX_CERTIFICATE_BYTES || revoked.len == 0 ||
       revoked.len > MAX_CRL_BYTES || root_pin.len != ROOT_PIN_BYTES { return INVALID_CERTIFICATE; }

    let vcek, exact = decode_der(leaf, false);
    defer knix_openssl::free_certificate(vcek);
    var ask: u64 = 0;
    var ark: u64 = 0;
    defer {
        knix_openssl::free_certificate(ask);
        knix_openssl::free_certificate(ark);
    }
    if !exact || !read_ca_chain(chain, ask, ark) { return INVALID_CERTIFICATE; }

    var hash: u8[64] = [0; 64];
    var size: u32 = 0;
    if knix_openssl::certificate_digest(ark, knix_openssl::sha256(), hash[0], size) != 1 || size != ROOT_PIN_BYTES ||
       knix_openssl::compare_bytes(hash[0], root_pin[0], size) != 0 { return UNTRUSTED_ROOT; }
    if !verify_chain(vcek, ask, ark) { return INVALID_CHAIN; }
    let crl, exact_crl = decode_der(revoked, true);
    defer knix_openssl::free_crl(crl);
    if !exact_crl || !verify_crl(crl, ask, ark) { return INVALID_CRL; }
    if !verify_signature(vcek, report) { return INVALID_SIGNATURE; }

    var claims = Claims {};
    if !read_claims(vcek, claims) { return INVALID_CLAIMS; }
    out = claims;
    return 0;
}
