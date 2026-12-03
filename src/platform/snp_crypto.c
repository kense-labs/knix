#include "slices.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

enum { REPORT_SIZE = 0x4a0, SIGNED_SIZE = 0x2a0, P384_SIZE = 48, COMPONENT_SIZE = 72 };
enum { INVALID_CERTIFICATE = 1, UNTRUSTED_ROOT, INVALID_CHAIN, INVALID_CRL, INVALID_SIGNATURE, INVALID_CLAIMS };

struct certificate_claims {
    uint8_t chip_id[64];
    uint8_t tcb[8];
    uint8_t model_length;
    uint8_t model[32];
};

_Static_assert(sizeof(struct certificate_claims) == 105, "certificate claims layout");

static bool read_ca_chain(struct knix_bytes pem, X509 **ask, X509 **ark) {
    BIO *bio = BIO_new_mem_buf(pem.data, (int)pem.len);
    if (!bio) return false;
    *ask = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    *ark = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    bool valid = *ask && *ark;
    char tail[128];
    int count;
    while (valid && (count = BIO_read(bio, tail, sizeof(tail))) > 0) {
        for (int i = 0; i < count; ++i) {
            char c = tail[i];
            if (c != '\n' && c != '\r' && c != '\t' && c != ' ') valid = false;
        }
    }
    BIO_free(bio);
    return valid;
}

static bool verify_chain(X509 *leaf, X509 *ask, X509 *ark) {
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *context = X509_STORE_CTX_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    bool valid = false;
    if (store && context && untrusted && X509_check_ca(ark) > 0 && X509_check_ca(ask) > 0 &&
        X509_check_ca(leaf) == 0 && X509_STORE_add_cert(store, ark) && sk_X509_push(untrusted, ask) &&
        X509_STORE_CTX_init(context, store, leaf, untrusted)) {
        X509_VERIFY_PARAM_set_auth_level(X509_STORE_CTX_get0_param(context), 3);
        if (X509_verify_cert(context) == 1) {
            const STACK_OF(X509) *verified = X509_STORE_CTX_get0_chain(context);
            valid = sk_X509_num(verified) == 3 && X509_cmp(sk_X509_value(verified, 1), ask) == 0 &&
                    X509_cmp(sk_X509_value(verified, 2), ark) == 0;
        }
    }
    X509_STORE_CTX_free(context);
    sk_X509_free(untrusted);
    X509_STORE_free(store);
    return valid;
}

static bool verify_crl(X509_CRL *crl, X509 *ask, X509 *ark) {
    const ASN1_TIME *last = X509_CRL_get0_lastUpdate(crl);
    const ASN1_TIME *next = X509_CRL_get0_nextUpdate(crl);
    if (X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(ark)) != 0 ||
        !last || !next || X509_cmp_current_time(last) >= 0 || X509_cmp_current_time(next) <= 0 ||
        X509_CRL_get_ext_by_NID(crl, NID_delta_crl, -1) >= 0 ||
        X509_CRL_get_ext_by_NID(crl, NID_issuing_distribution_point, -1) >= 0) return false;
    for (int i = 0; i < X509_CRL_get_ext_count(crl); ++i) {
        if (X509_EXTENSION_get_critical(X509_CRL_get_ext(crl, i))) return false;
    }
    EVP_PKEY *key = X509_get0_pubkey(ark);
    X509_REVOKED *revoked = NULL;
    return key && X509_CRL_verify(crl, key) == 1 &&
           X509_CRL_get0_by_cert(crl, &revoked, ask) == 0 && X509_CRL_get0_by_cert(crl, &revoked, ark) == 0;
}

static bool verify_signature(X509 *leaf, const uint8_t *report) {
    EVP_PKEY *key = X509_get0_pubkey(leaf);
    char group[32];
    if (!key || !EVP_PKEY_is_a(key, "EC") || (X509_get_key_usage(leaf) & KU_DIGITAL_SIGNATURE) == 0 ||
        !EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), NULL) ||
        (strcmp(group, "secp384r1") != 0 && strcmp(group, "P-384") != 0)) return false;

    ECDSA_SIG *signature = ECDSA_SIG_new();
    BIGNUM *r = BN_lebin2bn(report + SIGNED_SIZE, P384_SIZE, NULL);
    BIGNUM *s = BN_lebin2bn(report + SIGNED_SIZE + COMPONENT_SIZE, P384_SIZE, NULL);
    if (!signature || !r || !s || !ECDSA_SIG_set0(signature, r, s)) {
        ECDSA_SIG_free(signature);
        BN_free(r);
        BN_free(s);
        return false;
    }
    unsigned char *der = NULL;
    int length = i2d_ECDSA_SIG(signature, &der);
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    const bool valid = context && length > 0 && EVP_DigestVerifyInit(context, NULL, EVP_sha384(), NULL, key) == 1 &&
                       EVP_DigestVerify(context, der, (size_t)length, report, SIGNED_SIZE) == 1;
    EVP_MD_CTX_free(context);
    OPENSSL_free(der);
    ECDSA_SIG_free(signature);
    return valid;
}

static const ASN1_OCTET_STRING *extension(X509 *certificate, const char *oid) {
    ASN1_OBJECT *object = OBJ_txt2obj(oid, 1);
    if (!object) return NULL;
    const int first = X509_get_ext_by_OBJ(certificate, object, -1);
    const bool unique = first >= 0 && X509_get_ext_by_OBJ(certificate, object, first) < 0;
    ASN1_OBJECT_free(object);
    return unique ? X509_EXTENSION_get_data(X509_get_ext(certificate, first)) : NULL;
}

static bool integer_extension(X509 *certificate, const char *oid, uint8_t *out) {
    const ASN1_OCTET_STRING *value = extension(certificate, oid);
    if (!value) return false;
    const unsigned char *start = ASN1_STRING_get0_data(value);
    const unsigned char *next = start;
    const int length = ASN1_STRING_length(value);
    ASN1_INTEGER *integer = d2i_ASN1_INTEGER(NULL, &next, length);
    uint64_t number;
    const bool valid = integer && next == start + length && ASN1_INTEGER_get_uint64(&number, integer) &&
                       number <= UINT8_MAX;
    if (valid) *out = (uint8_t)number;
    ASN1_INTEGER_free(integer);
    return valid;
}

static bool read_certificate_claims(X509 *certificate, struct certificate_claims *out) {
    const ASN1_OCTET_STRING *chip = extension(certificate, "1.3.6.1.4.1.3704.1.4");
    const ASN1_OCTET_STRING *product = extension(certificate, "1.3.6.1.4.1.3704.1.2");
    uint8_t format;
    if (!chip || !product || !integer_extension(certificate, "1.3.6.1.4.1.3704.1.1", &format) || format != 0) {
        return false;
    }
    const unsigned char *chip_bytes = ASN1_STRING_get0_data(chip);
    const int chip_length = ASN1_STRING_length(chip);
    if (chip_length == sizeof(out->chip_id)) {
        memcpy(out->chip_id, chip_bytes, sizeof(out->chip_id));
    } else {
        const unsigned char *next = chip_bytes;
        ASN1_OCTET_STRING *wrapped = d2i_ASN1_OCTET_STRING(NULL, &next, chip_length);
        const bool valid = wrapped && next == chip_bytes + chip_length &&
                           ASN1_STRING_length(wrapped) == sizeof(out->chip_id);
        if (valid) memcpy(out->chip_id, ASN1_STRING_get0_data(wrapped), sizeof(out->chip_id));
        ASN1_OCTET_STRING_free(wrapped);
        if (!valid) return false;
    }
    const unsigned char *model_bytes = ASN1_STRING_get0_data(product);
    const unsigned char *next = model_bytes;
    const int length = ASN1_STRING_length(product);
    ASN1_IA5STRING *model = d2i_ASN1_IA5STRING(NULL, &next, length);
    const int model_length = model ? ASN1_STRING_length(model) : 0;
    const bool valid_model = model_length > 0 && (size_t)model_length <= sizeof(out->model) &&
                             next == model_bytes + length;
    if (valid_model) {
        out->model_length = (uint8_t)model_length;
        memcpy(out->model, ASN1_STRING_get0_data(model), (size_t)model_length);
    }
    ASN1_IA5STRING_free(model);
    if (!valid_model) return false;
    static const char *const tcb_fields[] = {
        "1.3.6.1.4.1.3704.1.3.1", "1.3.6.1.4.1.3704.1.3.2", "1.3.6.1.4.1.3704.1.3.4", "1.3.6.1.4.1.3704.1.3.5",
        "1.3.6.1.4.1.3704.1.3.6", "1.3.6.1.4.1.3704.1.3.7", "1.3.6.1.4.1.3704.1.3.3", "1.3.6.1.4.1.3704.1.3.8",
    };
    for (size_t i = 0; i < sizeof(tcb_fields) / sizeof(tcb_fields[0]); ++i) {
        if (!integer_extension(certificate, tcb_fields[i], &out->tcb[i])) return false;
    }
    return true;
}

int32_t knix_snp_verify_crypto(struct knix_bytes report, struct knix_bytes chain, struct knix_bytes leaf,
                               struct knix_bytes revoked, struct knix_bytes root_pin, struct knix_bytes out) {
    if (!report.data || !chain.data || !leaf.data || !revoked.data || !root_pin.data || !out.data ||
        report.len != REPORT_SIZE || chain.len <= 0 || chain.len > 32768 || leaf.len <= 0 || leaf.len > 32768 ||
        revoked.len <= 0 || revoked.len > 1024 * 1024 || root_pin.len != 32 ||
        out.len != sizeof(struct certificate_claims)) return INVALID_CERTIFICATE;

    X509 *ask = NULL;
    X509 *ark = NULL;
    const unsigned char *leaf_end = leaf.data;
    const unsigned char *crl_end = revoked.data;
    X509 *vcek = d2i_X509(NULL, &leaf_end, leaf.len);
    X509_CRL *crl = d2i_X509_CRL(NULL, &crl_end, revoked.len);
    uint8_t hash[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    struct certificate_claims claims = {0};
    int status = INVALID_CERTIFICATE;
    if (vcek && leaf_end == leaf.data + leaf.len && read_ca_chain(chain, &ask, &ark)) {
        if (!X509_digest(ark, EVP_sha256(), hash, &size) || size != 32 ||
            CRYPTO_memcmp(hash, root_pin.data, size) != 0) status = UNTRUSTED_ROOT;
        else if (!verify_chain(vcek, ask, ark)) status = INVALID_CHAIN;
        else if (!crl || crl_end != revoked.data + revoked.len || !verify_crl(crl, ask, ark)) status = INVALID_CRL;
        else if (!verify_signature(vcek, report.data)) status = INVALID_SIGNATURE;
        else if (!read_certificate_claims(vcek, &claims)) status = INVALID_CLAIMS;
        else {
            memcpy(out.data, &claims, sizeof(claims));
            status = 0;
        }
    }
    X509_CRL_free(crl);
    X509_free(vcek);
    X509_free(ask);
    X509_free(ark);
    return status;
}
