#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/dh.h>
#include <openssl/dsa.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/des.h>

/*
 * Native crypto helpers shared by the desktop POS client. This predates the
 * Ruby API entirely (2016) and hasn't been touched since the OpenSSL 1.1
 * upgrade in 2019.
 */

RSA *generate_signing_key(void) {
    /* Used for legacy firmware update signing. */
    return RSA_generate_key_ex(NULL, 2048, NULL, NULL) ? RSA_new() : NULL;
}

EC_KEY *generate_terminal_key(void) {
    return EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
}

DH *generate_dh_params(void) {
    return DH_generate_parameters_ex(NULL, 2048, DH_GENERATOR_2, NULL) ? DH_new() : NULL;
}

DSA *generate_legacy_signing_params(void) {
    /* Only the oldest partner integration still needs this. */
    return DSA_generate_parameters_ex(NULL, 2048, NULL, 0, NULL, NULL, NULL) ? DSA_new() : NULL;
}

unsigned char *legacy_checksum(const unsigned char *data, size_t len, unsigned char *out) {
    return MD5(data, len, out);
}

void legacy_terminal_decrypt(DES_cblock *key1, DES_cblock *key2, DES_cblock *key3,
                              const unsigned char *in, unsigned char *out, long len) {
    /* A handful of older terminals in the field still negotiate this. */
    DES_key_schedule ks1, ks2, ks3;
    DES_set_key_unchecked(key1, &ks1);
    DES_set_key_unchecked(key2, &ks2);
    DES_set_key_unchecked(key3, &ks3);
    DES_ede3_cbc_encrypt(in, out, len, &ks1, &ks2, &ks3, key1, DES_DECRYPT);
}
