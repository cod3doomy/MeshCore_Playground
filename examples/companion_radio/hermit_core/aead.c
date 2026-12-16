#include "hermit/aead.h"
#include "hermit/hermit.h"

#include <string.h>

#include "mbedtls/gcm.h"

int hermit_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *body, size_t body_len,
                     uint8_t *out, size_t *out_len)
{
    mbedtls_gcm_context gcm;
    int rc;

    mbedtls_gcm_init(&gcm);
    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0)
        rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, body_len,
                                       nonce, 12, aad, aad_len,
                                       body, out, HERMIT_TAG_LEN, out + body_len);
    mbedtls_gcm_free(&gcm);
    if (rc != 0)
        return -1;
    *out_len = body_len + HERMIT_TAG_LEN;
    return 0;
}

int hermit_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t *out_len)
{
    mbedtls_gcm_context gcm;
    int rc;

    if (in_len < HERMIT_TAG_LEN)
        return -1;
    mbedtls_gcm_init(&gcm);
    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0)
        /* auth_decrypt does the tag comparison in constant time and zeroes
         * the plaintext buffer on mismatch — tamper gets nothing back. */
        rc = mbedtls_gcm_auth_decrypt(&gcm, in_len - HERMIT_TAG_LEN,
                                      nonce, 12, aad, aad_len,
                                      in + in_len - HERMIT_TAG_LEN, HERMIT_TAG_LEN,
                                      in, out);
    mbedtls_gcm_free(&gcm);
    if (rc != 0)
        return -1;
    *out_len = in_len - HERMIT_TAG_LEN;
    return 0;
}
