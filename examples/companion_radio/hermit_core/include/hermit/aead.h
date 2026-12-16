#ifndef HERMIT_AEAD_H
#define HERMIT_AEAD_H

/* §4.1 AEAD: AES-256-GCM via mbedtls. No hand-rolled crypto, ever.
 * AAD = the 18-byte inner header, so version/type/counter/nonce are
 * tamper-evident without spending ciphertext bytes on them (D010). */

#include <stddef.h>
#include <stdint.h>

/* seal: body → body||tag (out_cap must be body_len + 16). 0 on success. */
int hermit_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *body, size_t body_len,
                     uint8_t *out, size_t *out_len);

/* open: body||tag → body. Nonzero on tag mismatch (caller drops silently). */
int hermit_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t *out_len);

#endif /* HERMIT_AEAD_H */
