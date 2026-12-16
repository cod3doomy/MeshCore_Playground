#ifndef HERMIT_KDF_H
#define HERMIT_KDF_H

/* §6 keys and derivation: X25519 (static + rekey ephemerals), HKDF-SHA256
 * session schedule, sender prefixes. All asymmetric work goes through
 * mbedtls PSA; nothing hand-rolled. */

#include <stddef.h>
#include <stdint.h>

#include "hermit/platform.h"

/* One-time init of the PSA crypto subsystem. Idempotent. */
int hermit_kdf_init(void);

/* §4.1: sender prefix = first 4 bytes of SHA-256(device identity pubkey). */
void hermit_kdf_sender_prefix(const uint8_t x25519_pub[32], uint8_t out[4]);

/* Generate an X25519 keypair (ephemeral for §6.3 rekey; static at pairing). */
int hermit_kdf_x25519_keypair(hermit_rand_fn rand_fn, void *rand_ctx,
                              uint8_t priv_out[32], uint8_t pub_out[32]);

/* shared = X25519(priv, peer_pub), 32 bytes out (§6.3 first two lines). */
int hermit_kdf_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32],
                             uint8_t out[32]);

/* okm = HKDF-SHA256(ikm=shared, salt=sender_prefix‖session_nonce,
 *                   info="hermit-session-v1", L=32)  — §6.3 verbatim. */
int hermit_kdf_session_key(const uint8_t shared[32],
                           const uint8_t sender_prefix[4],
                           const uint8_t session_nonce[12],
                           uint8_t out[32]);

#endif /* HERMIT_KDF_H */
