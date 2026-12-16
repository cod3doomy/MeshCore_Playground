#include "hermit/kdf.h"

#include <string.h>

/* config header: build_info.h on mbedTLS 3.x, config.h on 2.x (Arduino-ESP32) */
#if defined(__has_include)
#if __has_include("mbedtls/build_info.h")
#include "mbedtls/build_info.h"
#else
#include "mbedtls/config.h"
#endif
#else
#include "mbedtls/build_info.h"
#endif

#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"

/* Two interchangeable backends, identical outputs (the §11 vectors cover
 * either — the host suite can force the legacy path with
 * -DHERMIT_KDF_FORCE_LEGACY to prove it):
 *
 *  - PSA (default where available): host builds, ESP-IDF firmware.
 *  - Legacy mbedTLS ecp/ecdh: Arduino-ESP32 framework builds (companion_radio
 *    client), which ship mbedTLS without PSA enabled.
 *
 * Both are 100% mbedtls math over the injected CSPRNG — D004 holds. */
#if !defined(HERMIT_KDF_FORCE_LEGACY) && defined(MBEDTLS_PSA_CRYPTO_C)
#define HERMIT_KDF_BACKEND_PSA 1
#endif

#ifdef HERMIT_KDF_BACKEND_PSA
#include "psa/crypto.h"
#else
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
/* 3.x makes struct members private behind MBEDTLS_PRIVATE() (defined via the
 * headers above); on 2.x the members are directly accessible. */
#if !defined(MBEDTLS_PRIVATE)
#define MBEDTLS_PRIVATE(member) member
#endif
#endif

/* HKDF: prefer mbedtls_hkdf; when the build lacks MBEDTLS_HKDF_C (notably
 * Arduino-ESP32's mbedTLS 2.28), fall back to the RFC 5869 construction over
 * mbedtls's HMAC-SHA256 — composition of the sanctioned primitive, not a
 * hand-rolled one (D004). The §11 key_schedule vectors cover both paths;
 * force the fallback on the host with -DHERMIT_KDF_FORCE_HKDF_FALLBACK. */
#if defined(MBEDTLS_HKDF_C) && !defined(HERMIT_KDF_FORCE_HKDF_FALLBACK)
#define HERMIT_HKDF_MBEDTLS 1
#endif

#if !defined(HERMIT_HKDF_MBEDTLS)
/* RFC 5869, output fixed to one hash block (our only use is L = 32). */
static int hkdf_sha256(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len)
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    uint8_t prk[32];
    uint8_t t1_in[32 /* empty T(0) */ + 64 /* info headroom */ + 1];
    int rc;

    if (okm_len > 32 || info_len > 64)
        return -1;
    /* Extract: PRK = HMAC-Hash(salt, IKM) */
    rc = mbedtls_md_hmac(md, salt, salt_len, ikm, ikm_len, prk);
    /* Expand: OKM = T(1) = HMAC-Hash(PRK, info || 0x01)   [T(0) empty] */
    if (rc == 0) {
        memcpy(t1_in, info, info_len);
        t1_in[info_len] = 0x01;
        rc = mbedtls_md_hmac(md, prk, sizeof prk, t1_in, info_len + 1, okm);
    }
    memset(prk, 0, sizeof prk);
    memset(t1_in, 0, sizeof t1_in);
    return rc == 0 ? 0 : -1;
}
#endif

int hermit_kdf_init(void)
{
#ifdef HERMIT_KDF_BACKEND_PSA
    return psa_crypto_init() == PSA_SUCCESS ? 0 : -1;
#else
    return 0; /* legacy backend needs no global init */
#endif
}

void hermit_kdf_sender_prefix(const uint8_t x25519_pub[32], uint8_t out[4])
{
    uint8_t digest[32];
    mbedtls_sha256(x25519_pub, 32, digest, 0 /* SHA-256, not -224 */);
    memcpy(out, digest, 4);
}

#ifdef HERMIT_KDF_BACKEND_PSA

int hermit_kdf_x25519_keypair(hermit_rand_fn rand_fn, void *rand_ctx,
                              uint8_t priv_out[32], uint8_t pub_out[32])
{
    /* Generate the raw 32-byte scalar through the injected CSPRNG, then let
     * PSA import/clamp it and produce the public half — key material comes
     * from the platform RNG, math from mbedtls, nothing in between. */
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id;
    size_t pub_len;
    psa_status_t st;

    (void)hermit_kdf_init(); /* idempotent: safe to call per operation */
    if (rand_fn(rand_ctx, priv_out, 32) != 0)
        return -1;

    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attr, 255);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    st = psa_import_key(&attr, priv_out, 32, &key_id);
    if (st == PSA_SUCCESS)
        st = psa_export_public_key(key_id, pub_out, 32, &pub_len);
    psa_destroy_key(key_id);
    psa_reset_key_attributes(&attr);
    return (st == PSA_SUCCESS && pub_len == 32) ? 0 : -1;
}

int hermit_kdf_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32],
                             uint8_t out[32])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id;
    size_t out_len;
    psa_status_t st;

    (void)hermit_kdf_init(); /* idempotent */
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attr, 255);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    st = psa_import_key(&attr, priv, 32, &key_id);
    if (st == PSA_SUCCESS)
        st = psa_raw_key_agreement(PSA_ALG_ECDH, key_id, peer_pub, 32,
                                   out, 32, &out_len);
    psa_destroy_key(key_id);
    psa_reset_key_attributes(&attr);
    return (st == PSA_SUCCESS && out_len == 32) ? 0 : -1;
}

#else /* HERMIT_KDF_BACKEND_LEGACY */

/* PSA accepts a raw 32-byte scalar and clamps internally (RFC 7748 §5);
 * mbedTLS's ecp_mul instead REQUIRES an already-clamped scalar
 * (mbedtls_ecp_check_privkey rejects raw). So the legacy backend clamps a
 * scratch copy itself — keeping the API contract identical to PSA: raw
 * 32-byte scalars in, RFC 7748 results out. */
static void clamp25519(uint8_t k[32])
{
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

/* ecp_mul for Montgomery REQUIRES an f_rng for its projective-coordinate
 * blinding (NULL = BAD_INPUT_DATA; a zero stream would zero the ladder).
 * The blinding factor is mathematically neutral — it must not and does not
 * change the result — so a constant nonzero stream keeps host output
 * deterministic without consuming the injected RNG's byte stream (vector
 * determinism). Hardening note: on-device, swap this for a real CSPRNG to
 * gain the side-channel countermeasure (client-fork TODO). */
static int blinding_rng(void *ctx, unsigned char *out, size_t n)
{
    size_t i;
    (void)ctx;
    for (i = 0; i < n; i++)
        out[i] = (unsigned char)(0xA5u ^ (unsigned char)(i * 73u + 19u));
    return 0;
}

/* Common core: out_x = X25519(scalar_raw, point_x) = clamp(scalar) * point.
 * Returns 0 on success, -1 on error (including low-order peer points). */
static int x25519_mul(const uint8_t scalar_raw[32], const uint8_t point_x[32],
                      uint8_t out_x[32])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point P, R;
    uint8_t k[32];
    int rc;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&P);
    mbedtls_ecp_point_init(&R);

    memcpy(k, scalar_raw, 32);
    clamp25519(k);

    rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (rc == 0)
        rc = mbedtls_mpi_read_binary_le(&d, k, 32);
    if (rc == 0)
        rc = mbedtls_mpi_read_binary_le(&P.MBEDTLS_PRIVATE(X), point_x, 32);
    if (rc == 0)
        rc = mbedtls_mpi_lset(&P.MBEDTLS_PRIVATE(Z), 1);
    if (rc == 0)
        rc = mbedtls_ecp_mul(&grp, &R, &d, &P, blinding_rng, NULL);
    /* RFC 7748 §6.1: all-zero output = low-order peer point — reject, same
     * contributory behaviour the PSA backend enforces. */
    if (rc == 0 && mbedtls_ecp_is_zero(&R))
        rc = MBEDTLS_ERR_ECP_INVALID_KEY;
    if (rc == 0)
        rc = mbedtls_mpi_write_binary_le(&R.MBEDTLS_PRIVATE(X), out_x, 32);

    mbedtls_ecp_point_free(&R);
    mbedtls_ecp_point_free(&P);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc == 0 ? 0 : -1;
}

int hermit_kdf_x25519_keypair(hermit_rand_fn rand_fn, void *rand_ctx,
                              uint8_t priv_out[32], uint8_t pub_out[32])
{
    /* priv = raw injected-CSPRNG bytes (identical to the PSA path's contract);
     * pub = X25519(priv, basepoint). */
    static const uint8_t basepoint[32] = { 9 };
    if (rand_fn(rand_ctx, priv_out, 32) != 0)
        return -1;
    return x25519_mul(priv_out, basepoint, pub_out);
}

int hermit_kdf_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32],
                             uint8_t out[32])
{
    return x25519_mul(priv, peer_pub, out);
}

#endif /* backend */

int hermit_kdf_session_key(const uint8_t shared[32],
                           const uint8_t sender_prefix[4],
                           const uint8_t session_nonce[12],
                           uint8_t out[32])
{
    /* §6.3: salt = sender_prefix ‖ session_nonce, info fixed for v0.1. */
    uint8_t salt[16];
    memcpy(salt, sender_prefix, 4);
    memcpy(salt + 4, session_nonce, 12);
#if defined(HERMIT_HKDF_MBEDTLS)
    int rc = mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                          salt, sizeof salt,
                          shared, 32,
                          (const uint8_t *)"hermit-session-v1", 17,
                          out, 32);
    return rc == 0 ? 0 : -1;
#else
    return hkdf_sha256(salt, sizeof salt, shared, 32,
                       (const uint8_t *)"hermit-session-v1", 17, out, 32);
#endif
}
