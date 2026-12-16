#ifndef HERMIT_ENVELOPE_H
#define HERMIT_ENVELOPE_H

/* §3 wire envelope (FROZEN): "HERMIT1" + unpadded RFC 4648 base64.
 * The envelope is the only thing the MeshCore pipeline ever sees. */

#include <stddef.h>
#include <stdint.h>

/* Encode binary frame → wire string. `out` gets marker + base64, NUL-terminated.
 * Fails if the result would exceed HERMIT_WIRE_MAX chars. Returns 0 on success. */
int hermit_envelope_encode(const uint8_t *frame, size_t frame_len,
                           char *out, size_t out_cap, size_t *out_len);

/* Decode wire string → binary frame. Accepts standard base64 with or without
 * trailing '=' padding (transport preserves '=', per E0.1); rejects anything
 * else. Return: 0 ok, HERMIT_RX_DROP_MALFORMED, or HERMIT_RX_DROP_VERSION. */
int hermit_envelope_decode(const char *wire, size_t wire_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

#endif /* HERMIT_ENVELOPE_H */
