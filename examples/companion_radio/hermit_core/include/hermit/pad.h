#ifndef HERMIT_PAD_H
#define HERMIT_PAD_H

/* §8 padding: v0.1 single 80-byte bucket. Type-0x00 bodies are
 * u16 LE length ‖ UTF-8 text ‖ zero-pad to 80 (length-prefix scheme,
 * resolved D007 — sentinel trimming rejected). All other frame bodies
 * are zero-padded to 80 as well, so every frame on the wire is the same
 * 114 binary bytes: length is metadata, and §8 says hide it. */

#include <stddef.h>
#include <stdint.h>

#include "hermit/hermit.h"

#define HERMIT_MAX_TEXT_SINGLE (HERMIT_BODY_BUCKET - 2) /* 78 chars of UTF-8 */

/* Pack a type-0x00 body. Returns 0 ok, <0 if text exceeds one bucket. */
int hermit_pad_msg(const uint8_t *text, size_t text_len,
                   uint8_t out[HERMIT_BODY_BUCKET]);

/* Reverse of hermit_pad_msg. Returns 0 ok, <0 on malformed length prefix. */
int hermit_unpad_msg(const uint8_t body[HERMIT_BODY_BUCKET],
                     uint8_t *out, size_t out_cap, size_t *out_len);

/* Zero-pad any other body (ack, rekey, fragment) to the bucket. */
void hermit_pad_bucket(const uint8_t *in, size_t in_len,
                       uint8_t out[HERMIT_BODY_BUCKET]);

#endif /* HERMIT_PAD_H */
