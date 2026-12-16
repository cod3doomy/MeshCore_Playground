#ifndef HERMIT_FRAGMENT_H
#define HERMIT_FRAGMENT_H

/* §12 multi-frame splitting (normative in v0.1): a logical message longer
 * than one 80-byte body travels as type-0x10 (first) + 0x11 (continuation)
 * frames. Chunks are zero-padded to the bucket like everything else (§8);
 * the u16 length prefix inside the assembled content disambiguates. */

#include <stddef.h>
#include <stdint.h>

#include "hermit/hermit.h"

#define HERMIT_FRAG_HDR_CHUNK (HERMIT_BODY_BUCKET - 4)  /* 76: u8 total ‖ u8 idx ‖ u16 msg_id */
#define HERMIT_FRAG_CONT_CHUNK (HERMIT_BODY_BUCKET - 3) /* 77: u8 idx ‖ u16 msg_id */
#define HERMIT_FRAG_MAX_FRAMES 15
#define HERMIT_MAX_LOGICAL (HERMIT_FRAG_HDR_CHUNK + (HERMIT_FRAG_MAX_FRAMES - 1) * HERMIT_FRAG_CONT_CHUNK) /* 1154 */
#define HERMIT_FRAG_TIMEOUT_MS (5u * 60u * 1000u) /* §12: discard after 5 min */

/* Frames needed for `content_len` bytes of length-prefixed content:
 * 1 if it fits one bucket, 2–15 to fragment, <0 if too big entirely. */
int hermit_fragment_count(size_t content_len);

/* Pack fragment `idx` (0 = 0x10 header, 1.. = 0x11 continue) of the
 * length-prefixed content into `body_out`, setting *type_out. */
int hermit_fragment_pack(const uint8_t *content, size_t content_len,
                         uint16_t msg_id, uint8_t idx, uint8_t total,
                         uint8_t *type_out, uint8_t body_out[HERMIT_BODY_BUCKET]);

/* Feed one received fragment body (bucket-sized, type 0x10/0x11).
 * Returns 1 = reassembly complete (`content_out` = length-prefixed content,
 * *content_len its size), 0 = more fragments needed, <0 = drop (stale,
 * mismatched, duplicate, or superseded per §12 rules). */
int hermit_fragment_feed(hermit_session *s, uint8_t type,
                         const uint8_t body[HERMIT_BODY_BUCKET],
                         uint32_t now_ms,
                         uint8_t *content_out, size_t *content_len);

#endif /* HERMIT_FRAGMENT_H */
