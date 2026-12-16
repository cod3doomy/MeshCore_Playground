#include "hermit/fragment.h"
#include "hermit/frame.h"

#include <string.h>

int hermit_fragment_count(size_t content_len)
{
    size_t rest;
    if (content_len <= HERMIT_BODY_BUCKET)
        return 1; /* fits one frame, no splitting needed */
    if (content_len > HERMIT_MAX_LOGICAL)
        return -1; /* 15 frames is the registry ceiling (§12) */
    if (content_len <= HERMIT_FRAG_HDR_CHUNK)
        return 2;
    rest = content_len - HERMIT_FRAG_HDR_CHUNK;
    return 1 + (int)((rest + HERMIT_FRAG_CONT_CHUNK - 1) / HERMIT_FRAG_CONT_CHUNK);
}

int hermit_fragment_pack(const uint8_t *content, size_t content_len,
                         uint16_t msg_id, uint8_t idx, uint8_t total,
                         uint8_t *type_out, uint8_t body_out[HERMIT_BODY_BUCKET])
{
    size_t offset, chunk;

    if (total < 2 || total > HERMIT_FRAG_MAX_FRAMES || idx >= total)
        return -1;
    if (idx == 0)
    {
        offset = 0;
        chunk = content_len < HERMIT_FRAG_HDR_CHUNK ? content_len : HERMIT_FRAG_HDR_CHUNK;
        body_out[0] = total;
        body_out[1] = 0;
        hermit_put_u16le(body_out + 2, msg_id);
        if (chunk > 0)
            memcpy(body_out + 4, content, chunk);
        memset(body_out + 4 + chunk, 0, HERMIT_BODY_BUCKET - 4 - chunk);
        *type_out = HERMIT_TYPE_FRAG_HDR;
    }
    else
    {
        offset = HERMIT_FRAG_HDR_CHUNK + (size_t)(idx - 1) * HERMIT_FRAG_CONT_CHUNK;
        if (offset >= content_len)
            return -1;
        chunk = content_len - offset;
        if (chunk > HERMIT_FRAG_CONT_CHUNK)
            chunk = HERMIT_FRAG_CONT_CHUNK;
        body_out[0] = idx;
        hermit_put_u16le(body_out + 1, msg_id);
        memcpy(body_out + 3, content + offset, chunk);
        memset(body_out + 3 + chunk, 0, HERMIT_BODY_BUCKET - 3 - chunk);
        *type_out = HERMIT_TYPE_FRAG_CONT;
    }
    return 0;
}

static void reassembly_reset(hermit_session *s)
{
    s->rx_frag_active = 0;
    s->rx_frag_got = 0;
}

int hermit_fragment_feed(hermit_session *s, uint8_t type,
                         const uint8_t body[HERMIT_BODY_BUCKET],
                         uint32_t now_ms,
                         uint8_t *content_out, size_t *content_len)
{
    /* §12: stale partials are discarded — a missing fragment must not wedge
     * the one reassembly slot against the next logical message. */
    if (s->rx_frag_active && (uint32_t)(now_ms - s->rx_frag_started_ms) > HERMIT_FRAG_TIMEOUT_MS)
        reassembly_reset(s);

    if (type == HERMIT_TYPE_FRAG_HDR)
    {
        uint8_t total = body[0];
        uint16_t msg_id = hermit_get_u16le(body + 2);
        if (body[1] != 0 || total < 2 || total > HERMIT_FRAG_MAX_FRAMES)
            return -1;
        /* A new 0x10 with a different msg_id supersedes any partial (§12). */
        s->rx_frag_active = 1;
        s->rx_frag_msg_id = msg_id;
        s->rx_frag_total = total;
        s->rx_frag_got = 1;
        s->rx_frag_started_ms = now_ms;
        memcpy(s->rx_frag_buf, body + 4, HERMIT_FRAG_HDR_CHUNK);
        return 0;
    }

    /* type 0x11 continuation */
    {
        uint8_t idx = body[0];
        uint16_t msg_id = hermit_get_u16le(body + 1);
        size_t offset;
        uint16_t want_mask;

        if (!s->rx_frag_active || msg_id != s->rx_frag_msg_id)
            return -1; /* continuation for a message we never started */
        if (idx == 0 || idx >= s->rx_frag_total)
            return -1; /* §12: unknown indices MUST be rejected */
        want_mask = (uint16_t)(1u << idx);
        if (s->rx_frag_got & want_mask)
            return -1; /* duplicate fragment */
        offset = HERMIT_FRAG_HDR_CHUNK + (size_t)(idx - 1) * HERMIT_FRAG_CONT_CHUNK;
        memcpy(s->rx_frag_buf + offset, body + 3, HERMIT_FRAG_CONT_CHUNK);
        s->rx_frag_got |= want_mask;

        if (s->rx_frag_got != (uint16_t)((1u << s->rx_frag_total) - 1u))
            return 0; /* still waiting on fragments */

        /* §12: total_frames MUST match the count received — guaranteed by
         * the mask check above. Hand the caller the raw assembled bytes;
         * interpreting the u16 length prefix is the layer above (the same
         * code path that decodes a normal type-0x00 body). */
        *content_len = HERMIT_FRAG_HDR_CHUNK +
                       (size_t)(s->rx_frag_total - 1) * HERMIT_FRAG_CONT_CHUNK;
        memcpy(content_out, s->rx_frag_buf, *content_len);
        reassembly_reset(s);
        return 1;
    }
}
