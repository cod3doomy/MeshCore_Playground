#include "hermit/hermit.h"
#include "hermit/aead.h"
#include "hermit/envelope.h"
#include "hermit/fragment.h"
#include "hermit/frame.h"
#include "hermit/kdf.h"
#include "hermit/pad.h"
#include "hermit/replay.h"

#include <string.h>

int hermit_session_init(hermit_session *s,
                        const uint8_t own_static_priv[32],
                        const uint8_t own_static_pub[32],
                        const uint8_t peer_static_pub[32],
                        const uint8_t session_nonce[12])
{
    uint8_t shared[32];

    if (hermit_kdf_init() != 0)
        return -1;
    if (hermit_kdf_x25519_shared(own_static_priv, peer_static_pub, shared) != 0)
        return -1;
    hermit_kdf_sender_prefix(own_static_pub, s->sender_prefix);
    hermit_kdf_sender_prefix(peer_static_pub, s->peer_prefix);
    memcpy(s->session_nonce, session_nonce, 12);
    /* §6.2: sessions are per direction; the salt carries the SENDER's
     * prefix, so my transmit key and my receive key differ (§6.3). */
    if (hermit_kdf_session_key(shared, s->sender_prefix, s->session_nonce, s->tx_key) != 0)
        return -1;
    if (hermit_kdf_session_key(shared, s->peer_prefix, s->session_nonce, s->rx_key) != 0)
        return -1;

    memset(shared, 0, sizeof shared); /* key material doesn't linger on the stack */
    s->tx_counter = 0;
    s->rx_highest = 0;
    s->rx_window = 0;
    s->tx_messages = 0;
    s->rx_frag_active = 0;
    s->rx_frag_got = 0;
    return 0;
}

int hermit_session_needs_rekey(const hermit_session *s)
{
    return s->tx_messages >= (1u << 16); /* §6.3: 2^16 messages per key */
}

/* Seal one padded body into one wire envelope. */
static int seal_one(hermit_session *s, uint8_t type,
                    const uint8_t body[HERMIT_BODY_BUCKET],
                    hermit_rand_fn rand_fn, void *rand_ctx,
                    char *wire_out)
{
    hermit_frame_header h;
    uint8_t binary[HERMIT_BINARY_MAX];
    uint8_t *sealed = binary + HERMIT_HEADER_LEN;
    size_t sealed_len, wire_len;

    h.version = HERMIT_VERSION_BYTE;
    h.type = type;
    h.counter = s->tx_counter++;
    memcpy(h.nonce, s->sender_prefix, 4); /* §4: prefix ‖ 8-byte random */
    if (rand_fn(rand_ctx, h.nonce + 4, 8) != 0)
        return -1;

    hermit_frame_pack_header(&h, binary);
    /* AAD = the 18-byte header: version/type/counter/nonce become
     * tamper-evident for free (open item in §4, resolved D010). */
    if (hermit_aead_seal(s->tx_key, h.nonce, binary, HERMIT_HEADER_LEN,
                         body, HERMIT_BODY_BUCKET,
                         sealed, &sealed_len) != 0)
        return -1;
    if (hermit_envelope_encode(binary, HERMIT_HEADER_LEN + sealed_len,
                               wire_out, HERMIT_WIRE_MAX + 1, &wire_len) != 0)
        return -1;
    s->tx_messages++;
    return 0;
}

int hermit_session_encode(hermit_session *s,
                          const uint8_t *text, size_t text_len,
                          hermit_rand_fn rand_fn, void *rand_ctx,
                          char *wires, size_t n_max)
{
    size_t stride = HERMIT_WIRE_MAX + 1;

    if (text_len <= HERMIT_MAX_TEXT_SINGLE)
    {
        uint8_t body[HERMIT_BODY_BUCKET];
        if (n_max < 1)
            return -1;
        if (hermit_pad_msg(text, text_len, body) != 0)
            return -1;
        if (seal_one(s, HERMIT_TYPE_MSG, body, rand_fn, rand_ctx, wires) != 0)
            return -1;
        return 1;
    }

    /* Longer than one bucket: §12 multi-frame. The split unit is the
     * length-prefixed content (u16 ‖ text), reassembled and decoded by the
     * receiver as a normal type-0x00 body. */
    {
        uint8_t content[HERMIT_MAX_LOGICAL];
        size_t content_len = 2 + text_len;
        int n, i;
        uint16_t msg_id;

        if (content_len > HERMIT_MAX_LOGICAL)
            return -1;
        n = hermit_fragment_count(content_len);
        if (n < 0 || (size_t)n > n_max)
            return -1;
        hermit_put_u16le(content, (uint16_t)text_len);
        memcpy(content + 2, text, text_len);
        /* msg_id: sender-assigned, unique within the session; the low 16 bits
         * of the message count are exactly that (wraps per §12). */
        msg_id = (uint16_t)(s->tx_messages & 0xFFFF);
        for (i = 0; i < n; i++)
        {
            uint8_t type;
            uint8_t body[HERMIT_BODY_BUCKET];
            if (hermit_fragment_pack(content, content_len, msg_id,
                                     (uint8_t)i, (uint8_t)n,
                                     &type, body) != 0)
                return -1;
            if (seal_one(s, type, body, rand_fn, rand_ctx,
                         wires + (size_t)i * stride) != 0)
                return -1;
        }
        return n;
    }
}

hermit_rx_result hermit_session_decode(hermit_session *s,
                                       const char *wire, size_t wire_len,
                                       uint32_t now_ms,
                                       uint8_t *text_out, size_t text_cap,
                                       size_t *text_len)
{
    uint8_t binary[HERMIT_BINARY_MAX];
    size_t binary_len = 0, body_len = 0;
    uint8_t body[HERMIT_BINARY_MAX - HERMIT_HEADER_LEN - HERMIT_TAG_LEN];
    hermit_frame_header h;
    hermit_replay_window w;
    int rc;

    rc = hermit_envelope_decode(wire, wire_len, binary, sizeof binary, &binary_len);
    if (rc != 0)
        return (hermit_rx_result)rc;
    if (binary_len < HERMIT_HEADER_LEN + HERMIT_TAG_LEN + 1)
        return HERMIT_RX_DROP_MALFORMED;

    rc = hermit_frame_parse_header(binary, &h);
    if (rc != 0)
        return (hermit_rx_result)rc;

    if (hermit_aead_open(s->rx_key, h.nonce, binary, HERMIT_HEADER_LEN,
                         binary + HERMIT_HEADER_LEN, binary_len - HERMIT_HEADER_LEN,
                         body, &body_len) != 0)
        return HERMIT_RX_DROP_AUTH; /* tamper or wrong key: silent drop (§10) */

    /* Anti-replay comes after authentication: an attacker must not be able to
     * burn window slots with forged counters (§7.2's "authentic AND unseen"). */
    w.highest = s->rx_highest;
    w.bitmap = s->rx_window;
    w.initialized = s->rx_window != 0;
    if (!hermit_replay_check(&w, h.counter))
        return HERMIT_RX_DROP_REPLAY;
    s->rx_highest = w.highest;
    s->rx_window = w.bitmap;

    switch (h.type)
    {
    case HERMIT_TYPE_MSG:
        if (body_len != HERMIT_BODY_BUCKET)
            return HERMIT_RX_DROP_MALFORMED; /* §8: v0.1 bodies are always 80 */
        if (hermit_unpad_msg(body, text_out, text_cap, text_len) != 0)
            return HERMIT_RX_DROP_MALFORMED;
        return HERMIT_RX_MESSAGE;

    case HERMIT_TYPE_FRAG_HDR:
    case HERMIT_TYPE_FRAG_CONT:
    {
        uint8_t content[HERMIT_MAX_LOGICAL];
        size_t content_len = 0;
        uint16_t len;
        rc = hermit_fragment_feed(s, h.type, body, now_ms, content, &content_len);
        if (rc < 0)
            return HERMIT_RX_DROP_MALFORMED;
        if (rc == 0)
            return HERMIT_RX_CONSUMED;
        len = hermit_get_u16le(content);
        if ((size_t)len + 2 > content_len || len > text_cap)
            return HERMIT_RX_DROP_MALFORMED;
        memcpy(text_out, content + 2, len);
        *text_len = len;
        return HERMIT_RX_MESSAGE;
    }

    case HERMIT_TYPE_ACK:
    case HERMIT_TYPE_REKEY_INIT:
    case HERMIT_TYPE_REKEY_REPLY:
        return HERMIT_RX_CONSUMED; /* valid, nothing to deliver upward */

    default:
        return HERMIT_RX_DROP_MALFORMED;
    }
}
