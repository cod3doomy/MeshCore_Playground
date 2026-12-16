#ifndef HERMIT_H
#define HERMIT_H

/* libhermit — shared portable core for the Hermit overlay.
 * Implements PROTOCOL.md: §3 envelope (FROZEN), §4–§5 inner frame + AEAD,
 * §6 key schedule, §7 anti-replay, §8 padding, §12 multi-frame splitting.
 * Names follow the design vocabulary (envelope, frame, bucket, session). */

#include <stddef.h>
#include <stdint.h>

#include "hermit/platform.h"

/* ---- frozen wire sizes (PROTOCOL.md §3, §4, §8) ---- */
#define HERMIT_MARKER "HERMIT1"
#define HERMIT_MARKER_LEN 7
#define HERMIT_WIRE_MAX 160          /* hard MeshCore DM limit (D007) */
#define HERMIT_HEADER_LEN 18         /* version+type+counter+nonce (§4) */
#define HERMIT_TAG_LEN 16            /* AES-256-GCM tag (§4.1) */
#define HERMIT_BODY_BUCKET 80        /* single frozen padding bucket (§8) */
#define HERMIT_BINARY_MAX (HERMIT_HEADER_LEN + HERMIT_BODY_BUCKET + HERMIT_TAG_LEN) /* 114 */

#define HERMIT_VERSION_BYTE 0x01

/* ---- §5 frame type registry ---- */
typedef enum
{
    HERMIT_TYPE_MSG = 0x00,
    HERMIT_TYPE_REKEY_INIT = 0x01,
    HERMIT_TYPE_REKEY_REPLY = 0x02,
    HERMIT_TYPE_ACK = 0x03,
    /* 0x04–0x06 reserved for Phase 3 mailbox */
    HERMIT_TYPE_FRAG_HDR = 0x10,
    HERMIT_TYPE_FRAG_CONT = 0x11
} hermit_type;

int hermit_type_known(uint8_t type); /* 1 if active in v0.1, 0 otherwise */

/* ---- session: the whole baseband chain in one struct ---- */
typedef struct
{
    uint8_t tx_key[32];         /* §6.3: salt = own sender_prefix ‖ nonce */
    uint8_t rx_key[32];         /* §6.3: salt = peer sender_prefix ‖ nonce —
                                     sessions are per-direction (§6.2) */
    uint8_t sender_prefix[4];   /* first 4 bytes of SHA-256(own static pub) */
    uint8_t peer_prefix[4];     /* same, for the peer's static pub */
    uint8_t session_nonce[12];  /* salt component (§6.2) */
    uint32_t tx_counter;        /* next outbound counter */
    uint32_t rx_highest;        /* highest inbound counter seen */
    uint64_t rx_window;         /* 64-entry replay bitmap (§7.1) */
    uint32_t tx_messages;       /* for the 2^16 rekey trigger (§6.3) */

    /* one in-flight reassembly per sender, per §12 */
    int rx_frag_active;
    uint16_t rx_frag_msg_id;
    uint8_t rx_frag_total;
    uint16_t rx_frag_got;       /* bitmask of received indices (max 15) */
    uint8_t rx_frag_buf[1154];  /* HERMIT_MAX_LOGICAL */
    uint32_t rx_frag_started_ms;
} hermit_session;

/* Result codes for hermit_session_decode. Negative = drop silently (§10). */
typedef enum
{
    HERMIT_RX_DROP_MALFORMED = -4,  /* bad envelope/alphabet/length */
    HERMIT_RX_DROP_VERSION = -3,    /* unknown version char/byte */
    HERMIT_RX_DROP_AUTH = -2,       /* GCM tag mismatch (tamper or wrong key) */
    HERMIT_RX_DROP_REPLAY = -1,     /* replay-window reject */
    HERMIT_RX_CONSUMED = 0,         /* valid non-deliverable frame (ack, fragment part) */
    HERMIT_RX_MESSAGE = 1           /* complete text message delivered */
} hermit_rx_result;

/* Derive a session from paired static keys (§6.3). session_nonce is the
 * 12-byte salt component agreed for this session (carried by rekey frames;
 * for the initial session, use the nonce of the initiator's first frame —
 * flagged for the Phase 1 design pass). Returns 0 on success. */
int hermit_session_init(hermit_session *s,
                        const uint8_t own_static_priv[32],
                        const uint8_t own_static_pub[32],
                        const uint8_t peer_static_pub[32],
                        const uint8_t session_nonce[12]);

/* Encode one logical message (UTF-8) into 1–15 wire envelopes.
 * `wires` points to n_max buffers of HERMIT_WIRE_MAX+1 bytes each.
 * Returns frame count (>0), or <0 on error (oversize, rand failure). */
int hermit_session_encode(hermit_session *s,
                          const uint8_t *text, size_t text_len,
                          hermit_rand_fn rand_fn, void *rand_ctx,
                          char *wires, size_t n_max);

/* Feed one received wire string. On HERMIT_RX_MESSAGE, `text_out` holds the
 * UTF-8 text (not NUL-terminated) and *text_len its length. now_ms is the
 * caller's millisecond clock for the §12 5-minute reassembly timeout. */
hermit_rx_result hermit_session_decode(hermit_session *s,
                                       const char *wire, size_t wire_len,
                                       uint32_t now_ms,
                                       uint8_t *text_out, size_t text_cap,
                                       size_t *text_len);

/* Rekey trigger per §6.3: 2^16 messages on the current key.
 * (The 7-day leg is the caller's clock to track.) */
int hermit_session_needs_rekey(const hermit_session *s);

#endif /* HERMIT_H */
