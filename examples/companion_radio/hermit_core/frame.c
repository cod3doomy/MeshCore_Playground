#include "hermit/frame.h"

#include <string.h>

void hermit_put_u16le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

void hermit_put_u32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

uint16_t hermit_get_u16le(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

uint32_t hermit_get_u32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void hermit_frame_pack_header(const hermit_frame_header *h, uint8_t out[HERMIT_HEADER_LEN])
{
    out[0] = h->version;
    out[1] = h->type;
    hermit_put_u32le(out + 2, h->counter);
    memcpy(out + 6, h->nonce, 12);
}

int hermit_frame_parse_header(const uint8_t in[HERMIT_HEADER_LEN], hermit_frame_header *h)
{
    h->version = in[0];
    h->type = in[1];
    h->counter = hermit_get_u32le(in + 2);
    memcpy(h->nonce, in + 6, 12);
    if (h->version != HERMIT_VERSION_BYTE)
        return HERMIT_RX_DROP_VERSION; /* envelope/inner versions must match (§10) */
    if (!hermit_type_known(h->type))
        return HERMIT_RX_DROP_MALFORMED; /* §5: unknown types MUST be rejected */
    return 0;
}

int hermit_type_known(uint8_t type)
{
    switch (type)
    {
    case HERMIT_TYPE_MSG:
    case HERMIT_TYPE_REKEY_INIT:
    case HERMIT_TYPE_REKEY_REPLY:
    case HERMIT_TYPE_ACK:
    case HERMIT_TYPE_FRAG_HDR:
    case HERMIT_TYPE_FRAG_CONT:
        return 1;
    default:
        return 0; /* includes 0x04–0x06: reserved until Phase 3 */
    }
}
