#ifndef HERMIT_FRAME_H
#define HERMIT_FRAME_H

/* §4 inner frame: 18-byte little-endian header + AEAD-protected body + tag.
 * The header doubles as the GCM associated data (see decisions.md D010). */

#include <stddef.h>
#include <stdint.h>

#include "hermit/hermit.h"

typedef struct
{
    uint8_t version;     /* 0x01 */
    uint8_t type;        /* hermit_type */
    uint32_t counter;    /* u32 LE, monotonic per sender per session */
    uint8_t nonce[12];   /* 4-byte sender prefix || 8-byte random */
} hermit_frame_header;

void hermit_frame_pack_header(const hermit_frame_header *h, uint8_t out[HERMIT_HEADER_LEN]);
int hermit_frame_parse_header(const uint8_t in[HERMIT_HEADER_LEN], hermit_frame_header *h);

/* Little-endian helpers (pure C, no platform headers). */
void hermit_put_u16le(uint8_t *p, uint16_t v);
void hermit_put_u32le(uint8_t *p, uint32_t v);
uint16_t hermit_get_u16le(const uint8_t *p);
uint32_t hermit_get_u32le(const uint8_t *p);

#endif /* HERMIT_FRAME_H */
