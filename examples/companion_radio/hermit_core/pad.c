#include "hermit/pad.h"
#include "hermit/frame.h"

#include <string.h>

int hermit_pad_msg(const uint8_t *text, size_t text_len,
                   uint8_t out[HERMIT_BODY_BUCKET])
{
    if (text_len > HERMIT_MAX_TEXT_SINGLE)
        return -1; /* one bucket holds u16 length + 78 bytes of UTF-8 */
    hermit_put_u16le(out, (uint16_t)text_len);
    if (text_len > 0)
        memcpy(out + 2, text, text_len);
    memset(out + 2 + text_len, 0, HERMIT_BODY_BUCKET - 2 - text_len);
    return 0;
}

int hermit_unpad_msg(const uint8_t body[HERMIT_BODY_BUCKET],
                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint16_t len = hermit_get_u16le(body);
    if (len > HERMIT_MAX_TEXT_SINGLE || len > out_cap)
        return -1; /* length prefix is the only disambiguator (D007) */
    if (len > 0)
        memcpy(out, body + 2, len);
    *out_len = len;
    return 0;
}

void hermit_pad_bucket(const uint8_t *in, size_t in_len,
                       uint8_t out[HERMIT_BODY_BUCKET])
{
    memcpy(out, in, in_len);
    memset(out + in_len, 0, HERMIT_BODY_BUCKET - in_len);
}
