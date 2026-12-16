#include "hermit/envelope.h"
#include "hermit/hermit.h"

#include <string.h>

/* §3.2: full RFC 4648 alphabet admitted by E0.1 evidence; wire form is
 * unpadded, decoder also tolerates transport-preserved '=' at the tail. */
static const char b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_value(char c)
{
    const char *p = strchr(b64_alphabet, c);
    return p ? (int)(p - b64_alphabet) : -1;
}

static size_t b64_encode_unpadded(const uint8_t *in, size_t in_len, char *out)
{
    size_t i = 0, n = 0;
    while (i + 3 <= in_len)
    {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[n++] = b64_alphabet[(v >> 18) & 0x3F];
        out[n++] = b64_alphabet[(v >> 12) & 0x3F];
        out[n++] = b64_alphabet[(v >> 6) & 0x3F];
        out[n++] = b64_alphabet[v & 0x3F];
        i += 3;
    }
    if (in_len - i == 1)
    {
        uint32_t v = (uint32_t)in[i] << 16;
        out[n++] = b64_alphabet[(v >> 18) & 0x3F];
        out[n++] = b64_alphabet[(v >> 12) & 0x3F];
    }
    else if (in_len - i == 2)
    {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[n++] = b64_alphabet[(v >> 18) & 0x3F];
        out[n++] = b64_alphabet[(v >> 12) & 0x3F];
        out[n++] = b64_alphabet[(v >> 6) & 0x3F];
    }
    return n;
}

/* Decode base64, tolerating up to two trailing '='. Returns <0 on malformed. */
static int b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap,
                      size_t *out_len)
{
    size_t pad = 0, i = 0, n = 0;
    if (in_len == 0 || in_len % 4 == 1)
        return -1;
    if (in_len >= 1 && in[in_len - 1] == '=') pad++;
    if (in_len >= 2 && in[in_len - 2] == '=') pad++;
    if (pad > 0 && (in_len + (pad == 2 ? 2 : 1)) % 4 != 0 && in_len % 4 != 0)
        return -1;

    while (i < in_len)
    {
        uint32_t v = 0;
        int take = 0, j;
        for (j = 0; j < 4 && i + (size_t)j < in_len - pad; j++)
        {
            int d = b64_value(in[i + (size_t)j]);
            if (d < 0)
                return -1;
            v = (v << 6) | (uint32_t)d;
            take++;
        }
        if (take == 4)
        {
            if (n + 3 > out_cap) return -1;
            out[n++] = (uint8_t)(v >> 16);
            out[n++] = (uint8_t)(v >> 8);
            out[n++] = (uint8_t)v;
        }
        else if (take == 3)
        {
            v <<= 6;
            if (n + 2 > out_cap) return -1;
            out[n++] = (uint8_t)(v >> 16);
            out[n++] = (uint8_t)(v >> 8);
        }
        else if (take == 2)
        {
            v <<= 12;
            if (n + 1 > out_cap) return -1;
            out[n++] = (uint8_t)(v >> 16);
        }
        else
        {
            return -1;
        }
        i += 4;
    }
    *out_len = n;
    return 0;
}

int hermit_envelope_encode(const uint8_t *frame, size_t frame_len,
                           char *out, size_t out_cap, size_t *out_len)
{
    size_t b64_len = ((frame_len + 2) / 3) * 4 - ((3 - (frame_len % 3)) % 3);
    size_t total = HERMIT_MARKER_LEN + b64_len;
    if (frame_len == 0 || total > HERMIT_WIRE_MAX || out_cap < total + 1)
        return -1;
    memcpy(out, HERMIT_MARKER, HERMIT_MARKER_LEN);
    *out_len = HERMIT_MARKER_LEN + b64_encode_unpadded(frame, frame_len, out + HERMIT_MARKER_LEN);
    out[*out_len] = '\0';
    return 0;
}

int hermit_envelope_decode(const char *wire, size_t wire_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (wire_len < HERMIT_MARKER_LEN + 1 || wire_len > HERMIT_WIRE_MAX)
        return HERMIT_RX_DROP_MALFORMED;
    if (memcmp(wire, "HERMIT", 6) != 0)
        return HERMIT_RX_DROP_MALFORMED;
    if (wire[6] != '1')
        return HERMIT_RX_DROP_VERSION; /* §10: unknown versions drop silently */
    if (b64_decode(wire + HERMIT_MARKER_LEN, wire_len - HERMIT_MARKER_LEN,
                   out, out_cap, out_len) != 0)
        return HERMIT_RX_DROP_MALFORMED;
    return 0;
}
