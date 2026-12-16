#ifndef HERMIT_PLATFORM_H
#define HERMIT_PLATFORM_H

/* The one thin adapter point between portable libhermit and the platform.
 * Everything else in the library is pure C11. Host builds inject a CSPRNG
 * (getrandom/BCryptGenRandom); ESP32-S3 builds inject esp_random(). */

#include <stddef.h>
#include <stdint.h>

/* Fill `len` bytes of `out` with cryptographic randomness. Return 0 on
 * success, nonzero on failure. `ctx` is caller-provided (NULL is fine). */
typedef int (*hermit_rand_fn)(void *ctx, uint8_t *out, size_t len);

#endif /* HERMIT_PLATFORM_H */
