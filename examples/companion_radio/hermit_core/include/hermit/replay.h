#ifndef HERMIT_REPLAY_H
#define HERMIT_REPLAY_H

/* §7.1 live-traffic anti-replay: 64-entry sliding window, IPsec-style.
 * Reject counters below the window's lower edge, reject duplicates inside
 * it, track the highest-seen counter. Stateful per contact per direction. */

#include <stdint.h>

typedef struct
{
    uint32_t highest;
    uint64_t bitmap;    /* bit 0 = highest, bit n = highest-n */
    int initialized;
} hermit_replay_window;

void hermit_replay_init(hermit_replay_window *w);

/* 1 = accept (and advance/mark), 0 = reject (duplicate or too old). */
int hermit_replay_check(hermit_replay_window *w, uint32_t counter);

#endif /* HERMIT_REPLAY_H */
