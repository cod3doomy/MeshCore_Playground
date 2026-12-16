#include "hermit/replay.h"

#define HERMIT_REPLAY_WINDOW_BITS 64 /* §7.1: 64-entry sliding window */

void hermit_replay_init(hermit_replay_window *w)
{
    w->highest = 0;
    w->bitmap = 0;
    w->initialized = 0;
}

int hermit_replay_check(hermit_replay_window *w, uint32_t counter)
{
    if (!w->initialized)
    {
        w->highest = counter;
        w->bitmap = 1;
        w->initialized = 1;
        return 1;
    }
    if (counter > w->highest)
    {
        uint32_t shift = counter - w->highest;
        /* Out-of-order delivery is normal on a flood-routed mesh, so the
         * window slides forward and keeps the old bits in range. */
        w->bitmap = shift >= HERMIT_REPLAY_WINDOW_BITS ? 1 : (w->bitmap << shift) | 1u;
        w->highest = counter;
        return 1;
    }
    {
        uint32_t diff = w->highest - counter;
        uint64_t mask;
        if (diff >= HERMIT_REPLAY_WINDOW_BITS)
            return 0; /* below the window's lower edge: reject */
        mask = 1ull << diff;
        if (w->bitmap & mask)
            return 0; /* seen before: reject */
        w->bitmap |= mask;
        return 1;
    }
}
