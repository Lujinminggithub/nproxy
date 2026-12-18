#include "n_proxy.h"

#include <limits.h>
#include <time.h>
#include <unistd.h>

void token_bucket_init(token_bucket_t *tb, uint64_t rate,
                       uint64_t bucket_size)
{
    const uint64_t scale = 1000000ULL;
    uint64_t scaled_size;
    uint64_t full_time = 0;

    if (tb == NULL) {
        return;
    }
    if (rate != 0) {
        /*
         * Match the reference implementation while avoiding unsigned
         * multiplication overflow for hostile or corrupt configuration.
         */
        scaled_size = bucket_size <= UINT64_MAX / scale
                          ? bucket_size * scale
                          : UINT64_MAX;
        full_time = scaled_size / rate;
    }

    tb->rate = rate;
    tb->full_time = full_time;
    tb->last_take = 0;
}

#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif

static uint64_t token_bucket_consume_time(const token_bucket_t *tb,
                                          uint64_t tokens)
{
    return (tokens * 1000000ULL) / tb->rate;
}

static uint64_t token_bucket_now_us(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL +
           (uint64_t)ts.tv_nsec / 1000ULL;
}

uint64_t token_bucket_take(token_bucket_t *tb, uint64_t tokens)
{
    uint64_t consume_time;
    uint64_t now;
    uint64_t last;
    uint64_t base;
    uint64_t next;

    if (tb == NULL || tb->rate == 0) {
        return 0;
    }
    consume_time = token_bucket_consume_time(tb, tokens);
    now = token_bucket_now_us();
    for (;;) {
        last = __atomic_load_n(&tb->last_take, __ATOMIC_RELAXED);
        if (now <= tb->full_time) {
            base = last;
        } else if (tb->full_time + last >= now) {
            base = last;
        } else {
            base = now - tb->full_time;
        }
        next = base + consume_time;
        if (__atomic_compare_exchange_n(&tb->last_take, &last, next, false,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED)) {
            return now < next ? next - now : 0;
        }
    }
}

void token_bucket_wait(token_bucket_t *tb, uint64_t tokens)
{
    uint64_t delay = token_bucket_take(tb, tokens);

    if (delay != 0) {
        usleep((useconds_t)delay);
    }
}

bool token_bucket_take_udp(token_bucket_t *tb, uint64_t tokens)
{
    uint64_t consume_time;
    uint64_t now;
    uint64_t last;
    uint64_t base;
    uint64_t next;

    if (tb == NULL || tb->rate == 0) {
        return true;
    }
    consume_time = token_bucket_consume_time(tb, tokens);
    now = token_bucket_now_us();
    for (;;) {
        last = __atomic_load_n(&tb->last_take, __ATOMIC_RELAXED);
        if (now <= tb->full_time) {
            base = last;
        } else if (tb->full_time + last >= now) {
            base = last;
        } else {
            base = now - tb->full_time;
        }
        next = base + consume_time;
        if (__atomic_compare_exchange_n(&tb->last_take, &last, next, false,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED)) {
            return now >= next;
        }
    }
}
