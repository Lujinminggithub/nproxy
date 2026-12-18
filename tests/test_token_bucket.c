#include "n_proxy.h"

#include <assert.h>
#include <limits.h>
#include <string.h>

int main(void)
{
    token_bucket_t bucket;
    token_bucket_t copy;

    memset(&bucket, 0xff, sizeof(bucket));
    token_bucket_init(&bucket, 1024, 2048);
    assert(bucket.rate == 1024);
    assert(bucket.full_time == 2000000);
    assert(bucket.last_take == 0);

    token_bucket_init(&bucket, 0, 2048);
    assert(bucket.rate == 0);
    assert(bucket.full_time == 0);
    assert(bucket.last_take == 0);

    memset(&copy, 0x5a, sizeof(copy));
    token_bucket_init(NULL, 1, 1);
    assert(copy.rate == 0x5a5a5a5a5a5a5a5aULL);

    token_bucket_init(&bucket, 1, UINT64_MAX);
    assert(bucket.full_time == UINT64_MAX);

    assert(token_bucket_take(NULL, 1) == 0);
    token_bucket_init(&bucket, 0, 0);
    assert(token_bucket_take(&bucket, 1) == 0);
    assert(token_bucket_take_udp(&bucket, 1));
    token_bucket_wait(&bucket, 1);

    token_bucket_init(&bucket, 1000000, 1000000);
    assert(token_bucket_take(&bucket, 2000000) > 0);

    token_bucket_init(&bucket, 1000000, 1000000);
    assert(token_bucket_take_udp(&bucket, 500000));

    return 0;
}
