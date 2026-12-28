#ifndef TIMING_BENCH_SHA256_H
#define TIMING_BENCH_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx_t;

void sha256_init(sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx_t *ctx, uint8_t hash[32]);

/* Computes lowercase hex SHA-256 of file at path. Returns 0 on success, -1 on error. */
int sha256_file_hex(const char *path, char hex_out[65]);

#endif /* TIMING_BENCH_SHA256_H */
