#ifndef PYO_SHA256_H
#define PYO_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct pyo_sha256_state {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t block[64];
    size_t used;
} pyo_sha256_state;

void pyo_sha256_init(pyo_sha256_state *hash);
void pyo_sha256_update(pyo_sha256_state *hash, const uint8_t *data,
                       size_t size);
void pyo_sha256_final(pyo_sha256_state *hash, uint8_t output[32]);
void pyo_sha256_bytes(const uint8_t *data, size_t size, uint8_t output[32]);

#endif
