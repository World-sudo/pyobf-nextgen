#include "pyo_sha256.h"

#include <string.h>

static uint32_t read_u32_be(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           (uint32_t)data[3];
}

static void write_u32_be(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)(value >> 24);
    data[1] = (uint8_t)(value >> 16);
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)value;
}

static uint32_t ror32(uint32_t value, unsigned int bits)
{
    return (value >> bits) | (value << (32u - bits));
}

static void wipe(void *data, size_t size)
{
    volatile uint8_t *cursor = (volatile uint8_t *)data;
    while (size--) *cursor++ = 0u;
}

static void compress_block(pyo_sha256_state *hash,
                           const uint8_t block[64])
{
    static const uint32_t constants[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t words[64];
    uint32_t a;
    uint32_t b;
    uint32_t c;
    uint32_t d;
    uint32_t e;
    uint32_t f;
    uint32_t g;
    uint32_t h;
    size_t index;
    for (index = 0u; index < 16u; ++index) {
        words[index] = read_u32_be(block + index * 4u);
    }
    for (index = 16u; index < 64u; ++index) {
        uint32_t s0 = ror32(words[index - 15u], 7u) ^
            ror32(words[index - 15u], 18u) ^ (words[index - 15u] >> 3u);
        uint32_t s1 = ror32(words[index - 2u], 17u) ^
            ror32(words[index - 2u], 19u) ^ (words[index - 2u] >> 10u);
        words[index] = words[index - 16u] + s0 + words[index - 7u] + s1;
    }
    a = hash->state[0]; b = hash->state[1];
    c = hash->state[2]; d = hash->state[3];
    e = hash->state[4]; f = hash->state[5];
    g = hash->state[6]; h = hash->state[7];
    for (index = 0u; index < 64u; ++index) {
        uint32_t s1 = ror32(e, 6u) ^ ror32(e, 11u) ^ ror32(e, 25u);
        uint32_t choose = (e & f) ^ ((~e) & g);
        uint32_t temporary1 = h + s1 + choose + constants[index] + words[index];
        uint32_t s0 = ror32(a, 2u) ^ ror32(a, 13u) ^ ror32(a, 22u);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temporary2 = s0 + majority;
        h = g; g = f; f = e; e = d + temporary1;
        d = c; c = b; b = a; a = temporary1 + temporary2;
    }
    hash->state[0] += a; hash->state[1] += b;
    hash->state[2] += c; hash->state[3] += d;
    hash->state[4] += e; hash->state[5] += f;
    hash->state[6] += g; hash->state[7] += h;
    wipe(words, sizeof(words));
}

void pyo_sha256_init(pyo_sha256_state *hash)
{
    static const uint32_t initial[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    if (!hash) return;
    memset(hash, 0, sizeof(*hash));
    memcpy(hash->state, initial, sizeof(initial));
}

void pyo_sha256_update(pyo_sha256_state *hash,
                       const uint8_t *data, size_t size)
{
    if (!hash || (!data && size)) return;
    hash->bit_count += (uint64_t)size * 8u;
    while (size) {
        size_t part = 64u - hash->used;
        if (part > size) part = size;
        memcpy(hash->block + hash->used, data, part);
        hash->used += part;
        data += part;
        size -= part;
        if (hash->used == 64u) {
            compress_block(hash, hash->block);
            hash->used = 0u;
        }
    }
}

void pyo_sha256_final(pyo_sha256_state *hash, uint8_t output[32])
{
    uint64_t bits;
    size_t index;
    if (!hash || !output) return;
    bits = hash->bit_count;
    hash->block[hash->used++] = 0x80u;
    if (hash->used > 56u) {
        memset(hash->block + hash->used, 0, 64u - hash->used);
        compress_block(hash, hash->block);
        hash->used = 0u;
    }
    memset(hash->block + hash->used, 0, 56u - hash->used);
    for (index = 0u; index < 8u; ++index) {
        hash->block[63u - index] = (uint8_t)(bits >> (index * 8u));
    }
    compress_block(hash, hash->block);
    for (index = 0u; index < 8u; ++index) {
        write_u32_be(output + index * 4u, hash->state[index]);
    }
    wipe(hash, sizeof(*hash));
}

void pyo_sha256_bytes(const uint8_t *data, size_t size, uint8_t output[32])
{
    pyo_sha256_state hash;
    if (!output || (!data && size)) return;
    pyo_sha256_init(&hash);
    pyo_sha256_update(&hash, data, size);
    pyo_sha256_final(&hash, output);
}
