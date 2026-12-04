#include <stdint.h>
#include <stdio.h>

#include "vendor/monocypher-4.0.3/monocypher.h"

static void print_hex(const uint8_t *data, size_t size)
{
    size_t index;
    for (index = 0; index < size; ++index) printf("%02x", data[index]);
    putchar('\n');
}

int main(void)
{
    uint8_t key[32];
    uint8_t nonce[24];
    const uint8_t ad[] = "ad-check\0data";
    const uint8_t plain[] = "authenticated native interop payload"
                            "authenticated native interop payload"
                            "authenticated native interop payload";
    uint8_t cipher[sizeof(plain) - 1u];
    uint8_t tag[16];
    size_t index;
    for (index = 0; index < sizeof(key); ++index) key[index] = (uint8_t)index;
    for (index = 0; index < sizeof(nonce); ++index) nonce[index] = (uint8_t)index;
    crypto_aead_lock(cipher, tag, key, nonce, ad, sizeof(ad) - 1u,
                     plain, sizeof(plain) - 1u);
    print_hex(cipher, sizeof(cipher));
    print_hex(tag, sizeof(tag));
    return 0;
}
