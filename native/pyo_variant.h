#ifndef PYO_VARIANT_H
#define PYO_VARIANT_H

#include <stdint.h>

#ifdef PYO_VARIANT_CONFIG_INCLUDE
#include PYO_VARIANT_CONFIG_INCLUDE
#else
#include <pyo_variant_config.h>
#endif

#if defined(_WIN32)
#define PYO_VARIANT_LOCAL
#else
#define PYO_VARIANT_LOCAL __attribute__((visibility("hidden")))
#endif

PYO_VARIANT_LOCAL uint32_t pyo_variant_witness(uint32_t value, uint32_t salt);

#endif
