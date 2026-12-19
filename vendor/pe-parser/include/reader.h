#pragma once
#include <stdint.h>
#include <stddef.h>

void pe_bounds(size_t offset, size_t length);
const char *pe_string(const unsigned char *buf, size_t offset);
void pe_fail(const char *message);

static inline uint16_t u16_read(const unsigned char *b, size_t o) {
    pe_bounds(o, 2);
    return (uint16_t)b[o] | ((uint16_t)b[o+1] << 8);
}
static inline uint32_t u32_read(const unsigned char *b, size_t o) {
    pe_bounds(o, 4);
    return (uint32_t)b[o] | ((uint32_t)b[o+1] << 8) |
           ((uint32_t)b[o+2] << 16) | ((uint32_t)b[o+3] << 24);
}
static inline uint64_t u64_read(const unsigned char *b, size_t o) {
    pe_bounds(o, 8);
    return (uint64_t)u32_read(b,o) | ((uint64_t)u32_read(b,o+4) << 32);
}
