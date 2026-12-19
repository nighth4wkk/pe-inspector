#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pe.h"
#include "reader.h"

void pe_fail(const char *message) {
    fprintf(stderr, "Invalid or unsupported PE: %s\n", message);
    exit(2);
}
void pe_bounds(size_t offset, size_t length) {
    if (offset > Header.size || length > Header.size - offset)
        pe_fail("read outside file");
}
const char *pe_string(const unsigned char *buf, size_t offset) {
    pe_bounds(offset, 1);
    const unsigned char *end = memchr(buf + offset, 0, Header.size - offset);
    if (!end || (size_t)(end - buf - offset) > 4096)
        pe_fail("invalid or overlong string");
    return (const char *)(buf + offset);
}
