#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "pe.h"
#include "reader.h"
#include "data_directories.h"

/* Only map bytes physically present in a section, never zero-filled virtual tails. */
static size_t rva_to_raw(uint32_t rva, size_t length) {
    if (!rva) pe_fail("null RVA");
    for (size_t i=0; i<sections.count; i++) {
        Section *s = &sections.SectionsList[i];
        if (rva >= s->r_virtual_address) {
            uint64_t delta = (uint64_t)rva - s->r_virtual_address;
            if (delta < s->raw_size && length <= s->raw_size - delta) {
                uint64_t raw = (uint64_t)s->pointer_to_raw + delta;
                pe_bounds((size_t)raw, length);
                return (size_t)raw;
            }
        }
    }
    pe_fail("unmapped RVA");
    return 0;
}
static uint32_t rva_add(uint32_t rva, uint64_t amount) {
    if (amount > UINT32_MAX - rva) pe_fail("RVA overflow");
    return rva + (uint32_t)amount;
}
static const char *rva_string(const unsigned char *buf, uint32_t rva, size_t skip) {
    size_t raw = rva_to_raw(rva, skip + 1);
    return pe_string(buf, raw + skip);
}
void find_for_table_entry(const unsigned char *buf) {
    if (DataDirs.export_rva) {
        size_t raw = rva_to_raw(DataDirs.export_rva, 40);
        uint32_t functions = u32_read(buf, raw+20), names = u32_read(buf, raw+24);
        uint32_t eat = u32_read(buf, raw+28), name_table = u32_read(buf, raw+32);
        uint32_t ord_table = u32_read(buf, raw+36);
        if (names > 64) pe_fail("more than 64 named exports (parser limit)");
        for (uint32_t i=0; i<names; i++) {
            uint32_t name_rva = u32_read(buf, rva_to_raw(rva_add(name_table, 4ULL*i),4));
            uint16_t ordinal = u16_read(buf, rva_to_raw(rva_add(ord_table,2ULL*i),2));
            if (ordinal >= functions) pe_fail("export ordinal outside EAT");
            Exports.names[i] = (char *)rva_string(buf, name_rva,0);
            /* Function RVA is from EAT, not from the array of name RVAs. */
            Exports.rva[i] = u32_read(buf,rva_to_raw(rva_add(eat,4ULL*ordinal),4));
            Exports.count++;
        }
    }
    if (!DataDirs.import_rva) return;
    for (size_t id=0; ; id++) {
        if (id > 128) pe_fail("unterminated import descriptors");
        if ((id+1)*20 > DataDirs.import_size) pe_fail("descriptor outside import directory");
        size_t raw = rva_to_raw(rva_add(DataDirs.import_rva,20ULL*id),20);
        uint32_t ilt = u32_read(buf,raw), name = u32_read(buf,raw+12);
        uint32_t iat = u32_read(buf,raw+16);
        if (!(ilt | name | iat | u32_read(buf,raw+4) | u32_read(buf,raw+8))) break;
        if (id >= 128) pe_fail("more than 128 imported DLLs (parser limit)");
        Import_Element *item = &Imports.elements[Imports.count++];
        item->dllname = (char *)rva_string(buf,name,0);
        uint32_t table = ilt ? ilt : iat;
        size_t width = Header.magic == PE32_MAGIC ? 4 : 8;
        for (size_t i=0; ; i++) {
            if (i > 255) pe_fail("more than 255 imports per DLL (parser limit)");
            size_t pos = rva_to_raw(rva_add(table,width*i),width);
            uint64_t value = width == 4 ? u32_read(buf,pos) : u64_read(buf,pos);
            if (!value) break;
            uint64_t flag = width == 4 ? 0x80000000ULL : 0x8000000000000000ULL;
            if (value & flag) {
                char ordinal[32];
                snprintf(ordinal,sizeof ordinal,"#%u",(unsigned)(value & 0xffff));
                item->names[i] = strdup(ordinal);
                if (!item->names[i]) pe_fail("allocation failure");
            } else {
                if (value > UINT32_MAX) pe_fail("invalid import name RVA");
                item->names[i] = (char *)rva_string(buf,(uint32_t)value,2);
            }
        }
    }
}
