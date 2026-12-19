"""Deterministic PE fixtures; test files are never executed."""
import struct


def pe(bits=32, *, imports=False, exports=False, empty_dll=False, no_sections=False):
    data = bytearray(4096)
    def u16(o,v): struct.pack_into('<H',data,o,v)
    def u32(o,v): struct.pack_into('<I',data,o,v)
    def text(o,s): data[o:o+len(s)] = s
    text(0,b'MZ'); u32(60,0x80); text(0x80,b'PE\0\0')
    u16(0x84,0x14c if bits==32 else 0x8664); u16(0x86,0 if no_sections else 1)
    optional_size = 224 if bits==32 else 240
    u16(0x94,optional_size); u16(0x96,0x102)
    o=0x98; u16(o,0x10b if bits==32 else 0x20b); u32(o+16,0x1000)
    if bits==32: u32(o+28,0x400000)
    else: struct.pack_into('<Q',data,o+24,0x140000000)
    u32(o+32,0x1000); u32(o+36,0x200); u16(o+48,6); u16(o+68,3)
    dd=o+(96 if bits==32 else 112); u32(dd-4,16)
    s=o+optional_size; text(s,b'.text\0\0\0'); u32(s+8,0xe00); u32(s+12,0x1000)
    u32(s+16,0xe00); u32(s+20,0x200); u32(s+36,0x60000020); data[0x200]=0xc3
    def rva(raw): return raw-0x200+0x1000
    if imports:
        u32(dd+8,rva(0x400)); u32(dd+12,60)
        for i in range(2):
            desc=0x400+20*i; lookup=0x500+64*i; name=0x600+64*i
            u32(desc,rva(lookup)); u32(desc+12,rva(name)); u32(desc+16,rva(lookup))
            text(name,b'EMPTY.dll\0' if empty_dll and i==0 else b'KERNEL32.dll\0' if i==0 else b'USER32.dll\0')
            hint=0x700+64*i; text(hint+2,b'ExitProcess\0' if i==0 else b'MessageBoxA\0')
            if not(empty_dll and i==0):
                if bits==32: u32(lookup,rva(hint)); u32(lookup+4,0x80000042)
                else: struct.pack_into('<QQ',data,lookup,rva(hint),0x8000000000000042)
    if exports:
        u32(dd,rva(0x800)); u32(dd+4,0x100)
        u32(0x800+16,1); u32(0x800+20,1); u32(0x800+24,1)
        u32(0x800+28,rva(0x840)); u32(0x800+32,rva(0x850)); u32(0x800+36,rva(0x860))
        u32(0x840,0x1000); u32(0x850,rva(0x870)); u16(0x860,0); text(0x870,b'ExampleExport\0')
    return bytes(data)
