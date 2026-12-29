#!/usr/bin/env python3
"""Patch KernelSU manager.ko for fast late-load enforcing chain.
Patches (manager.ko 587968 B, 6.6.139 g160):
 1. apply_kernelsu_rules @ .text+0x10b4c: b 0x10bfc (skip backup_sepolicy dup)
 2. kernelsu_init late-load: nop track_throne call (.init.text+0x19c) and
    disable its R_AARCH64_CALL26 relocation (.rela.init.text entry r_offset=0x19c)
 3. ksu_manager_appid (.data+0xe0) initial value -1 -> 10248 (com.sukisu.nova uid)
"""
import struct, sys

def main(src, dst, uid=10248):
    d = bytearray(open(src, 'rb').read())
    assert len(d) == 587968, len(d)
    o = 0x7000 + 0x10b4c
    assert d[o:o+4] == bytes.fromhex('e00316aa'), d[o:o+4].hex()
    # b (0x10bfc - 0x10b4c)/4 = 0x2c
    d[o:o+4] = struct.pack('<I', 0x1400002c)
    o = 0x22368 + 0x19c
    assert d[o:o+4] == bytes.fromhex('00000094'), d[o:o+4].hex()
    d[o:o+4] = struct.pack('<I', 0xd503201f)  # nop
    # disable relocation entry for .init.text+0x19c
    base, size = 0x44d68, 0x2eb0
    found = 0
    for i in range(0, size, 24):
        ro, ri, ra = struct.unpack_from('<QQq', d, base + i)
        if ro == 0x19c:
            assert (ri & 0xffffffff) == 283 and (ri >> 32) == 2048, hex(ri)
            struct.pack_into('<QQq', d, base + i, ro, 0, 0)  # R_AARCH64_NONE
            found += 1
    assert found == 1, found
    o = 0x400b0 + 0xe0
    assert d[o:o+4] == b'\xff\xff\xff\xff', d[o:o+4].hex()
    d[o:o+4] = struct.pack('<I', uid)
    open(dst, 'wb').write(d)
    print('patched', dst, 'uid', uid)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 10248)
