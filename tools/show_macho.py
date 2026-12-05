import struct
import sys

path = sys.argv[1]
d = open(path, 'rb').read()
ncmds = struct.unpack_from('<I', d, 16)[0]

pos = 32
for _ in range(ncmds):
    cmd, size = struct.unpack_from('<II', d, pos)
    if cmd == 0x32:
        plat, minos, sdk = struct.unpack_from('<III', d, pos + 8)
        print('LC_BUILD_VERSION platform=%d minos=%x sdk=%x' % (plat, minos, sdk))
        break
    pos += size

print('--- LC_LOAD_DYLIB list:')
pos = 32
for _ in range(ncmds):
    cmd, size = struct.unpack_from('<II', d, pos)
    if cmd == 0xC:
        off = struct.unpack_from('<I', d, pos + 24)[0]
        name = d[pos + off:pos + size].split(b'\0')[0].decode()
        print('   ', name)
    pos += size
