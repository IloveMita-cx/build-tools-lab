"""Rewrite a macOS dylib so dyld on iOS accepts it.

- LC_BUILD_VERSION: platform 1 (macOS) -> 2 (iOS)
- LC_VERSION_MIN_MACOSX -> LC_VERSION_MIN_IPHONEOS (if present)
Nothing else is touched; the load commands themselves stay valid because the
command sizes do not change.
"""
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE

LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_BUILD_VERSION = 0x32

PLATFORM_IOS = 2


def patch_slice(buf, offset):
    magic = struct.unpack_from("<I", buf, offset)[0]
    if magic != MH_MAGIC_64:
        return 0
    ncmds = struct.unpack_from("<I", buf, offset + 16)[0]
    pos = offset + 32
    changed = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        if cmd == LC_BUILD_VERSION:
            struct.pack_into("<I", buf, pos + 8, PLATFORM_IOS)
            changed += 1
        elif cmd == LC_VERSION_MIN_MACOSX:
            struct.pack_into("<I", buf, pos, LC_VERSION_MIN_IPHONEOS)
            changed += 1
        pos += cmdsize
    return changed


def main(path):
    with open(path, "rb") as f:
        buf = bytearray(f.read())

    magic = struct.unpack_from(">I", buf, 0)[0]
    total = 0
    if magic == FAT_MAGIC:
        nfat = struct.unpack_from(">I", buf, 4)[0]
        for i in range(nfat):
            off = struct.unpack_from(">I", buf, 16 + i * 20)[0]
            total += patch_slice(buf, off)
    else:
        total = patch_slice(buf, 0)

    with open(path, "wb") as f:
        f.write(buf)
    print("patched load commands:", total)


if __name__ == "__main__":
    main(sys.argv[1])
