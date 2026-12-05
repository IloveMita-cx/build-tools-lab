"""Add an LC_LOAD_DYLIB load command to a Mach-O by using the header padding.

Works when there is enough free space between the load commands and the first
section data (common for Unity/il2cpp binaries).
"""
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C


def macho_layout(data):
    if struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        raise SystemExit("not a thin 64-bit Mach-O")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    pos = 32
    first_section_off = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            sect = pos + 72
            for _ in range(nsects):
                off = struct.unpack_from("<I", data, sect + 48)[0]
                if off and (first_section_off is None or off < first_section_off):
                    first_section_off = off
                sect += 80
        pos += cmdsize
    return ncmds, sizeofcmds, first_section_off


def main(path, dylib_path):
    data = bytearray(open(path, "rb").read())
    ncmds, sizeofcmds, first_off = macho_layout(data)
    print("ncmds=%d sizeofcmds=%d first_section=%s header_end=%d" % (
        ncmds, sizeofcmds, first_off, 32 + sizeofcmds))

    name = dylib_path.encode()
    cmdsize = (24 + len(name) + 1 + 7) & ~7
    end = 32 + sizeofcmds
    if first_off is None or end + cmdsize > first_off:
        raise SystemExit("no header padding for the new load command")

    struct.pack_into("<III", data, end, LC_LOAD_DYLIB, cmdsize, 24)
    struct.pack_into("<II", data, end + 12, 2, 0x10000)   # timestamp, current_version
    struct.pack_into("<II", data, end + 20, 0x10000, 0)   # compat, (offset starts at 24)
    data[end + 24: end + 24 + len(name)] = name
    data[end + 24 + len(name)] = 0

    struct.pack_into("<I", data, 16, ncmds + 1)
    struct.pack_into("<I", data, 20, sizeofcmds + cmdsize)

    open(path, "wb").write(data)
    print("added LC_LOAD_DYLIB %s (%d bytes)" % (dylib_path, cmdsize))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
