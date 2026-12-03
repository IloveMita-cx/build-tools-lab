import sys

import lief

path = sys.argv[1]
binary = lief.MachO.parse(path)[0]
binary.add_library("@rpath/libofhost.dylib")
binary.write(path)
print("LC_LOAD_DYLIB added to", path)
