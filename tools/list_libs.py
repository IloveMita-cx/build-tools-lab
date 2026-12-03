import sys

import lief

binary = lief.MachO.parse(sys.argv[1])[0]
for lib in binary.libraries:
    print("   ", lib.name)
