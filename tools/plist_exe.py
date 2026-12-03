import plistlib
import sys

info = plistlib.load(open(sys.argv[1], "rb"))
print(info["CFBundleExecutable"])
