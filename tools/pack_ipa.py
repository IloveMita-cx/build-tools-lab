"""Pack an extracted .app directory into a proper IPA (forward slashes, stored)."""
import os
import sys
import zipfile

root = sys.argv[1]
out = sys.argv[2]

with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            z.write(full, rel)
print("packed", out, round(os.path.getsize(out) / 1024 / 1024, 1), "MB")
