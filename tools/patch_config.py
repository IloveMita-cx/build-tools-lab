import re
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()
text = text.replace("UseLocalServer = FALSE", "UseLocalServer = TRUE")
text = re.sub(r"LocalServerIP\s*=\s*[0-9.]+", "LocalServerIP = 127.0.0.1", text)
text = re.sub(r"RemoteServerIP\s*=\s*[0-9.]+", "RemoteServerIP = 127.0.0.1", text)
open(path, "w", encoding="utf-8").write(text)
print(text)
