import json
import sys

try:
    releases = json.load(sys.stdin)
except Exception:
    print("")
    raise SystemExit(0)

best = None
for rel in releases:
    for asset in rel.get("assets", []):
        name = asset.get("name", "")
        if "iOS-support" in name and name.endswith(".tar.gz"):
            best = asset.get("browser_download_url")
print(best or "")
