#!/bin/bash
# OverField All-In-One IPA builder (macOS / Apple Silicon or Intel)
# One app = game client + his python server, both in the same process.
#
# usage:  bash build_macos.sh
# output: ~/ofbuild/OverField_cn_1.1.12_AllInOne.ipa
set -euo pipefail

WORK="$HOME/ofbuild"
IPA_URL="https://dump1api.iosr.cn/api/apps/download-redirect?token=39aabd04d0287bd1be575d5ea162c975b67830b5e6b9503d5fdc276b0a19ef5a"
mkdir -p "$WORK"
cd "$WORK"

echo "== [0/7] toolchain"
xcode-select -p >/dev/null || { echo "!! install Xcode command line tools first"; exit 1; }
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
echo "   sdk: $SDK"

echo "== [1/7] base ipa"
if [ ! -f base.ipa ]; then
  curl -L --fail --retry 3 -o base.ipa "$IPA_URL"
fi
ls -lh base.ipa

echo "== [2/7] python framework for iOS"
if [ ! -d vendor/python ]; then
  mkdir -p vendor
  ASSET=$(curl -sL https://api.github.com/repos/beeware/Python-Apple-support/releases \
    | python3 -c "
import json,sys
best=None
for rel in json.load(sys.stdin):
    for a in rel.get('assets',[]):
        n=a['name']
        if 'iOS-support' in n and n.endswith('.tar.gz'):
            best=a['browser_download_url']
print(best or '')
")
  echo "   asset: $ASSET"
  [ -n "$ASSET" ] || { echo "!! no Python-Apple-support asset found"; exit 1; }
  curl -L --fail --retry 3 -o vendor/python.tar.gz "$ASSET"
  mkdir -p vendor/python
  tar -xzf vendor/python.tar.gz -C vendor/python
fi
ls vendor/python

echo "== [3/7] protobuf (pure python)"
if [ ! -d payload/site-packages/google ]; then
  mkdir -p payload
  python3 -m pip install --quiet --target payload/site-packages protobuf==7.36.2
  find payload/site-packages \( -name '*.so' -o -name '*.dylib' \) -delete || true
fi
du -sh payload/site-packages

echo "== [4/7] compile libofhost.dylib"
PYROOT=$(ls -d vendor/python/Python.xcframework/ios-arm64* | grep -v simulator | head -1)
echo "   pyroot: $PYROOT"
mkdir -p out
xcrun --sdk iphoneos clang \
  -target arm64-apple-ios15.6 \
  -isysroot "$SDK" \
  -fobjc-arc -O2 -dynamiclib \
  -F "$PYROOT" -framework Python \
  -framework Foundation -framework AVFoundation \
  -install_name "@rpath/libofhost.dylib" \
  ServerInjection.m -o out/libofhost.dylib
ls -lh out/libofhost.dylib
otool -L out/libofhost.dylib | head -8

echo "== [5/7] unpack game ipa"
rm -rf build && mkdir -p build
unzip -q base.ipa -d build
APP=$(ls -d build/Payload/*.app | head -1)
echo "   app: $APP"
BIN="$APP/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
echo "   bin: $BIN"

echo "== [6/7] inject"
mkdir -p "$APP/Frameworks" "$APP/payload"
cp out/libofhost.dylib "$APP/Frameworks/"
rm -rf "$APP/Frameworks/Python.framework"
cp -R "$PYROOT/Python.framework" "$APP/Frameworks/"
cp payload/server.tar.gz "$APP/payload/"
rm -rf "$APP/payload/site-packages"
cp -R payload/site-packages "$APP/payload/"
python3 -m pip install --quiet lief
python3 - "$BIN" <<'PY'
import sys, lief
path = sys.argv[1]
b = lief.MachO.parse(path)[0]
b.add_library("@rpath/libofhost.dylib")
b.write(path)
print("   added LC_LOAD_DYLIB ->", path)
PY
otool -L "$BIN" | grep -i ofhost

echo "== [7/7] repackage"
cd build
zip -qry ../OverField_cn_1.1.12_AllInOne.ipa Payload
cd ..
ls -lh OverField_cn_1.1.12_AllInOne.ipa
codesign -dv --verbose=2 "$APP" 2>/dev/null | head -3 || true

echo
echo "DONE -> $WORK/OverField_cn_1.1.12_AllInOne.ipa"
echo "install: Sideloadly / AltStore, free Apple ID is enough"
echo "after install: launch the game, server starts inside the same process"
