#!/bin/bash
# OverField All-In-One IPA builder - self contained (writes the injection source itself)
# usage: bash build_macos.sh
set -euo pipefail
WORK="$HOME/ofbuild"
mkdir -p "$WORK" && cd "$WORK"
IPA_URL="https://dump1api.iosr.cn/api/apps/download-redirect?token=39aabd04d0287bd1be575d5ea162c975b67830b5e6b9503d5fdc276b0a19ef5a"

cat > ServerInjection.m <<'OBJC'
#import <Foundation/Foundation.h>
#import <AVFoundation/AVFoundation.h>
#include <Python.h>
#include <pthread.h>
#include <unistd.h>

static AVAudioPlayer *gKeepAlive = nil;
static NSString *gLogPath = nil;

static void oflog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[OFHOST] %@", line);
    if (gLogPath) {
        NSString *entry = [line stringByAppendingString:@"\n"];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:gLogPath];
        if (fh) { [fh seekToEndOfFile]; [fh writeData:[entry dataUsingEncoding:NSUTF8StringEncoding]]; [fh closeFile]; }
    }
}

static void startKeepAlive(void) {
    @autoreleasepool {
        NSError *err = nil;
        AVAudioSession *s = [AVAudioSession sharedInstance];
        [s setCategory:AVAudioSessionCategoryPlayback withOptions:AVAudioSessionCategoryOptionMixWithOthers error:&err];
        [s setActive:YES error:&err];
        NSMutableData *wav = [NSMutableData data];
        int rate = 8000; uint32_t dataLen = rate * 2; uint32_t chunk = 36 + dataLen;
        uint16_t fmt = 1, ch = 1, bits = 16, blockAlign = 2;
        uint32_t byteRate = rate * 2, fmtLen = 16;
        [wav appendBytes:"RIFF" length:4]; [wav appendBytes:&chunk length:4];
        [wav appendBytes:"WAVEfmt " length:8]; [wav appendBytes:&fmtLen length:4];
        [wav appendBytes:&fmt length:2]; [wav appendBytes:&ch length:2];
        [wav appendBytes:&rate length:4]; [wav appendBytes:&byteRate length:4];
        [wav appendBytes:&blockAlign length:2]; [wav appendBytes:&bits length:2];
        [wav appendBytes:"data" length:4]; [wav appendBytes:&dataLen length:4];
        [wav appendBytes:calloc(1, dataLen) length:dataLen];
        gKeepAlive = [[AVAudioPlayer alloc] initWithData:wav error:&err];
        gKeepAlive.numberOfLoops = -1; gKeepAlive.volume = 0.0f; [gKeepAlive play];
        oflog(@"keep-alive audio %@", err ? err.localizedDescription : @"started");
    }
}

static NSString *bundlePath(NSString *rel) {
    return [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:rel];
}

static int runPythonServer(void) {
    @autoreleasepool {
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *work = [docs stringByAppendingPathComponent:@"ofserver"];
        NSString *marker = [work stringByAppendingPathComponent:@"out/game_server/server.py"];
        NSString *home = bundlePath(@"Frameworks/Python.framework");
        setenv("PYTHONHOME", [home UTF8String], 1);
        setenv("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python", 1);
        setenv("PYTHONUNBUFFERED", "1", 1);
        setenv("GS_TCP_HOST", "127.0.0.1", 1);
        setenv("OVERFIELD_BIND", "127.0.0.1", 1);
        setenv("OVERFIELD_UID", "100000", 1);
        setenv("PYTHONPATH", [bundlePath(@"payload/site-packages") UTF8String], 1);
        Py_Initialize();
        oflog(@"python %s", Py_GetVersion());
        if (![[NSFileManager defaultManager] fileExistsAtPath:marker]) {
            NSString *tar = bundlePath(@"payload/server.tar.gz");
            oflog(@"extracting %@", tar);
            NSString *py = [NSString stringWithFormat:
                @"import tarfile;tarfile.open(r'%@','r:gz').extractall(r'%@')", tar, work];
            PyRun_SimpleString([py UTF8String]);
            if (![[NSFileManager defaultManager] fileExistsAtPath:marker]) { oflog(@"extract failed"); return 1; }
        }
        NSString *serverDir = [work stringByAppendingPathComponent:@"out/game_server"];
        [[NSFileManager defaultManager] changeCurrentDirectoryPath:serverDir];
        oflog(@"cwd=%@", serverDir);
        PyRun_SimpleString("import runpy,sys;sys.argv=['server.py'];runpy.run_path('server.py', run_name='__main__')");
        oflog(@"server exited");
    }
    return 0;
}

static void *serverThread(void *arg) { runPythonServer(); return NULL; }

__attribute__((constructor))
static void ofhost_init(void) {
    @autoreleasepool {
        NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        if (docs.count > 0) gLogPath = [[docs firstObject] stringByAppendingPathComponent:@"ofhost.log"];
        oflog(@"injected into %@", [[NSBundle mainBundle] bundleIdentifier]);
        startKeepAlive();
        pthread_t th; pthread_attr_t attr; pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, serverThread, NULL);
    }
}
OBJC

echo "== [0/7] toolchain"; xcode-select -p >/dev/null; SDK=$(xcrun --sdk iphoneos --show-sdk-path); echo "   $SDK"
echo "== [1/7] base ipa"
[ -f base.ipa ] || curl -L --fail --retry 3 -o base.ipa "$IPA_URL"
ls -lh base.ipa
echo "== [2/7] python framework"
if [ ! -d vendor/python ]; then
  mkdir -p vendor
  ASSET=$(curl -sL https://api.github.com/repos/beeware/Python-Apple-support/releases | python3 -c "import json,sys
best=None
for rel in json.load(sys.stdin):
    for a in rel.get('assets',[]):
        n=a['name']
        if 'iOS-support' in n and n.endswith('.tar.gz'): best=a['browser_download_url']
print(best or '')")
  echo "   asset: ${ASSET:-none}"
  [ -n "$ASSET" ] || { echo "no python ios asset"; exit 1; }
  curl -L --fail --retry 3 -o vendor/python.tar.gz "$ASSET"
  mkdir -p vendor/python && tar -xzf vendor/python.tar.gz -C vendor/python
fi
ls vendor/python
echo "== [3/7] protobuf (pure python)"
if [ ! -d payload/site-packages/google ]; then
  mkdir -p payload
  python3 -m pip install --quiet --target payload/site-packages protobuf==7.36.2 || \
  python3 -m pip install --quiet --target payload/site-packages protobuf
  find payload/site-packages \( -name '*.so' -o -name '*.dylib' \) -delete || true
fi
du -sh payload/site-packages
[ -f payload/server.tar.gz ] || { echo "!! payload/server.tar.gz missing - copy it into ~/ofbuild/payload/"; exit 1; }
echo "== [4/7] compile dylib"
PYROOT=$(ls -d vendor/python/Python.xcframework/ios-arm64* | grep -v simulator | head -1)
echo "   pyroot: $PYROOT"
mkdir -p out
xcrun --sdk iphoneos clang -target arm64-apple-ios15.6 -isysroot "$SDK" -fobjc-arc -O2 -dynamiclib \
  -F "$PYROOT" -framework Python -framework Foundation -framework AVFoundation \
  -install_name "@rpath/libofhost.dylib" ServerInjection.m -o out/libofhost.dylib
ls -lh out/libofhost.dylib; otool -L out/libofhost.dylib | head -6
echo "== [5/7] unpack game"
rm -rf build && mkdir -p build && unzip -q base.ipa -d build
APP=$(ls -d build/Payload/*.app | head -1)
BIN="$APP/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
echo "   $BIN"
echo "== [6/7] inject"
mkdir -p "$APP/Frameworks" "$APP/payload"
cp out/libofhost.dylib "$APP/Frameworks/"
rm -rf "$APP/Frameworks/Python.framework"; cp -R "$PYROOT/Python.framework" "$APP/Frameworks/"
cp payload/server.tar.gz "$APP/payload/"
rm -rf "$APP/payload/site-packages"; cp -R payload/site-packages "$APP/payload/"
python3 -m pip install --quiet lief
python3 - "$BIN" <<'PY'
import sys, lief
path = sys.argv[1]
b = lief.MachO.parse(path)[0]
b.add_library("@rpath/libofhost.dylib")
b.write(path)
print("   LC_LOAD_DYLIB added")
PY
otool -L "$BIN" | grep -i ofhost
echo "== [7/7] package"
cd build && zip -qry ../OverField_cn_1.1.12_AllInOne.ipa Payload && cd ..
ls -lh OverField_cn_1.1.12_AllInOne.ipa
echo "DONE -> $WORK/OverField_cn_1.1.12_AllInOne.ipa"

