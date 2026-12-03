// Injected into the game app (single-app build): starts the local server before
// Unity's main() and keeps the process alive in background with silent audio.
#import <Foundation/Foundation.h>
#import <AVFoundation/AVFoundation.h>
#include <Python.h>
#include <pthread.h>
#include <unistd.h>

static AVAudioPlayer *gKeepAlive = nil;
static NSString *gLogPath = nil;

static void oflog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[OFHOST] %@", line);
    if (gLogPath) {
        NSString *entry = [line stringByAppendingString:@"\n"];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:gLogPath];
        if (fh) {
            [fh seekToEndOfFile];
            [fh writeData:[entry dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    }
}

static void startKeepAlive(void) {
    @autoreleasepool {
        NSError *err = nil;
        AVAudioSession *s = [AVAudioSession sharedInstance];
        [s setCategory:AVAudioSessionCategoryPlayback withOptions:AVAudioSessionCategoryOptionMixWithOthers error:&err];
        [s setActive:YES error:&err];

        NSMutableData *wav = [NSMutableData data];
        int rate = 8000;
        uint32_t dataLen = rate * 2;
        uint32_t chunk = 36 + dataLen;
        uint16_t fmt = 1, ch = 1, bits = 16;
        uint32_t byteRate = rate * 2;
        uint16_t blockAlign = 2;
        [wav appendBytes:"RIFF" length:4];
        [wav appendBytes:&chunk length:4];
        [wav appendBytes:"WAVEfmt " length:8];
        uint32_t fmtLen = 16;
        [wav appendBytes:&fmtLen length:4];
        [wav appendBytes:&fmt length:2];
        [wav appendBytes:&ch length:2];
        [wav appendBytes:&rate length:4];
        [wav appendBytes:&byteRate length:4];
        [wav appendBytes:&blockAlign length:2];
        [wav appendBytes:&bits length:2];
        [wav appendBytes:"data" length:4];
        [wav appendBytes:&dataLen length:4];
        [wav appendBytes:calloc(1, dataLen) length:dataLen];

        gKeepAlive = [[AVAudioPlayer alloc] initWithData:wav error:&err];
        gKeepAlive.numberOfLoops = -1;
        gKeepAlive.volume = 0.0f;
        [gKeepAlive play];
        oflog(@"keep-alive audio %@", err ? err.localizedDescription : @"started");
    }
}

static NSString *bundlePath(NSString *rel) {
    return [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:rel];
}

static int runPythonServer(void) {
    @autoreleasepool {
        NSString *documents = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *work = [documents stringByAppendingPathComponent:@"ofserver"];
        NSString *marker = [work stringByAppendingPathComponent:@"out/game_server/server.py"];
        NSString *home = bundlePath(@"Frameworks/Python.framework");

        setenv("PYTHONHOME", [home UTF8String], 1);
        setenv("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python", 1);
        setenv("PYTHONUNBUFFERED", "1", 1);
        setenv("GS_TCP_HOST", "127.0.0.1", 1);
        setenv("OVERFIELD_BIND", "127.0.0.1", 1);
        setenv("OVERFIELD_UID", "100000", 1);
        NSString *site = bundlePath(@"payload/site-packages");
        setenv("PYTHONPATH", [site UTF8String], 1);

        Py_Initialize();
        oflog(@"python %s", Py_GetVersion());

        if (![[NSFileManager defaultManager] fileExistsAtPath:marker]) {
            NSString *tar = bundlePath(@"payload/server.tar.gz");
            oflog(@"extracting payload from %@", tar);
            NSString *py = [NSString stringWithFormat:
                @"import tarfile\n"
                "tarfile.open(r'%@','r:gz').extractall(r'%@')\n"
                "print('extract ok')\n", tar, work];
            PyRun_SimpleString([py UTF8String]);
            if (![[NSFileManager defaultManager] fileExistsAtPath:marker]) {
                oflog(@"payload extraction failed");
                return 1;
            }
        }

        NSString *serverDir = [work stringByAppendingPathComponent:@"out/game_server"];
        [[NSFileManager defaultManager] changeCurrentDirectoryPath:serverDir];
        oflog(@"cwd=%@", serverDir);

        const char *code =
            "import runpy, sys, os\n"
            "sys.argv = ['server.py']\n"
            "runpy.run_path('server.py', run_name='__main__')\n";
        PyRun_SimpleString(code);
        oflog(@"server exited");
    }
    return 0;
}

static void *serverThread(void *arg) {
    runPythonServer();
    return NULL;
}

__attribute__((constructor))
static void ofhost_init(void) {
    @autoreleasepool {
        NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        if (docs.count > 0) {
            gLogPath = [[docs firstObject] stringByAppendingPathComponent:@"ofhost.log"];
        }
        oflog(@"injected into %@", [[NSBundle mainBundle] bundleIdentifier]);
        startKeepAlive();

        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, serverThread, NULL);
    }
}
