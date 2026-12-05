// Injected into the game app: starts the local server inside the same process.
// No audio keep-alive: the game is the foreground app, so the server lives exactly
// as long as the game does.
#import <Foundation/Foundation.h>
#include <Python.h>
#include <pthread.h>
#include <unistd.h>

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
            if (![[NSFileManager defaultManager] fileExistsAtPath:marker]) {
                oflog(@"payload extraction failed");
                return 1;
            }
        }

        NSString *serverDir = [work stringByAppendingPathComponent:@"out/game_server"];
        [[NSFileManager defaultManager] changeCurrentDirectoryPath:serverDir];
        oflog(@"cwd=%@", serverDir);

        PyRun_SimpleString("import runpy,sys;sys.argv=['server.py'];runpy.run_path('server.py', run_name='__main__')");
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
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, serverThread, NULL);
    }
}
