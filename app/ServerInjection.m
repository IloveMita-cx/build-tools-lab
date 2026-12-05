// Injected into the game: boots the local server and shows an on-screen log
// overlay while the client is still loading; the overlay disappears by itself
// once the game UI is up (or when the user taps it).
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>

typedef int (*py_init_t)(void);
typedef int (*py_run_t)(const char *);
typedef const char *(*py_ver_t)(void);

static NSString *gBase;
static NSString *gDocs;
static NSString *gMainLog;
static NSString *gPyLog;
static UIWindow *gOverlay;
static UITextView *gTextView;
static UILabel *gTitle;
static NSTimer *gTimer;
static NSDate *gStart;

static void oflog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[OFHOST] %@", line);
    NSString *text = [NSString stringWithFormat:@"[OFHOST] %@\n", line];
    NSString *old = [NSString stringWithContentsOfFile:gMainLog encoding:NSUTF8StringEncoding error:nil];
    NSString *all = old ? [old stringByAppendingString:text] : text;
    [all writeToFile:gMainLog atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static NSString *TailOfFile(NSString *path, NSUInteger lines) {
    NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!text) return @"";
    NSArray *parts = [text componentsSeparatedByString:@"\n"];
    if (parts.count <= lines) return text;
    NSRange r = NSMakeRange(parts.count - lines, lines);
    return [[parts subarrayWithRange:r] componentsJoinedByString:@"\n"];
}

@interface OFLogOverlay : UIViewController
@end

@implementation OFLogOverlay

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithWhite:0.05 alpha:0.94];

    CGRect b = self.view.bounds;
    gTitle = [[UILabel alloc] initWithFrame:CGRectMake(16, 60, b.size.width - 32, 44)];
    gTitle.numberOfLines = 2;
    gTitle.font = [UIFont boldSystemFontOfSize:14];
    gTitle.textColor = [UIColor colorWithRed:0.4 green:1.0 blue:0.6 alpha:1.0];
    gTitle.text = @"OverField · 本机服务端启动中…";
    [self.view addSubview:gTitle];

    gTextView = [[UITextView alloc] initWithFrame:CGRectMake(12, 108, b.size.width - 24, b.size.height - 170)];
    gTextView.editable = NO;
    gTextView.selectable = NO;
    gTextView.backgroundColor = [UIColor clearColor];
    gTextView.textColor = [UIColor colorWithWhite:0.86 alpha:1.0];
    UIFont *mono = [UIFont fontWithName:@"Menlo" size:10];
    gTextView.font = mono ? mono : [UIFont systemFontOfSize:10];
    [self.view addSubview:gTextView];

    UILabel *hint = [[UILabel alloc] initWithFrame:CGRectMake(16, b.size.height - 46, b.size.width - 32, 30)];
    hint.text = @"轻点屏幕可关闭此日志";
    hint.textColor = [UIColor colorWithWhite:0.5 alpha:1.0];
    hint.font = [UIFont systemFontOfSize:11];
    hint.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:hint];

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(hideOverlay)];
    [self.view addGestureRecognizer:tap];
}

- (void)hideOverlay {
    [gTimer invalidate]; gTimer = nil;
    UIWindow *win = gOverlay;
    gOverlay = nil;
    [UIView animateWithDuration:0.25 animations:^{
        win.alpha = 0;
    } completion:^(BOOL ok) {
        win.hidden = YES;
        win.rootViewController = nil;
    }];
}

- (void)refresh {
    NSString *main = TailOfFile(gMainLog, 5);
    NSString *py = TailOfFile(gPyLog, 20);
    gTextView.text = [NSString stringWithFormat:@"%@\n\n---- server ----\n%@", main, py];
    if (gTextView.text.length > 0) {
        [gTextView scrollRangeToVisible:NSMakeRange(gTextView.text.length - 1, 1)];
    }
    BOOL ready = [py containsString:@"tcp gateway listening"] || [py containsString:@"control panel:"];
    NSTimeInterval elapsed = -[gStart timeIntervalSinceNow];
    if (ready && elapsed > 5) { [self hideOverlay]; }
    else if (elapsed > 40) { [self hideOverlay]; }
}
@end

static void ShowOverlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *win = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        win.windowLevel = UIWindowLevelAlert + 1;
        win.backgroundColor = [UIColor clearColor];
        win.rootViewController = [[OFLogOverlay alloc] init];
        win.hidden = NO;
        gOverlay = win;
        gStart = [NSDate date];
        gTimer = [NSTimer scheduledTimerWithTimeInterval:0.7 repeats:YES block:^(NSTimer *t) {
            UIViewController *vc = gOverlay.rootViewController;
            if (vc && [vc isKindOfClass:[OFLogOverlay class]]) {
                [(OFLogOverlay *)vc refresh];
            } else {
                [t invalidate];
            }
        }];
    });
}

static void StartServer(void) {
    @autoreleasepool {
        NSString *pybin = [gBase stringByAppendingPathComponent:@"Frameworks/Python.framework/Python"];
        void *py = dlopen([pybin UTF8String], RTLD_NOW | RTLD_GLOBAL);
        if (!py) { oflog(@"dlopen python failed: %s", dlerror()); return; }
        py_init_t py_init = (py_init_t)dlsym(py, "Py_Initialize");
        py_run_t py_run = (py_run_t)dlsym(py, "PyRun_SimpleString");
        py_ver_t py_ver = (py_ver_t)dlsym(py, "Py_GetVersion");
        if (!py_init || !py_run) { oflog(@"python symbols missing"); return; }

        setenv("PYTHONHOME", [[gBase stringByAppendingPathComponent:@"Frameworks/Python.framework"] UTF8String], 1);
        setenv("PYTHONPATH", [[gBase stringByAppendingPathComponent:@"payload/site-packages"] UTF8String], 1);
        setenv("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python", 1);
        setenv("PYTHONUNBUFFERED", "1", 1);
        setenv("PYTHONDONTWRITEBYTECODE", "1", 1);
        setenv("GS_TCP_HOST", "127.0.0.1", 1);
        setenv("OVERFIELD_BIND", "127.0.0.1", 1);
        setenv("OVERFIELD_UID", "100000", 1);
        setenv("OVERFIELD_CHANNEL", "tap", 1);
        setenv("OF_BASE", [gBase UTF8String], 1);
        setenv("OF_DOCS", [gDocs UTF8String], 1);

        py_init();
        if (py_ver) oflog(@"python %s", py_ver());

        py_run("import os,sys\n"
               "_p=os.path.join(os.environ['OF_DOCS'],'ofhost-py.log')\n"
               "_f=open(_p,'a',buffering=1,encoding='utf-8',errors='replace')\n"
               "sys.stdout=_f; sys.stderr=_f\n"
               "print('--- python booted', sys.version)\n");

        const char *script =
            "import os,sys,traceback\n"
            "def _main():\n"
            "    docs=os.environ['OF_DOCS']; base=os.environ['OF_BASE']\n"
            "    work=os.path.join(docs,'ofserver')\n"
            "    marker=os.path.join(work,'out','game_server','server.py')\n"
            "    if not os.path.exists(marker):\n"
            "        tar=os.path.join(base,'payload','server.tar.gz')\n"
            "        os.makedirs(work,exist_ok=True)\n"
            "        import tarfile\n"
            "        tarfile.open(tar,'r:gz').extractall(work)\n"
            "        print('extracted ok',flush=True)\n"
            "    skel=os.path.join(work,'out','server_skel')\n"
            "    sys.path.insert(0,skel)\n"
            "    try:\n"
            "        import threading, dispatch_mock\n"
            "        threading.Thread(target=dispatch_mock.main,args=(18881,),daemon=True).start()\n"
            "        print('dispatch mock on 18881',flush=True)\n"
            "    except BaseException:\n"
            "        print('dispatch mock failed:',flush=True); traceback.print_exc()\n"
            "    os.chdir(os.path.join(work,'out','game_server'))\n"
            "    sys.argv=['server.py']\n"
            "    import runpy\n"
            "    runpy.run_path('server.py',run_name='__main__')\n"
            "try:\n"
            "    _main()\n"
            "except SystemExit as e:\n"
            "    print('SystemExit',e,flush=True)\n"
            "except BaseException:\n"
            "    traceback.print_exc()\n";

        oflog(@"starting server.py");
        int rc = py_run(script);
        oflog(@"server exited rc=%d", rc);
    }
}

static void *ServerThread(void *arg) {
    sleep(1);
    StartServer();
    return NULL;
}

__attribute__((constructor))
static void ofhost_init(void) {
    @autoreleasepool {
        gBase = [[[NSBundle mainBundle] bundlePath] copy];
        gDocs = [NSTemporaryDirectory() copy];
        gMainLog = [[gDocs stringByAppendingPathComponent:@"ofhost.log"] copy];
        gPyLog = [[gDocs stringByAppendingPathComponent:@"ofhost-py.log"] copy];
        ShowOverlay();
        pthread_t th; pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, ServerThread, NULL);
    }
}
