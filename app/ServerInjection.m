// Injected into the game:
//  1. boots the local game server (python) + dispatch mock, in-process
//  2. redirects the client's official hostnames to 127.0.0.1 and port 80 -> 18881
//  3. shows an on-screen log overlay until the gateway is up (or a tap)
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = \
    { (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };
typedef int (*py_init_t)(void);
typedef int (*py_run_t)(const char *);
typedef const char *(*py_ver_t)(void);

static NSString *gBase;
static NSString *gDocs;
static NSString *gMainLog;
static NSString *gPyLog;
static UIWindow *gOverlay;
static UITextView *gTextView;
static NSTimer *gTimer;
static NSDate *gStart;

static void oflog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[OFHOST] %@", line);
    if (!gMainLog) return;
    NSString *text = [NSString stringWithFormat:@"[OFHOST] %@\n", line];
    NSString *old = [NSString stringWithContentsOfFile:gMainLog encoding:NSUTF8StringEncoding error:nil];
    [(old ? [old stringByAppendingString:text] : text) writeToFile:gMainLog atomically:YES
                                                        encoding:NSUTF8StringEncoding error:nil];
}

// ---------------------------------------------------------------- dns / socket redirect
static BOOL HostRedirect(NSString *host) {
    if (host.length == 0) return NO;
    NSString *h = host.lowercaseString;
    return [h containsString:@"inutan.com"] || [h containsString:@"overfield"] ||
           [h containsString:@"neko"] || [h containsString:@"kfkj"];
}

static int my_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    static int (*next_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    if (!next_fn) next_fn = dlsym(RTLD_NEXT, "getaddrinfo");
    if (node) {
        NSString *h = [NSString stringWithUTF8String:node];
        if (HostRedirect(h)) {
            struct addrinfo *ai = calloc(1, sizeof(struct addrinfo));
            struct sockaddr_in *sin = calloc(1, sizeof(struct sockaddr_in));
            ai->ai_family = AF_INET;
            ai->ai_socktype = SOCK_STREAM;
            ai->ai_protocol = IPPROTO_TCP;
            ai->ai_addrlen = sizeof(struct sockaddr_in);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(80);
            sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            ai->ai_addr = (struct sockaddr *)sin;
            *res = ai;
            oflog(@"dns redirect %@ -> 127.0.0.1", h);
            return 0;
        }
    }
    return next_fn(node, service, hints, res);
}

static int my_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    static int (*next_fn)(int, const struct sockaddr *, socklen_t);
    if (!next_fn) next_fn = dlsym(RTLD_NEXT, "connect");
    if (addr && addr->sa_family == AF_INET) {
        struct sockaddr_in sin;
        memcpy(&sin, addr, sizeof(sin));
        uint16_t port = ntohs(sin.sin_port);
        if (port == 80 && sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
            sin.sin_port = htons(18881);   // dispatch mock
            return next_fn(fd, (struct sockaddr *)&sin, sizeof(sin));
        }
    }
    return next_fn(fd, addr, len);
}

DYLD_INTERPOSE(my_getaddrinfo, getaddrinfo)
DYLD_INTERPOSE(my_connect, connect)

// ---------------------------------------------------------------- log overlay
static NSString *TailOfFile(NSString *path, NSUInteger lines) {
    NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!text) return @"";
    NSArray *parts = [text componentsSeparatedByString:@"\n"];
    if (parts.count <= lines) return text;
    return [[parts subarrayWithRange:NSMakeRange(parts.count - lines, lines)] componentsJoinedByString:@"\n"];
}

@interface OFLogOverlay : UIViewController
@end

@implementation OFLogOverlay
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithWhite:0.04 alpha:0.95];
    CGRect b = self.view.bounds;
    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, 62, b.size.width - 32, 40)];
    title.numberOfLines = 2;
    title.font = [UIFont boldSystemFontOfSize:14];
    title.textColor = [UIColor colorWithRed:0.45 green:1.0 blue:0.65 alpha:1.0];
    title.text = @"OverField · 本机服务端启动中…";
    [self.view addSubview:title];

    gTextView = [[UITextView alloc] initWithFrame:CGRectMake(10, 106, b.size.width - 20, b.size.height - 168)];
    gTextView.editable = NO;
    gTextView.selectable = NO;
    gTextView.backgroundColor = [UIColor clearColor];
    gTextView.textColor = [UIColor colorWithWhite:0.88 alpha:1.0];
    UIFont *mono = [UIFont fontWithName:@"Menlo" size:10];
    gTextView.font = mono ? mono : [UIFont systemFontOfSize:10];
    [self.view addSubview:gTextView];

    UILabel *hint = [[UILabel alloc] initWithFrame:CGRectMake(16, b.size.height - 44, b.size.width - 32, 28)];
    hint.text = @"轻点屏幕关闭日志";
    hint.textAlignment = NSTextAlignmentCenter;
    hint.textColor = [UIColor colorWithWhite:0.5 alpha:1.0];
    hint.font = [UIFont systemFontOfSize:11];
    [self.view addSubview:hint];

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(hideOverlay)];
    [self.view addGestureRecognizer:tap];
}

- (BOOL)shouldAutorotate { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskAll; }
- (UIInterfaceOrientation)preferredInterfaceOrientationForPresentation {
    return (UIInterfaceOrientation)[UIApplication sharedApplication].statusBarOrientation;
}

- (void)hideOverlay {
    [gTimer invalidate]; gTimer = nil;
    UIWindow *win = gOverlay; gOverlay = nil;
    [UIView animateWithDuration:0.25 animations:^{ win.alpha = 0; } completion:^(BOOL ok) {
        win.hidden = YES; win.rootViewController = nil;
    }];
}

- (void)refresh {
    gTextView.text = [NSString stringWithFormat:@"%@\n\n---- server ----\n%@",
                      TailOfFile(gMainLog, 5), TailOfFile(gPyLog, 20)];
    if (gTextView.text.length > 1) [gTextView scrollRangeToVisible:NSMakeRange(gTextView.text.length - 1, 1)];
    BOOL ready = [gTextView.text containsString:@"tcp gateway listening"] ||
                 [gTextView.text containsString:@"control panel:"];
    NSTimeInterval elapsed = -[gStart timeIntervalSinceNow];
    if ((ready && elapsed > 5) || elapsed > 12) [self hideOverlay];
}
@end

static UIWindowScene *ActiveScene(void) {
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]] && s.activationState == UISceneActivationStateForegroundActive)
            return (UIWindowScene *)s;
    }
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]]) return (UIWindowScene *)s;
    }
    return nil;
}

static void ShowOverlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gOverlay) return;
        UIWindowScene *scene = ActiveScene();
        UIWindow *win = scene ? [[UIWindow alloc] initWithWindowScene:scene]
                              : [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        win.windowLevel = UIWindowLevelAlert + 1;
        win.backgroundColor = [UIColor clearColor];
        win.rootViewController = [[OFLogOverlay alloc] init];
        win.hidden = NO;
        gOverlay = win;
        gStart = [NSDate date];
        oflog(@"overlay shown (scene=%@)", scene ? @"yes" : @"no");
        gTimer = [NSTimer scheduledTimerWithTimeInterval:0.7 repeats:YES block:^(NSTimer *t) {
            UIViewController *vc = gOverlay.rootViewController;
            if (vc && [vc isKindOfClass:[OFLogOverlay class]]) [(OFLogOverlay *)vc refresh];
            else [t invalidate];
        }];
    });
}

// ---------------------------------------------------------------- server
static void StartServer(void) {
    @autoreleasepool {
        oflog(@"app dir: %@", gBase);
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
        setenv("OVERFIELD_GATE_PORT", "11001", 1);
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
            "        import tarfile\n"
            "        os.makedirs(work,exist_ok=True)\n"
            "        tarfile.open(os.path.join(base,'payload','server.tar.gz'),'r:gz').extractall(work)\n"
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

static void *ServerThread(void *arg) { sleep(1); StartServer(); return NULL; }

__attribute__((constructor))
static void ofhost_init(void) {
    @autoreleasepool {
        gBase = [[[NSBundle mainBundle] bundlePath] copy];
        gDocs = [NSTemporaryDirectory() copy];
        gMainLog = [[gDocs stringByAppendingPathComponent:@"ofhost.log"] copy];
        gPyLog = [[gDocs stringByAppendingPathComponent:@"ofhost-py.log"] copy];

        // overlay: retry until UIApplication/scene exists
        for (int i = 0; i < 20; i++) {
            double delay = 0.5 + i * 0.5;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ ShowOverlay(); });
        }

        pthread_t th; pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, ServerThread, NULL);
    }
}
