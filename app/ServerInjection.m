// Injected into the game:
//  1. boots the local game server (python) + dispatch mock, in-process
//  2. redirects the client's official hostnames to 127.0.0.1 and port 80 -> 18881
//  3. shows an on-screen log overlay until the gateway is up (or a tap)
#import <Foundation/Foundation.h>
#include <notify.h>
#import <UIKit/UIKit.h>
#include <execinfo.h>
#import <objc/runtime.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <objc/message.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <netdb.h>
#include <stdlib.h>
#include <strings.h>
#include <netinet/in.h>
#include <arpa/inet.h>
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

static void oflog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[OFHOST] %@", line);
    if (!gMainLog) return;
    /* v147: 原来「读整个文件→拼接→原子写回」，日志到 7 MB 后每行都要重写 7 MB，
       SDKDUMP 一次 400 行等于几 GB 写入，拖慢并可能导致内存警告/被杀。改为追加写。 */
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&m);
    FILE *f = fopen([gMainLog UTF8String], "a");
    if (f) {
        fprintf(f, "[OFHOST] %s\n", [line UTF8String]);
        fclose(f);
    }
    pthread_mutex_unlock(&m);
}

// ---------------------------------------------------------------- dns / socket redirect
// Minimal, stack-frugal interposers: the system resolver runs on small-stack
// threads, so nothing heavy (ObjC, logging, dlsym) may happen in this path.
static int (*g_next_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
static int (*g_next_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static volatile int g_hit_game = 0;
static volatile int g_sdk_invoked = 0;
static volatile int g_hit_block = 0;
static volatile int g_conn_redir = 0;

static void ResolveNextSymbols(void) {
    if (!g_next_getaddrinfo) {
        g_next_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))
            dlsym(RTLD_NEXT, "getaddrinfo");
    }
    if (!g_next_connect) {
        g_next_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
    }
}

// 1 = game server (redirect to loopback:80 -> dispatch mock)
// 2 = third-party SDK endpoint (redirect to loopback so it fails immediately
//     instead of blocking the client on a 60s timeout)
static volatile int g_conn_log = 0;

// ---- iOS tombstone: flush player state before suspension ----
static volatile int g_flush_busy = 0;
static volatile int g_failfast = 0;
static volatile int g_reach_fake = 0;
static volatile int g_stack_log = 0;
static volatile int g_gate_redir = 0;
static void *g_py = NULL;
static int (*g_py_run)(const char *) = NULL;
static void *(*g_gil_ensure)(void) = NULL;
static void (*g_gil_release)(void *) = NULL;


static int HostKind(const char *h) {
    if (!h) return 0;
    if (strstr(h, "inutan.com") != NULL) return 1;
    static const char *block[] = {
        "bdurl.net", "oceanengine.com", "umeng.com", "umengcloud.com",
        "bugly.qq.com", "jpush.cn", "getui.com", "igexin.com",
        "sensorsdata", "growingio.com", "app-measurement.com",
        "google-analytics.com", "doubleclick.net", "facebook.com",
        "appsflyer.com", "adjust.com", "thinkingdata", "mixpanel"
    };
    for (unsigned i = 0; i < sizeof(block) / sizeof(block[0]); i++) {
        if (strstr(h, block[i]) != NULL) return 2;
    }
    return 0;
}

// Safe DNS hijack: game/CDN domains resolve to loopback (our mock),
// everything else fails fast (EAI_NONAME) instead of spinning.
static int my_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    typedef int (*of_gai_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    static of_gai_fn real_gai = NULL;
    if (!real_gai) real_gai = (of_gai_fn)dlsym(RTLD_NEXT, "getaddrinfo");
    if (!node || !res) return EAI_NONAME;

    int match = (strstr(node, "inutan.com") != NULL) ||
                (strstr(node, "cloudfront.net") != NULL) ||
                (strstr(node, "bdurl.net") != NULL) ||
                (strstr(node, "oceanengine.com") != NULL);

    if (!match || !real_gai) {
        if (real_gai) { g_hit_block++; return real_gai(node, service, hints, res); }
        return EAI_NONAME;
    }

    {
        static int dlog = 0;
        if (dlog < 30) { dlog++; oflog(@"DNS redirect %s", node); }
    }

    // Resolve via the system so freeaddrinfo() stays valid, then point it at loopback.
    int rc = real_gai("127.0.0.1", service ? service : "80", hints, res);
    if (rc != 0) {
        static int dlogf = 0;
        if (dlogf < 20) { dlogf++; oflog(@"DNS fail %s service=%s rc=%d", node, service ? service : "(null)", rc); }
        return rc;
    }

    for (struct addrinfo *ai = *res; ai != NULL; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
            sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (!service) sin->sin_port = htons(80);
        } else if (ai->ai_family == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ai->ai_addr;
            s6->sin6_addr = in6addr_loopback;
            if (!service) s6->sin6_port = htons(80);
        }
    }

    g_hit_game++;
    if (g_hit_game <= 40) {
        int n = 0;
        for (struct addrinfo *ai = *res; ai != NULL && n < 4; ai = ai->ai_next, n++) {
            if (ai->ai_family == AF_INET) {
                struct sockaddr_in *s4 = (struct sockaddr_in *)ai->ai_addr;
                uint32_t ip4 = ntohl(s4->sin_addr.s_addr);
                oflog(@"DNS result %s service=%s -> v4 %d.%d.%d.%d:%d",
                      node, service ? service : "(null)",
                      (int)(ip4 >> 24), (int)((ip4 >> 16) & 0xFF),
                      (int)((ip4 >> 8) & 0xFF), (int)(ip4 & 0xFF),
                      (int)ntohs(s4->sin_port));
            } else if (ai->ai_family == AF_INET6) {
                struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ai->ai_addr;
                oflog(@"DNS result %s service=%s -> v6 :%d",
                      node, service ? service : "(null)", (int)ntohs(s6->sin6_port));
            }
        }
    }
    return 0;
}

/* v138: BestHTTP(C#) 的 DNS 可能走 gethostbyname 而不是 getaddrinfo，
   于是 dsp-prod-of.inutan.com:18881 的 dispatch 请求解析失败超时。这里一并拦截。 */
static struct hostent *my_gethostbyname(const char *name) {
    typedef struct hostent *(*of_ghbn_fn)(const char *);
    static of_ghbn_fn real = NULL;
    if (!real) real = (of_ghbn_fn)dlsym(RTLD_NEXT, "gethostbyname");
    if (name && (strstr(name, "inutan.com") != NULL ||
                 strstr(name, "cloudfront.net") != NULL ||
                 strstr(name, "bdurl.net") != NULL ||
                 strstr(name, "oceanengine.com") != NULL)) {
        static struct hostent he;
        static char *addrs[2];
        static uint32_t loop = 0;
        oflog(@"GETHOST redirect %s -> 127.0.0.1", name);
        loop = htonl(INADDR_LOOPBACK);
        addrs[0] = (char *)&loop;
        addrs[1] = NULL;
        he.h_name = (char *)name;
        he.h_aliases = NULL;
        he.h_addrtype = AF_INET;
        he.h_length = sizeof(loop);
        he.h_addr_list = addrs;
        return &he;
    }
    return real ? real(name) : NULL;
}

// 14.103.227.113 is the hard-coded dispatch host the client dials at startup.
// Only that destination is redirected; everything else is passed straight through
// with a raw syscall so we never recurse into ourselves.
#define OF_DISPATCH_IP 0x0E67E371u   /* 14.103.227.113 dispatch */
#define OF_CHECK_IP    0x08080808u   /* 8.8.8.8 connectivity probe */
#define OF_GATE_PORT   4155          /* real gate port the client dials */
#define OF_LOCAL_GATE  11001         /* our local gate */

// Always report "reachable" so SDKs stop short-circuiting on their own
// reachability probe (the dead CDN host makes them think we are offline).
static Boolean my_reach_flags(SCNetworkReachabilityRef target, SCNetworkReachabilityFlags *flags) {
    if (flags) {
        *flags = (SCNetworkReachabilityFlags)(1u << 1)    /* Reachable */
               | (SCNetworkReachabilityFlags)(1u << 17)   /* IsDirect */
               | (SCNetworkReachabilityFlags)(1u << 18);  /* IsWWAN */
    }
    g_reach_fake++;
    return (Boolean)1;
}

// ---- runtime capture of whoever sends the gateway handshake ----
#define OF_RING 64
typedef struct {
    int fd;
    size_t len;
    unsigned char head[20];
    void *ra0;
    void *ra1;
    size_t full_len;
    unsigned char full[384];
} OFSendRec;
static OFSendRec g_ring[OF_RING];
static volatile int g_ring_w = 0;
static volatile int g_ring_r = 0;

static void OF_RingPush(int fd, const void *buf, size_t len, void *ra) {
    if (!buf || len < 8 || len > 512) return;
    int w = g_ring_w;
    if (w - g_ring_r >= OF_RING) return;
    OFSendRec *r = &g_ring[w & (OF_RING - 1)];
    r->fd = fd;
    r->len = len;
    memcpy(r->head, buf, len < 20 ? len : 20);
    r->ra0 = ra;
    r->ra1 = 0;
    r->full_len = len < 384 ? len : 384;
    memcpy(r->full, buf, r->full_len);
    g_ring_w = w + 1;
}

static ssize_t my_send(int fd, const void *buf, size_t len, int flags) {
    OF_RingPush(fd, buf, len, __builtin_return_address(0));
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, NULL, 0);
}

static ssize_t my_sendto_hook(int fd, const void *buf, size_t len, int flags,
                              const void *addr, unsigned int addrlen) {
    OF_RingPush(fd, buf, len, __builtin_return_address(0));
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, addr, addrlen);
}

static ssize_t my_write_hook(int fd, const void *buf, size_t n) {
    if (fd > 2) OF_RingPush(fd, buf, n, __builtin_return_address(0));
    return (ssize_t)syscall(SYS_write, fd, buf, n);
}

// ---------------- il2cpp runtime hooking ----------------
#import <mach/mach.h>
#include <dlfcn.h>
#include <sys/mman.h>

typedef void (*OF_OrigFn)(void *, void *, int, int);

static OF_OrigFn g_orig_WriteData = NULL;
static OF_OrigFn g_orig_Enqueue = NULL;
static volatile int g_il2cpp_ready = 0;
static volatile int g_il2cpp_tries = 0;
static int g_write_logged = 0;
static int g_enqueue_logged = 0;

static void OF_LogBT(const char *tag, void *a1, void *a2, int a3, int a4) {
    void *bt[16];
    int n = backtrace(bt, 16);
    NSMutableString *line = [NSMutableString stringWithFormat:@"%s n=%d", tag, n];
    for (int i = 0; i < n; i++) [line appendFormat:@" 0x%lx", (unsigned long)(uintptr_t)bt[i]];
    if (a2 && a4 > 0) {
        const unsigned char *b = (const unsigned char *)a2 + a3;
        int lim = a4 < 24 ? a4 : 24;
        [line appendString:@" data="];
        for (int i = 0; i < lim; i++) [line appendFormat:@"%02x", b[i]];
    }
    oflog(@"%@", line);
}

static void my_WriteData(void *self, void *data, int offset, int len) {
    if (g_write_logged < 4) {
        g_write_logged++;
        OF_LogBT("IL2CPP_WRITEDATA", self, data, offset, len);
    }
    if (g_orig_WriteData) g_orig_WriteData(self, data, offset, len);
}

static void my_Enqueue(void *self, void *msg, int p2, int p3) {
    if (g_enqueue_logged < 4) {
        g_enqueue_logged++;
        OF_LogBT("IL2CPP_ENQUEUE", self, msg, p2, p3);
    }
    if (g_orig_Enqueue) g_orig_Enqueue(self, msg, p2, p3);
}

typedef void *(*fn_domain_get)(void);
typedef void *(*fn_asm_open)(void *, const char *);
typedef void *(*fn_asm_image)(void *);
typedef void *(*fn_class_from_name)(void *, const char *, const char *);
typedef void *(*fn_method_from_name)(void *, const char *, int);

static int OF_PatchMethod(void *methodInfo, void *replacement, void **outOrig) {
    if (!methodInfo) return 0;
    void **slot = (void **)methodInfo;   // methodPointer is the first field
    /* v126: iOS arm64 页大小是 16KB（0x4000），不是 4KB。
       之前用 0xFFF 对齐 → mprotect EINVAL(22)，钩子静默失败（v125 实测 QSDK patch FAILED）。 */
    size_t psz = (size_t)sysconf(_SC_PAGESIZE);
    if (psz == 0 || (psz & (psz - 1)) != 0) psz = 16384;
    uintptr_t page = (uintptr_t)slot & ~(uintptr_t)(psz - 1);
    if (mprotect((void *)page, psz, PROT_READ | PROT_WRITE) != 0) {
        oflog(@"IL2CPP mprotect failed errno=%d", errno);
        return 0;
    }
    if (outOrig) *outOrig = *slot;
    *slot = replacement;
    return 1;
}

// ---- locate the QuickSDK init callback and call it ourselves ----------------
typedef const void **(*of_domain_asms_fn)(void *, size_t *);
typedef size_t (*of_img_class_count_fn)(void *);
typedef void *(*of_img_class_fn)(void *, size_t);
typedef void *(*of_class_methods_fn)(void *, void **);
typedef const char *(*of_method_name_fn)(void *);
typedef uint32_t (*of_method_paramcount_fn)(void *);
typedef uint32_t (*of_method_flags_fn)(void *);
typedef void *(*of_class_get_name_fn)(void *);
typedef void *(*of_runtime_invoke_fn)(void *, void *, void **, void **);

typedef void *(*of_class_fields_fn)(void *, void **);
typedef const char *(*of_field_name_fn)(void *);
typedef int (*of_field_flags_fn)(void *);
typedef void *(*of_field_type_fn)(void *);
typedef void (*of_field_static_get_fn)(void *, void *);
typedef void *(*of_type_get_object_fn)(void *);
typedef void *(*of_obj_new_fn)(void *);
typedef void *(*of_runtime_invoke_fn)(void *, void *, void **, void **);
typedef const char *(*of_type_get_name_fn)(void *);

// ---- grab the live QuickListener instance instead of fabricating one ----
static volatile void *g_ql_self = NULL;
static volatile int   g_ql_done = 0;
static volatile int   g_ql_hooks = 0;

static void (*g_ql_orig_onDeviceId)(void *, void *) = NULL;
static void (*g_ql_orig_onDeviceIdfa)(void *, void *) = NULL;
static void *g_ql_init_method = NULL;   // MethodInfo*, used with il2cpp_runtime_invoke
/* v125: QuickSDK_cn_ios has 0 static fields (measured: statics=0),
   so the only way to get an instance is to catch its .ctor. */
static volatile void *g_qsdk_inst = NULL;
static void *g_qsdk_conc_method = NULL;      /* concrete onInitSuccess(params=0) MethodInfo* */
static void (*g_qsdk_orig_ctor)(void *) = NULL;

/* v153 forward decls: direct onLoginSuccess invocation */
static volatile int g_login_invoked = 0;
static void *g_login_method = NULL;
static int g_login_pc = 0;
static void OF_FindLoginSuccess(void);
static void OF_UserInfoInvoke(void *method);
static void OF_UserInfoInvokeMain(void *method);
static void OF_ProbeSDKState(void);
static void OF_ProbeGatePort(void);
static void OF_ProbeDownloaderState(void);
static void *OF_ClassByName(const char *want);

/* v159 forward decls: UI class scanner (find title/logo click handlers to emulate tap) */
static volatile int g_scanlogo_done = 0;
static void OF_ScanLogoClasses(void);
static volatile int g_splash_done = 0;
static void OF_TrySplashOver(void);
static volatile int g_scene_probe_done;
static void OF_ProbeScene(void);

static void my_OnDeviceId(void *self, void *arg) {
    if (!g_ql_self) {
        g_ql_self = self;
        oflog(@"QL captured instance via onDeviceId self=%p", self);
    }
    if (g_ql_orig_onDeviceId) g_ql_orig_onDeviceId(self, arg);
}

static void my_OnDeviceIdfa(void *self, void *arg) {
    if (!g_ql_self) {
        g_ql_self = self;
        oflog(@"QL captured instance via onDeviceIdfa self=%p", self);
    }
    if (g_ql_orig_onDeviceIdfa) g_ql_orig_onDeviceIdfa(self, arg);
}

// ---- route A: catch the constructor so we learn the instance immediately ----
static void (*g_ql_orig_ctor)(void *) = NULL;
static volatile int g_ql_ctor_hits = 0;

/* v125: catch QuickSDK_cn_ios construction, then fire its concrete onInitSuccess */
static void my_QSdkCtor(void *self);

static void my_QLCtor(void *self) {
    g_ql_ctor_hits++;
    if (self && !g_ql_self) {
        g_ql_self = self;
        oflog(@"QL[R-A] captured instance via .ctor self=%p (hits=%d)", self, g_ql_ctor_hits);
    }
    if (g_ql_orig_ctor) g_ql_orig_ctor(self);
}

/* v125: QuickSDK_cn_ios instance caught here; then call its concrete onInitSuccess */
static void my_QSdkCtor(void *self) {
    if (self && !g_qsdk_inst) {
        g_qsdk_inst = self;
        oflog(@"QSDK ctor captured instance=%p method=%p", self, g_qsdk_conc_method);
        if (g_qsdk_conc_method) {
            typedef void *(*of_invoke_fn)(void *, void *, void **, void **);
            of_invoke_fn inv = (of_invoke_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
            if (inv) {
                void *exc = NULL;
                inv(g_qsdk_conc_method, self, NULL, &exc);
                oflog(@"QSDK onInitSuccess invoked exc=%p", exc);
                if (!exc) g_ql_done = 1;
            } else {
                oflog(@"QSDK invoke symbol missing");
            }
        }
    }
    if (g_qsdk_orig_ctor) g_qsdk_orig_ctor(self);
}

// ---- route C: look for an existing QuickListener inside other SDK objects ----
static void OF_RouteC_StaticScan(void *quickListenerClass, const char *className) {
    typedef void *(*of_class_fields_fn)(void *, void **);
    typedef const char *(*of_field_name_fn)(void *);
    typedef int (*of_field_flags_fn)(void *);
    typedef void (*of_field_static_get_fn)(void *, void *);
    typedef const char *(*of_obj_class_name_fn)(void *);

    of_class_fields_fn cf = (of_class_fields_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    of_field_name_fn fname = (of_field_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    of_field_flags_fn fflags = (of_field_flags_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_flags");
    of_field_static_get_fn fget = (of_field_static_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    of_obj_class_name_fn ocname = (of_obj_class_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
    of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    if (!cf || !fname || !fflags || !fget || !ocname || !cname) {
        oflog(@"QL[R-C] missing symbols cf=%p fget=%p ocname=%p", cf, fget, ocname);
        return;
    }

    void *it = NULL, *f;
    while ((f = cf(quickListenerClass, &it)) != NULL) {
        int fl = fflags(f);
        if ((fl & 0x10) == 0) continue;       // static only
        void *val = NULL;
        fget(f, &val);
        if (!val) continue;
        void *klass = ocname(val);
        const char *kn = klass ? (const char *)cname(klass) : NULL;
        oflog(@"QL[R-C] %s static %s -> %p (%s)", className, fname(f), val, kn ? kn : "?");
        if (kn && strcmp(kn, "QuickListener") == 0 && !g_ql_self) {
            g_ql_self = val;
            oflog(@"QL[R-C] captured instance via %s.%s = %p", className, fname(f), val);
        }
    }
}

// ---- scan every class's static fields for an existing QuickListener object ----
static volatile int g_ql_scan_done = 0;

// ---- route D: dig into the SDKHandler singleton's instance fields ----
static volatile void *g_sdkhandler_inst = NULL;

static void OF_ScanInstanceFieldsForQL(void *obj, const char *who);

// ---- safe, targeted lookup: SDKHandler -> ._instance -> instance fields -> QuickListener ----
static void OF_FireQuickListenerOn(void *self, void **out_exc);
static void OF_TryConcreteInitSuccess(void);
static void *of_qsdk_new_instance(void *cls, void *ctorMethod, void *initMethod);
static void of_qsdk_invoke_on(void *method, void *obj, void **out_exc);

static void OF_LookupSDKHandler(void) {
    if (g_ql_self) return;

    typedef const void **(*of_asms_fn)(void *, size_t *);
    /* of_img_class_count_fn / of_img_class_fn 宸插湪涓婃柟瀹氫箟 */
    typedef const char *(*of_class_get_name_fn)(void *);
    typedef void *(*of_class_get_field_fn)(void *, const char *);
    typedef void (*of_field_static_get_fn)(void *, void *);

    of_asms_fn asms = (of_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_get_name_fn kname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    of_class_get_field_fn fieldByName = (of_class_get_field_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_field_from_name");
    of_field_static_get_fn fget = (of_field_static_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    if (!asms || !imgFn || !cc || !cg || !kname || !fieldByName || !fget) {
        oflog(@"QL[R-E] symbols missing");
        return;
    }

    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    if (!asmv) return;

    for (size_t i = 0; i < n && !g_ql_self; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t kc = cc(img);
        for (size_t j = 0; j < kc && !g_ql_self; j++) {
            void *cls = cg(img, j);
            if (!cls) continue;
            const char *kn = (const char *)kname(cls);
            if (!kn || strcmp(kn, "SDKHandler") != 0) continue;

            void *fInst = fieldByName(cls, "_instance");
            if (!fInst) fInst = fieldByName(cls, "instance");
            if (!fInst) fInst = fieldByName(cls, "Instance");
            if (!fInst) { oflog(@"QL[R-E] SDKHandler has no _instance field"); continue; }

            void *inst = NULL;
            fget(fInst, &inst);
            oflog(@"QL[R-E] SDKHandler._instance = %p", inst);
            if (!inst) continue;

            g_sdkhandler_inst = inst;
            /* v121: 鍙彇璇侊紝涓嶇寽璋冪敤銆?
               - 瀹炰緥瀛楁鎵弿鍦ㄨ繖鐗?il2cpp 浼氬穿 鈫?宸插仠鐢?
               - onInitSuccess 鏄?static 杩樻槸 instance锛岀敱 SDKINIT 鐨?flags 鏃ュ織缁欏嚭缁撹 */
            oflog(@"QL[R-E] inst recorded, waiting for metadata verdict (no call yet)");
            if (g_ql_self) return;
        }
    }
}

/* v120: 鎴戜滑鐨?pthread 涓嶆槸 IL2CPP 鍒涘缓鐨勶紝鐩存帴璋?il2cpp API 浼氬穿銆?
   IL2CPP 瑕佹眰澶栭儴绾跨▼鍏?il2cpp_thread_attach锛屽惁鍒欏瓧娈?瀵硅薄璁块棶娌℃湁鎵樼 TLS銆?*/
static void OF_IL2CPP_Attach(void) {
    static __thread int done = 0;
    if (done) return;
    done = 1;
    typedef void *(*of_domain_get_fn)(void);
    typedef void *(*of_thread_attach_fn)(void *);
    of_domain_get_fn dg = (of_domain_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    of_thread_attach_fn at = (of_thread_attach_fn)dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");
    if (!dg || !at) { oflog(@"IL2CPP attach symbols missing dg=%p at=%p", dg, at); return; }
    void *dom = dg();
    if (!dom) { oflog(@"IL2CPP domain null, skip attach"); return; }
    void *th = at(dom);
    oflog(@"IL2CPP thread attached dom=%p thread=%p", dom, th);
}
static void OF_ScanInstanceFieldsForQL(void *obj, const char *who) {
    if (!obj || g_ql_self) return;
    OF_IL2CPP_Attach();

    typedef void *(*of_class_of_fn)(void *);
    typedef void *(*of_class_fields_fn)(void *, void **);
    typedef const char *(*of_field_name_fn)(void *);
    typedef int (*of_field_flags_fn)(void *);
    typedef void (*of_field_get_fn)(void *, void *, void *);
    typedef void *(*of_obj_get_class_fn)(void *);
    typedef const char *(*of_class_get_name_fn)(void *);

    typedef void *(*of_field_type_fn)(void *);
    typedef int (*of_type_type_fn)(void *);

    of_class_of_fn oclass = (of_class_of_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
    of_class_fields_fn cf = (of_class_fields_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    of_field_name_fn fname = (of_field_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    of_field_flags_fn fflags = (of_field_flags_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_flags");
    of_field_get_fn fget = (of_field_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_value");
    of_obj_get_class_fn ocname = (of_obj_get_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
    of_class_get_name_fn kname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    of_field_type_fn ftype = (of_field_type_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_type");
    of_type_type_fn ttype = (of_type_type_fn)dlsym(RTLD_DEFAULT, "il2cpp_type_get_type");
    if (!oclass || !cf || !fname || !fflags || !fget || !ocname || !kname) {
        oflog(@"QL[R-D] symbols missing oclass=%p fget=%p", oclass, fget);
        return;
    }

    void *cls = oclass(obj);
    if (!cls) return;

    /* v119: no type info -> never read values (v117/v118 both crashed on value reads) */
    int have_types = (ftype && ttype) ? 1 : 0;
    oflog(@"QL[R-D] %s: typeinfo=%d ftype=%p ttype=%p", who, have_types, ftype, ttype);

    int n = 0, nref = 0;
    void *fit = NULL, *f;
    while ((f = cf(cls, &fit)) != NULL) {
        int fl = fflags(f);
        if (fl & 0x10) continue;                 // instance fields only
        const char *fn = (const char *)fname(f);
        if (!fn) fn = "?";
        n++;

        if (!have_types) {
            oflog(@"QL[R-D] %s field %d: %s (no value read)", who, n, fn);
            continue;
        }

        void *t = ftype(f);
        int tt = t ? ttype(t) : -1;
        /* CLASS=0x12 ARRAY=0x14 GENERICINST=0x15 OBJECT=0x1c SZARRAY=0x1d */
        if (tt != 0x12 && tt != 0x14 && tt != 0x15 && tt != 0x1c && tt != 0x1d) continue;
        nref++;

        unsigned char buf[64];
        memset(buf, 0, sizeof(buf));
        fget(f, obj, buf);
        void *val = *(void **)buf;

        /* pointer sanity: aligned, non-null, plausible user-space range */
        uintptr_t iv = (uintptr_t)val;
        if (iv < 0x10000000ULL || iv > 0x800000000000ULL || (iv & 7)) continue;
        if (!val) continue;

        void *k2 = ocname(val);
        if (!k2) continue;
        const char *kn = (const char *)kname(k2);
        if (kn && (strstr(kn, "Quick") != NULL || strstr(kn, "Listener") != NULL)) {
            oflog(@"QL[R-D] %s.%s -> %p (%s)", who, fn, val, kn);
            if (strcmp(kn, "QuickListener") == 0) {
                g_ql_self = val;
                oflog(@"QL[R-D] captured listener %p via %s.%s", val, who, fn);
                return;
            }
        }
    }
    oflog(@"QL[R-D] %s: fields=%d refs=%d no listener", who, n, nref);
}

static void OF_ScanAllStaticsForQL(void *quickListenerClass) {
    if (g_ql_self) return;
    if (g_ql_scan_done > 12) return;         // 鏈€澶氭壂 13 杞紙绾?1 鍒嗛挓鍐咃級
    g_ql_scan_done++;

    typedef const void **(*of_asms_fn)(void *, size_t *);
    /* of_img_class_count_fn / of_img_class_fn 宸插湪涓婃柟瀹氫箟锛屽嬁閲嶅 typedef */
    typedef void *(*of_class_fields_fn)(void *, void **);
    typedef const char *(*of_field_name_fn)(void *);
    typedef int (*of_field_flags_fn)(void *);
    typedef void (*of_field_static_get_fn)(void *, void *);
    typedef void *(*of_obj_get_class_fn)(void *);
    typedef const char *(*of_class_get_name_fn)(void *);

    of_asms_fn asms = (of_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_fields_fn cf = (of_class_fields_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    of_field_name_fn fname = (of_field_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    of_field_flags_fn fflags = (of_field_flags_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_flags");
    of_field_static_get_fn fget = (of_field_static_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    of_obj_get_class_fn ocname = (of_obj_get_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
    of_class_get_name_fn kname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    if (!asms || !imgFn || !cc || !cg || !cf || !fname || !fflags || !fget || !ocname || !kname) {
        oflog(@"QL[R-C2] symbols missing asms=%p cf=%p fget=%p ocname=%p", asms, cf, fget, ocname);
        return;
    }

    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    if (!asmv) return;

    int scannedClasses = 0, scannedFields = 0;
    for (size_t i = 0; i < n && !g_ql_self; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t kc = cc(img);
        for (size_t j = 0; j < kc && !g_ql_self; j++) {
            void *cls = cg(img, j);
            if (!cls) continue;
            scannedClasses++;
            void *fit = NULL, *f;
            while ((f = cf(cls, &fit)) != NULL) {
                int fl = fflags(f);
                if ((fl & 0x10) == 0) continue;          // 鍙湅 static
                void *val = NULL;
                fget(f, &val);
                if (!val) continue;
                scannedFields++;
                void *k2 = ocname(val);
                if (!k2) continue;
                const char *kn = (const char *)kname(k2);
                if (kn && strcmp(kn, "QuickListener") == 0) {
                    g_ql_self = val;
                    oflog(@"QL[R-C2] FOUND listener %p at %s.%s",
                          val, (const char *)kname(cls), (const char *)fname(f));
                    return;
                }
                if (kn && strstr(kn, "SDKHandler") != NULL) {
                    if (!g_sdkhandler_inst) {
                        g_sdkhandler_inst = val;
                        oflog(@"QL[R-D] remembered SDKHandler instance %p", val);
                    }
                    OF_ScanInstanceFieldsForQL(val, kn);   /* v122: disabled at call sites below (crashy) */
                    if (g_ql_self) return;
                }
            }
        }
    }
    oflog(@"QL[R-C2] scan#%d done: classes=%d statics=%d (no listener yet)",
          g_ql_scan_done, scannedClasses, scannedFields);
}

static void OF_HookQuickListener(void) {
    static int tries = 0;
    if (g_ql_hooks) return;
    if (++tries > 40) return;

    typedef const void **(*of_asms_fn)(void *, size_t *);
    of_asms_fn asms = (of_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    of_class_methods_fn cm = (of_class_methods_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    of_method_name_fn mname = (of_method_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    of_method_paramcount_fn mpc = (of_method_paramcount_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param_count");
    if (!asms || !imgFn || !cc || !cg || !cname || !cm || !mname) return;

    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    if (!asmv) return;

    void *target = NULL;
    for (size_t i = 0; i < n && !target; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t k = cc(img);
        for (size_t j = 0; j < k; j++) {
            void *cls = cg(img, j);
            if (!cls) continue;
            const char *nm = (const char *)cname(cls);
            if (nm && strcmp(nm, "QuickListener") == 0) { target = cls; break; }
        }
    }
    if (!target) return;

    void *it = NULL, *m;
    void *mDev = NULL, *mDevf = NULL, *mInitOk = NULL;
    while ((m = cm(target, &it)) != NULL) {
        const char *nm = mname(m);
        if (!nm) continue;
        uint32_t pc = mpc ? mpc(m) : 0;
        if (strcmp(nm, "onDeviceId") == 0 && pc == 1) mDev = m;
        else if (strcmp(nm, "onDeviceIdfa") == 0 && pc == 1) mDevf = m;
        else if (strcmp(nm, "onInitSuccess") == 0 && pc == 0) mInitOk = m;
    }

    void *mCtor = NULL;
    {
        void *it2 = NULL, *mm;
        while ((mm = cm(target, &it2)) != NULL) {
            const char *nm2 = mname(mm);
            if (nm2 && strcmp(nm2, ".ctor") == 0) { mCtor = mm; break; }
        }
    }
    if (mCtor && !g_ql_orig_ctor) {
        if (OF_PatchMethod(mCtor, (void *)my_QLCtor, (void **)&g_ql_orig_ctor))
            oflog(@"QL[R-A] hooked .ctor orig=%p", g_ql_orig_ctor);
    }

    if (mDev) {
        if (OF_PatchMethod(mDev, (void *)my_OnDeviceId, (void **)&g_ql_orig_onDeviceId))
            oflog(@"QL hooked onDeviceId orig=%p", g_ql_orig_onDeviceId);
    }
    if (mDevf) {
        if (OF_PatchMethod(mDevf, (void *)my_OnDeviceIdfa, (void **)&g_ql_orig_onDeviceIdfa))
            oflog(@"QL hooked onDeviceIdfa orig=%p", g_ql_orig_onDeviceIdfa);
    }
    if (mInitOk) {
        g_ql_init_method = mInitOk;
        oflog(@"QL onInitSuccess methodInfo=%p", mInitOk);
    }
    // route C: scan holder classes (same assembly image) for a QuickListener object
    const char *holders[] = { "QuickSDK", "QuickSDKManager", "SDKHandler", "QuickSDKMgr", "QuickSdk" };
    for (size_t hi = 0; hi < sizeof(holders)/sizeof(holders[0]); hi++) {
        for (size_t i2 = 0; i2 < n && !g_ql_self; i2++) {
            void *img2 = imgFn((void *)asmv[i2]);
            if (!img2) continue;
            size_t k2 = cc(img2);
            for (size_t j2 = 0; j2 < k2; j2++) {
                void *cls2 = cg(img2, j2);
                if (!cls2) continue;
                const char *nm3 = (const char *)cname(cls2);
                if (nm3 && strcmp(nm3, holders[hi]) == 0) {
                    OF_RouteC_StaticScan(cls2, nm3);
                }
            }
        }
    }

    if (mDev || mDevf || g_ql_orig_ctor) g_ql_hooks = 1;

    // 璇存槑锛氬叏閲忛潤鎬佸瓧娈垫壂鎻忎細宕╋紙EXC_BAD_ACCESS锛夛紝鏀圭敤 OF_LookupSDKHandler 瀹氬悜璇?
}

/* v121: 鐩存帴鐢ㄧ粰瀹氱殑 this 鎸囬拡璋冪敤 onInitSuccess锛岀粫寮€浼氬穿鐨勫瓧娈垫壂鎻?*/
static void OF_FireQuickListenerOn(void *self, void **out_exc) {
    if (out_exc) *out_exc = NULL;
    if (!g_ql_init_method) { oflog(@"QL fire: no method"); return; }
    typedef void *(*of_runtime_invoke_fn)(void *, void *, void **, void **);
    of_runtime_invoke_fn invoke = (of_runtime_invoke_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!invoke) { oflog(@"QL fire: invoke missing"); return; }
    void *exc = NULL;
    oflog(@"QL fire-on self=%p method=%p", self, g_ql_init_method);
    invoke(g_ql_init_method, self, NULL, &exc);
    oflog(@"QL fire-on returned exc=%p", exc);
    if (out_exc) *out_exc = exc;
}
/* v122: find CONCRETE (non-abstract) onInitSuccess(params=0) implementations and,
   if their declaring class exposes a static singleton field, invoke on that instance.
   Evidence from v121 log:
     QuickListener.onInitSuccess(params=0)    flags=0x5c6  -> Abstract, has no body
     QuickSDK_cn_ios.onInitSuccess(params=0)  flags=0xc6   -> concrete implementation
*/
/* v127: 构造一个 QuickSDK_cn_ios 实例并调用它的 onInitSuccess */
static void *of_qsdk_new_instance(void *cls, void *ctorMethod, void *initMethod) {
    (void)initMethod;
    typedef void *(*of_new_fn)(void *);
    typedef void *(*of_inv_fn)(void *, void *, void **, void **);
    of_new_fn onew = (of_new_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_new");
    of_inv_fn inv = (of_inv_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!onew || !inv) { oflog(@"QSDK object_new/invoke symbols missing"); return NULL; }
    void *obj = onew(cls);
    oflog(@"QSDK object_new -> %p", obj);
    if (!obj) return NULL;
    if (ctorMethod) {
        void *exc = NULL;
        inv(ctorMethod, obj, NULL, &exc);
        oflog(@"QSDK ctor invoked exc=%p", exc);
    }
    return obj;
}

static void of_qsdk_invoke_on(void *method, void *obj, void **out_exc) {
    if (out_exc) *out_exc = NULL;
    typedef void *(*of_inv_fn)(void *, void *, void **, void **);
    of_inv_fn inv = (of_inv_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!inv || !method) return;
    void *exc = NULL;
    inv(method, obj, NULL, &exc);
    if (out_exc) *out_exc = exc;
}

static void OF_TryConcreteInitSuccess(void) {
    static int done = 0;
    if (done || g_ql_done) return;

    typedef const void **(*of_asms_fn)(void *, size_t *);
    typedef void *(*of_asm_image_fn)(void *);
    typedef size_t (*of_img_cc_fn)(void *);
    typedef void *(*of_img_cg_fn)(void *, size_t);
    typedef const char *(*of_class_name_fn)(void *);
    typedef void *(*of_class_methods_fn)(void *, void **);
    typedef const char *(*of_method_name_fn)(void *);
    typedef uint32_t (*of_mpc_fn)(void *);
    typedef uint32_t (*of_mflags_fn)(void *, uint32_t *);
    typedef void *(*of_class_fields_fn)(void *, void **);
    typedef const char *(*of_field_name_fn)(void *);
    typedef int (*of_fflags_fn)(void *);
    typedef void (*of_fstatic_get_fn)(void *, void *);
    typedef void *(*of_obj_class_fn)(void *);
    typedef void *(*of_runtime_invoke_fn)(void *, void *, void **, void **);
    typedef void *(*of_domain_get_fn)(void);
    typedef void *(*of_thread_attach_fn)(void *);

    of_asms_fn asms = (of_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    of_asm_image_fn imgFn = (of_asm_image_fn)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    of_img_cc_fn cc = (of_img_cc_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_cg_fn cg = (of_img_cg_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_name_fn cname = (of_class_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    of_class_methods_fn cm = (of_class_methods_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    of_method_name_fn mname = (of_method_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    of_mpc_fn mpc = (of_mpc_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param_count");
    of_mflags_fn mfl = (of_mflags_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_flags");
    of_class_fields_fn cfields = (of_class_fields_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    of_field_name_fn fname = (of_field_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    of_fflags_fn fflags = (of_fflags_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_flags");
    of_fstatic_get_fn fstatic = (of_fstatic_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    of_obj_class_fn oclass = (of_obj_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
    of_runtime_invoke_fn invoke = (of_runtime_invoke_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    of_domain_get_fn dg = (of_domain_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    of_thread_attach_fn at = (of_thread_attach_fn)dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");

    if (!asms || !imgFn || !cc || !cg || !cname || !cm || !mname || !mpc || !mfl) {
        oflog(@"CONC symbols missing");
        return;
    }
    if (dg && at) { void *dom = dg(); if (dom) at(dom); }

    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    if (!asmv || n == 0) return;

    int candidates = 0;
    for (size_t i = 0; i < n && !g_ql_done; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t kc = cc(img);
        for (size_t j = 0; j < kc && !g_ql_done; j++) {
            void *cls = cg(img, j);
            if (!cls) continue;
            const char *kn = (const char *)cname(cls);
            if (!kn) continue;

            void *conv = NULL;           /* concrete onInitSuccess(params=0) */
            void *it = NULL, *m;
            while ((m = cm(cls, &it)) != NULL) {
                const char *mn = (const char *)mname(m);
                if (!mn) continue;
                if (strcmp(mn, "onInitSuccess") != 0 && strcmp(mn, "OnInitSuccess") != 0) continue;
                uint32_t pc = mpc ? mpc(m) : 0;
                uint32_t iflags = 0;
                uint32_t fl = mfl ? mfl(m, &iflags) : 0;
                int is_static = (fl & 0x0010) != 0;
                int is_abstract = (fl & 0x0400) != 0;
                if (pc == 0 && !is_static && !is_abstract) { conv = m; break; }
            }
            if (!conv) continue;
            /* v125: 鍙鐞?QuickSDK* 绫汇€倂124 瀹炴祴锛氶亶鍘嗗埌鍒殑绫绘椂杩涚▼浼氭锛?
               鎵€浠ヨ繖閲屾槑纭烦杩囷紝閬垮厤鍐嶆宕╁湪鏈煡绫讳笂銆?*/
            if (strstr(kn, "QuickSDK") == NULL) {
                oflog(@"CONC skip non-QuickSDK class %s", kn);
                continue;
            }
            candidates++;
            oflog(@"CONC candidate %s.onInitSuccess method=%p", kn, conv);

            /* v125: QuickSDK_cn_ios 瀹炴祴 statics=0锛屾病鏈夊崟渚嬪彲鐢?鈫?hook .ctor 鎶撳疄渚?*/
            if (strcmp(kn, "QuickSDK_cn_ios") == 0 && !g_qsdk_orig_ctor) {
                void *itc = NULL, *mc;
                while ((mc = cm(cls, &itc)) != NULL) {
                    const char *nmc = (const char *)mname(mc);
                    if (nmc && strcmp(nmc, ".ctor") == 0) {
                        g_qsdk_conc_method = conv;
                        if (OF_PatchMethod(mc, (void *)my_QSdkCtor, (void **)&g_qsdk_orig_ctor))
                            oflog(@"QSDK hooked .ctor orig=%p method=%p", g_qsdk_orig_ctor, conv);
                        else
                            oflog(@"QSDK patch .ctor FAILED");

                        /* v127: 钩子挂上后一直没再构造（qsdk_inst 恒为 0）
                           → 自己造一个实例：object_new(cls) + invoke(.ctor, obj) + invoke(onInitSuccess, obj) */
                        if (!g_qsdk_inst) {
                            // 先 object_new，再直接调“原始 .ctor”（绕过我们的钩子，避免构造途中就触发回调）
                            void *obj = of_qsdk_new_instance(cls, NULL, NULL);
                            if (obj) {
                                if (g_qsdk_orig_ctor) {
                                    g_qsdk_orig_ctor(obj);
                                    oflog(@"QSDK orig ctor returned");
                                }
                                g_qsdk_inst = obj;
                                void *exc2 = NULL;
                                of_qsdk_invoke_on(conv, obj, &exc2);
                                oflog(@"QSDK onInitSuccess invoked exc=%p", exc2);
                                if (!exc2) g_ql_done = 1;
                            }
                        }
                        break;
                    }
                }
            }

            /* v123: 鎵繖涓被鎵€鏈夈€屽紩鐢ㄧ被鍨嬨€嶉潤鎬佸瓧娈碉紙鎸夊瓧娈电被鍨嬭繃婊わ紝璇?static 鍊间笉宕╋級锛?
               璁板綍鍚嶅瓧涓庡璞＄被鍚嶏紱瀵硅薄绫诲悕绛変簬澹版槑绫伙紙鎴栧叾娲剧敓锛夋墠璋冪敤 */
            if (cfields && fname && fflags && fstatic && oclass && invoke) {
                typedef void *(*of_ftype_fn)(void *);
                typedef int (*of_ttype_fn)(void *);
                of_ftype_fn ftype = (of_ftype_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_type");
                of_ttype_fn ttype = (of_ttype_fn)dlsym(RTLD_DEFAULT, "il2cpp_type_get_type");

                int nstat = 0, nobj = 0;
                void *fit = NULL, *f;
                while ((f = cfields(cls, &fit)) != NULL) {
                    int ffl = fflags(f);
                    if (!(ffl & 0x0010)) continue;              /* static only */
                    const char *fn = (const char *)fname(f);
                    if (!fn) continue;
                    nstat++;

                    if (!ftype || !ttype) continue;
                    void *ft = ftype(f);
                    int tt = ft ? ttype(ft) : -1;
                    /* 鍙寮曠敤绫诲瀷锛欳LASS=0x12 OBJECT=0x1c SZARRAY=0x1d ARRAY=0x14 GENERICINST=0x15 */
                    if (tt != 0x12 && tt != 0x1c && tt != 0x1d && tt != 0x14 && tt != 0x15) continue;

                    unsigned char buf[16];
                    memset(buf, 0, sizeof(buf));
                    fstatic(f, buf);
                    void *obj = *(void **)buf;
                    uintptr_t iv = (uintptr_t)obj;
                    if (iv < 0x10000000ULL || (iv & 7)) continue;

                    void *oc = oclass(obj);
                    if (!oc) continue;
                    const char *okn = (const char *)cname(oc);
                    oflog(@"CONC  static %s.%s -> %p (%s)", kn, fn, obj, okn ? okn : "?");
                    if (!okn) continue;
                    nobj++;

                    if (strcmp(okn, kn) != 0) continue;

                    oflog(@"CONC  %s.%s -> %p  INVOKING", kn, fn, obj);
                    void *exc = NULL;
                    invoke(conv, obj, NULL, &exc);
                    oflog(@"CONC  invoked exc=%p", exc);
                    g_ql_done = 1;
                    return;
                }
                oflog(@"CONC  %s statics=%d matched=%d", kn, nstat, nobj);

                /* v124 diagnostic: 璇ョ被 .ctor 鐨?MethodInfo 涓庨鎸囬拡锛? 琛ㄧず杩樻病 JIT 缂栬瘧锛?*/
                {
                    void *it3 = NULL, *mm;
                    while ((mm = cm(cls, &it3)) != NULL) {
                        const char *nm3 = (const char *)mname(mm);
                        if (nm3 && strcmp(nm3, ".ctor") == 0) {
                            uintptr_t mp = 0;
                            memcpy(&mp, mm, sizeof(mp));
                            oflog(@"CONC  %s.ctor method=%p firstptr=0x%lx", kn, mm, (unsigned long)mp);
                            break;
                        }
                    }
                    oflog(@"CONC  %s ql_ctor_hits=%d", kn, g_ql_ctor_hits);
                }
            }
        }
    }
    oflog(@"CONC pass done candidates=%d qsdk_inst=%p", candidates, (void *)g_qsdk_inst);
    if (candidates == 0) oflog(@"CONC no concrete onInitSuccess(params=0) found");
    if (candidates > 0 && !g_ql_done) done = 0;   /* keep retrying: instance may appear later */
}

static void OF_FireQuickListener(void) {
    if (g_ql_done) return;
    if (!g_ql_self) return;
    if (!g_ql_init_method) return;

    typedef void *(*of_runtime_invoke_fn)(void *, void *, void **, void **);
    of_runtime_invoke_fn invoke = (of_runtime_invoke_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!invoke) { oflog(@"QL runtime_invoke missing"); return; }

    oflog(@"QL firing onInitSuccess(live=%p method=%p)", (void *)g_ql_self, g_ql_init_method);
    g_ql_done = 1;
    void *exc = NULL;
    invoke(g_ql_init_method, (void *)g_ql_self, NULL, &exc);
    oflog(@"QL fired (returned) exc=%p", exc);
}

static void OF_TryInvokeQuickListener(void) {
    static int done = 0;
    if (done) return;
    done = 1;

    fn_class_from_name cn = (fn_class_from_name)dlsym(RTLD_DEFAULT, "il2cpp_class_from_name");
    of_class_methods_fn cm = (of_class_methods_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    of_method_name_fn mname = (of_method_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    of_method_paramcount_fn mpc = (of_method_paramcount_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param_count");
    of_class_fields_fn cf = (of_class_fields_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    of_field_name_fn fname = (of_field_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    of_field_flags_fn fflags = (of_field_flags_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_flags");
    of_field_static_get_fn fget = (of_field_static_get_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    of_runtime_invoke_fn invoke = (of_runtime_invoke_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    of_obj_new_fn onew = (of_obj_new_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_new");
    if (!cn || !cm || !mname || !invoke) { oflog(@"QL missing il2cpp symbols"); return; }

    // find the class via the assembly walk (namespace unknown)
    typedef const void **(*of_domain_asms_fn)(void *, size_t *);
    of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    if (!asms || !imgFn || !cc || !cg || !cname) { oflog(@"QL walk unavailable"); return; }

    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    void *target = NULL;
    for (size_t i = 0; i < n && !target; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t k = cc(img);
        for (size_t j = 0; j < k; j++) {
            void *cls = cg(img, j);
            if (!cls) continue;
            const char *nm = (const char *)cname(cls);
            if (nm && strcmp(nm, "QuickListener") == 0) { target = cls; break; }
        }
    }
    if (!target) { oflog(@"QL class not found"); return; }

    // which overload do we want
    void *m0 = NULL, *m1 = NULL;
    void *it = NULL;
    void *m;
    while ((m = cm(target, &it)) != NULL) {
        const char *nm = mname(m);
        if (!nm) continue;
        if (strcmp(nm, "onInitSuccess") == 0) {
            uint32_t pc = mpc ? mpc(m) : 0;
            if (pc == 0) m0 = m;
            else if (pc == 1) m1 = m;
        } else {
            oflog(@"QL method %s", nm);
        }
    }
    oflog(@"QL onInitSuccess(0)=%p (1)=%p", m0, m1);

    // look for a static singleton of our own type
    void *inst = NULL;
    if (cf && fname && fflags && fget) {
        void *fit = NULL;
        void *f;
        while ((f = cf(target, &fit)) != NULL) {
            const char *fn = fname(f);
            int fl = fflags ? fflags(f) : 0;
            if ((fl & 0x10) == 0) continue;   // static only
            void *val = NULL;
            fget(f, &val);
            oflog(@"QL static field %s = %p", fn ? fn : "?", val);
            if (val && !inst) inst = val;
        }
    }

    if (!inst && onew) {
        inst = onew(target);
        oflog(@"QL created fresh instance %p", inst);
    }

    if (m0 && inst) {
        void *exc = NULL;
        invoke(m0, inst, NULL, &exc);
        oflog(@"QL invoked onInitSuccess() exc=%p", exc);
        g_sdk_invoked = 1;
    } else {
        oflog(@"QL cannot invoke m0=%p inst=%p", m0, inst);
    }
}

static int g_dump_lines = 0;

/* v131: 只读名字（不读值，之前读值必崩）—— 把 Init/Result/QuickSDK/SDKHandler 相关的
   类字段名和方法名打出来，用来找 /v2/system/init 响应应该带哪些字段。 */
static void OF_DumpClassMembers(void *k, const char *kn) {
    if (g_dump_lines > 400) return;
    oflog(@"SDKDUMP class %s", kn); g_dump_lines++;
    void *gfields = dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    void *fname2 = dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    if (gfields && fname2) {
        typedef void *(*of_cf_fn)(void *, void **);
        typedef const char *(*of_fnm_fn)(void *);
        void *fit = NULL, *f;
        while ((f = ((of_cf_fn)gfields)(k, &fit)) != NULL && g_dump_lines < 400) {
            const char *fnm = ((of_fnm_fn)fname2)(f);
            oflog(@"SDKDUMP   field %s", fnm ? fnm : "?"); g_dump_lines++;
        }
    }
    void *gmeth = dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    void *mnm = dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    if (gmeth && mnm) {
        typedef void *(*of_cm_fn)(void *, void **);
        typedef const char *(*of_mnm_fn)(void *);
        void *mit = NULL, *m2;
        while ((m2 = ((of_cm_fn)gmeth)(k, &mit)) != NULL && g_dump_lines < 400) {
            const char *mn2 = ((of_mnm_fn)mnm)(m2);
            oflog(@"SDKDUMP   method %s", mn2 ? mn2 : "?"); g_dump_lines++;
        }
    }
}

static void OF_FindSdkInit(void) {
    static int tries = 0;
    if (g_sdk_invoked) return;
    if (++tries > 60) return;

    of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_methods_fn cm = (of_class_methods_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    of_method_name_fn mname = (of_method_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    of_method_paramcount_fn mpc = (of_method_paramcount_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param_count");
    of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    if (!asms || !cc || !cg || !cm || !mname) return;

    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    if (!asmv || n == 0) return;

    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    if (!imgFn) return;

    static int reported = 0;
    for (size_t i = 0; i < n; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t cn2 = cc(img);
        for (size_t j = 0; j < cn2; j++) {
            void *k = cg(img, j);
            if (!k) continue;
            const char *kn = cname ? (const char *)cname(k) : NULL;
            if (!kn) continue;
            void *it = NULL;
            void *m;
            while ((m = cm(k, &it)) != NULL) {
                const char *mn2 = mname(m);
                if (!mn2) continue;
                if (strcmp(mn2, "onInitSuccess") == 0 || strcmp(mn2, "OnInitSuccess") == 0) {
                    uint32_t pc = mpc ? mpc(m) : 0;
                    /* v121: 鍏堝彇璇?鈥斺€?杩欎釜鏂规硶鏄?static 杩樻槸 instance锛屾湁娌℃湁鍙傛暟 */
                    typedef uint32_t (*of_mflags_fn)(void *, uint32_t *);
                    of_mflags_fn mfl = (of_mflags_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_flags");
                    uint32_t iflags = 0;
                    uint32_t fl = mfl ? mfl(m, &iflags) : 0xFFFFFFFF;
                    int is_static = (fl != 0xFFFFFFFF) && ((fl & 0x0010) != 0);
                    oflog(@"SDKINIT found %s.%s params=%u flags=0x%x static=%d iflags=0x%x method=%p",
                          kn, mn2, pc, fl, is_static, iflags, m);
                    if (!g_sdk_invoked && pc == 0) {
                        // evidence only: no call yet
                        g_sdk_invoked = 1;
                    }
                } else if (strstr(mn2, "InitSuccess") != NULL) {
                    if (reported < 12) { reported++; oflog(@"SDKINIT alt %s.%s", kn, mn2); }
                }
            }
            if (strstr(kn, "SDK") != NULL || strstr(kn, "Sdk") != NULL) {
                if (reported < 24) { reported++; oflog(@"SDKINIT class %s", kn); }
            }
            /* v147: 关掉 SDKDUMP（已经拿到类/字段/方法名；它每 tick 跑一次、每次几百行日志，纯拖慢） */
            if (0 && g_dump_lines < 400 &&
                (strstr(kn, "QuickSDK") != NULL || strcmp(kn, "SDKHandler") == 0 ||
                 strstr(kn, "InitResult") != NULL || strstr(kn, "InitResp") != NULL ||
                 strstr(kn, "InitData") != NULL || strstr(kn, "SystemInit") != NULL ||
                 strstr(kn, "InitInfo") != NULL || strstr(kn, "InitReq") != NULL)) {
                OF_DumpClassMembers(k, kn);
            }
        }
    }
}

static void OF_InstallIl2CppHooks(void) {
    if (g_il2cpp_ready) return;
    if (++g_il2cpp_tries > 40) return;

    fn_domain_get dg = (fn_domain_get)dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    fn_asm_open ao = (fn_asm_open)dlsym(RTLD_DEFAULT, "il2cpp_domain_assembly_open");
    fn_asm_image ai = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    fn_class_from_name cn = (fn_class_from_name)dlsym(RTLD_DEFAULT, "il2cpp_class_from_name");
    fn_method_from_name mn = (fn_method_from_name)dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
    if (!dg || !ao || !ai || !cn || !mn) {
        if (g_il2cpp_tries == 1)
            oflog(@"IL2CPP diag: missing symbols dg=%p ao=%p ai=%p cn=%p mn=%p", dg, ao, ai, cn, mn);
        return;
    }

    void *domain = dg();
    if (g_il2cpp_tries == 1)
        oflog(@"IL2CPP diag: domain=%p (dlsym ok dg=%p ao=%p ai=%p cn=%p mn=%p)", domain, dg, ao, ai, cn, mn);
    if (!domain) return;

    void *asmImg = ao(domain, "Assembly-CSharp");
    if (!asmImg) asmImg = ao(domain, "Assembly-CSharp.dll");
    if (g_il2cpp_tries == 1 || g_il2cpp_tries % 10 == 0)
        oflog(@"IL2CPP diag: assembly=%p", asmImg);
    if (!asmImg) return;

    void *image = ai(asmImg);
    if (!image) { if (g_il2cpp_tries % 10 == 0) oflog(@"IL2CPP diag: image null"); return; }

    void *tcpio = cn(image, "Inutan.Network", "TcpIO");
    if (g_il2cpp_tries == 1 || g_il2cpp_tries % 10 == 0)
        oflog(@"IL2CPP diag: TcpIO=%p", tcpio);
    if (!tcpio) {
        // fall back: try the TcpIO under a different namespace
        tcpio = cn(image, "", "TcpIO");
        if (tcpio) oflog(@"IL2CPP diag: TcpIO found without namespace");
        else return;
    }

    void *mWrite = mn(tcpio, "WriteData", 3);
    if (mWrite && !g_orig_WriteData) {
        if (OF_PatchMethod(mWrite, (void *)my_WriteData, (void **)&g_orig_WriteData))
            oflog(@"IL2CPP hooked TcpIO.WriteData orig=%p", g_orig_WriteData);
    }

    void *sess = cn(image, "Inutan.Network", "NetBaseSession");
    if (sess) {
        void *mEnq = mn(sess, "EnqueueSendMsg", 1);
        if (mEnq && !g_orig_Enqueue) {
            if (OF_PatchMethod(mEnq, (void *)my_Enqueue, (void **)&g_orig_Enqueue))
                oflog(@"IL2CPP hooked EnqueueSendMsg orig=%p", g_orig_Enqueue);
        }
    }

    if (g_orig_WriteData || g_orig_Enqueue) g_il2cpp_ready = 1;
}

// ---- loopback:80 -> 18881 forwarder (the SDK hard-codes http on port 80) ----
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

static void *OF_Port80Worker(void *arg) {
    int listenFd = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(listenFd, NULL, NULL);
        if (c < 0) { usleep(100000); continue; }
        int up = socket(AF_INET, SOCK_STREAM, 0);
        if (up < 0) { close(c); continue; }
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_len = sizeof(dst);
        dst.sin_family = AF_INET;
        dst.sin_port = htons(18881);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (syscall(SYS_connect, up, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
            close(up); close(c); continue;
        }
        // bidirectional splice
        char buf[4096];
        for (;;) {
            ssize_t n = read(c, buf, sizeof(buf));
            if (n <= 0) break;
            ssize_t off = 0;
            while (off < n) { ssize_t w = write(up, buf + off, n - off); if (w <= 0) break; off += w; }
        }
        close(up); close(c);
    }
    return NULL;
}

// ---- rewrite dead SDK hosts to the local mock ----
// ---- log NSURLSession traffic and failures ----
// ---- decide once and for all whether loopback HTTP works inside the sandbox ----
static void *OF_SelfTestWorker(void *arg) {
    (void)arg;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { oflog(@"SELFTEST socket errno=%d", errno); return NULL; }
    struct timeval tv = { 3, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_port = htons(18881);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (syscall(SYS_connect, fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        oflog(@"SELFTEST connect errno=%d", errno);
        close(fd);
        return NULL;
    }
    const char *req = "GET /gate_info HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n";
    write(fd, req, strlen(req));
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = 0; oflog(@"SELFTEST got %zd bytes: %.120s", n, buf); }
    else { oflog(@"SELFTEST read n=%zd errno=%d", n, errno); }
    close(fd);
    return NULL;
}

static void OF_SelfTestOne(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { oflog(@"SELFTEST%d socket errno=%d", port, errno); return; }
    struct timeval tv = { 3, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (syscall(SYS_connect, fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        oflog(@"SELFTEST%d connect errno=%d", port, errno);
        close(fd);
        return;
    }
    const char *req = "GET /gate_info HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n";
    write(fd, req, strlen(req));
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = 0; oflog(@"SELFTEST%d ok %.40s", port, buf); }
    else { oflog(@"SELFTEST%d read n=%zd errno=%d", port, n, errno); }
    close(fd);
}

static void *OF_SelfTestPorts(void *arg) {
    (void)arg;
    OF_SelfTestOne(18881);
    OF_SelfTestOne(18882);
    return NULL;
}

static void OF_SelfTestLoopback(void) {
    pthread_t th;
    pthread_create(&th, NULL, OF_SelfTestWorker, NULL);
    pthread_detach(th);
}

/* v129: 用 NSURLSession 自己请求一次本地 18882，看是不是「NSURLSession 在这进程里连不上 loopback」 */
static void OF_NSURLSelfTest(void) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSURL *u = [NSURL URLWithString:@"http://127.0.0.1:18882/v2/system/init"];
        NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:u];
        r.HTTPMethod = @"POST";
        r.HTTPBody = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
        r.timeoutInterval = 8;
        NSURLSessionDataTask *t = [[NSURLSession sharedSession] dataTaskWithRequest:r
            completionHandler:^(NSData *d, NSURLResponse *resp, NSError *err) {
                NSInteger code = [(NSHTTPURLResponse *)resp statusCode];
                NSString *body = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"";
                oflog(@"NSURLTEST code=%ld err=%@ len=%lu body=%.120@",
                      (long)code, err ? err.localizedDescription : @"(nil)", (unsigned long)d.length, body);
            }];
        [t resume];
    });
}

// ---- proxy diagnostics + bypass ----
#import <CFNetwork/CFProxySupport.h>

// ---- make sure every URL session runs in-process and immediately ----
// ---- NSURLProtocol that answers the SDK in-process (no sockets, no CFNetwork) ----
@interface OF_MockProtocol : NSURLProtocol
@end

@implementation OF_MockProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    NSString *u = [[request URL] absoluteString];
    if (u == nil) return NO;
    /* v128: 实测这个 NSURLProtocol 只会被 canInit 调用、startLoading 从不执行
       （日志只有 can-init，没有 POST），请求被截住 10 秒后 -1001 超时。
       而 18882 的本地 TCP 服务器自检是 200 OK，所以对它的请求直接放行。 */
    if ([u containsString:@"127.0.0.1:18882"] || [u containsString:@"localhost:18882"]) {
        oflog(@"MOCKPROTO bypass %@", u);
        return NO;
    }
    if ([u containsString:@"127.0.0.1"] || [u containsString:@"inutan.com"]) {
        oflog(@"MOCKPROTO can-init %@", u);
        return YES;
    }
    return NO;
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)startLoading {
    NSURLRequest *req = [self request];
    NSString *u = [[req URL] absoluteString];
    NSData *body = [req HTTPBody];
    NSString *bodyStr = @"";
    if ([body length] > 0) {
        bodyStr = [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding];
        if (!bodyStr) bodyStr = [body base64EncodedStringWithOptions:0];
    }
    oflog(@"MOCKPROTO %@ %@ body=%.600@", [req HTTPMethod], u, bodyStr ?: @"");

    NSString *json = @"{\"resultCode\":\"0\",\"msg\":\"success\",\"data\":{}}";
    NSData *data = [json dataUsingEncoding:NSUTF8StringEncoding];
    NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:[req URL]
                                                        statusCode:200
                                                       HTTPVersion:@"HTTP/1.1"
                                                      headerFields:@{@"Content-Type": @"application/json",
                                                                     @"Content-Length": @(data.length)}];
    [[self client] URLProtocol:self didReceiveResponse:resp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [[self client] URLProtocol:self didLoadData:data];
    [[self client] URLProtocolDidFinishLoading:self];
}

- (void)stopLoading {
}

@end

static void OF_InjectProtocolClass(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;

    Class cfgCls = [NSURLSessionConfiguration class];

    // protocolClasses getter: always include ours first
    Method getP = class_getInstanceMethod(cfgCls, @selector(protocolClasses));
    if (getP) {
        IMP orig = method_getImplementation(getP);
        typedef NSArray *(*pc_fn)(id, SEL);
        pc_fn origFn = (pc_fn)orig;
        method_setImplementation(getP, imp_implementationWithBlock(^NSArray *(id self_) {
            NSArray *base = origFn(self_, @selector(protocolClasses));
            NSMutableArray *arr = [NSMutableArray arrayWithObject:[OF_MockProtocol class]];
            for (id c in base) if (c != [OF_MockProtocol class]) [arr addObject:c];
            return arr;
        }));
    }

    // setProtocolClasses: keep ours in the list
    Method setP = class_getInstanceMethod(cfgCls, @selector(setProtocolClasses:));
    if (setP) {
        IMP orig = method_getImplementation(setP);
        typedef void (*sp_fn)(id, SEL, NSArray *);
        sp_fn origFn = (sp_fn)orig;
        method_setImplementation(setP, imp_implementationWithBlock(^(id self_, NSArray *list) {
            NSMutableArray *arr = [NSMutableArray arrayWithObject:[OF_MockProtocol class]];
            for (id c in list) if (c != [OF_MockProtocol class]) [arr addObject:c];
            origFn(self_, @selector(setProtocolClasses:), arr);
        }));
    }

    oflog(@"MOCKPROTO protocolClasses injection installed");
}

static void OF_InstallMockProtocol(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    /* v129: v128 放行 18882 后请求仍 -1001，且没有一条 MOCK82 conn 日志。
       先把 NSURLProtocol 注册与 protocolClasses 注入整个停掉，看 NSURLSession 本身能否走通。 */
    oflog(@"MOCKPROTO disabled (v129 self-test)");
}

static void OF_ForceForegroundSession(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;

    Class cfg = [NSURLSessionConfiguration class];

    // background configurations become ephemeral ones
    SEL bgSel = NSSelectorFromString(@"backgroundSessionConfigurationWithIdentifier:");
    Method bg = class_getClassMethod(cfg, bgSel);
    if (bg) {
        method_setImplementation(bg, imp_implementationWithBlock(^id(id self_, NSString *ident) {
            oflog(@"SESSWZ background config '%@' -> ephemeral", ident);
            return [NSURLSessionConfiguration ephemeralSessionConfiguration];
        }));
    }

    Method disc = class_getInstanceMethod(cfg, @selector(setDiscretionary:));
    if (disc) {
        method_setImplementation(disc, imp_implementationWithBlock(^(id self_, BOOL v) {
            if (v) oflog(@"SESSWZ discretionary suppressed");
        }));
    }

    Method waits = class_getInstanceMethod(cfg, @selector(setWaitsForConnectivity:));
    if (waits) {
        method_setImplementation(waits, imp_implementationWithBlock(^(id self_, BOOL v) {
            if (v) oflog(@"SESSWZ waitsForConnectivity suppressed");
        }));
    }

    oflog(@"SESSWZ foreground-only installed");
}

static void OF_LogProxySettings(void) {
    CFDictionaryRef d = CFNetworkCopySystemProxySettings();
    if (!d) { oflog(@"PROXY system settings: (null)"); return; }
    NSDictionary *ns = (__bridge_transfer NSDictionary *)d;
    NSMutableString *s = [NSMutableString string];
    for (id k in ns) [s appendFormat:@"%@=%@ ", k, ns[k]];
    oflog(@"PROXY system settings: %@", s);
}

// ---- minimal HTTP responder so we can see/answer the SDK request ourselves ----
static int OF_ReadHttp(int fd, char *out, int cap) {
    // peek first bytes without blocking forever
    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n <= 0) return 0;
    int total = (n < cap - 1) ? (int)n : cap - 1;
    memcpy(out, buf, total);
    out[total] = 0;

    // answer Expect: 100-continue so the client sends its body
    if (strcasestr(out, "Expect: 100-continue") != NULL) {
        const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
        write(fd, cont, strlen(cont));
        ssize_t m = read(fd, buf, sizeof(buf));
        if (m > 0) {
            int room = cap - 1 - total;
            int add = (m < room) ? (int)m : room;
            memcpy(out + total, buf, add);
            total += add;
            out[total] = 0;
        }
    }
    return total;
}

static void *OF_Mock82Worker(void *arg) {
    int fd = (int)(intptr_t)arg;
    oflog(@"MOCK82 conn fd=%d", fd);

    char req[8192];
    int n = OF_ReadHttp(fd, req, sizeof(req) - 1);
    oflog(@"MOCK82 bytes=%d", n);

    if (n > 0) {
        NSMutableString *head = [NSMutableString string];
        int lim = n < 400 ? n : 400;
        for (int i = 0; i < lim; i++) {
            unsigned char ch = (unsigned char)req[i];
            [head appendFormat:@"%c", (ch >= 32 && ch < 127) ? ch : '.'];
        }
        oflog(@"MOCK82 raw=%@", head);
    }

    const char *json = "{\"resultCode\":\"0\",\"msg\":\"success\",\"data\":{}}";
    NSMutableString *resp = [NSMutableString string];
    [resp appendString:@"HTTP/1.1 200 OK\r\n"];
    [resp appendString:@"Content-Type: application/json\r\n"];
    [resp appendFormat:@"Content-Length: %lu\r\n", (unsigned long)strlen(json)];
    [resp appendString:@"Connection: close\r\n\r\n"];
    [resp appendString:[NSString stringWithUTF8String:json]];
    const char *outStr = [resp UTF8String];
    write(fd, outStr, strlen(outStr));
    close(fd);
    return NULL;
}

static void *OF_Mock82Loop(void *arg) {
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) { usleep(50000); continue; }
        pthread_t th;
        pthread_create(&th, NULL, OF_Mock82Worker, (void *)(intptr_t)c);
        pthread_detach(th);
    }
    return NULL;
}

static void OF_StartMock82(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { oflog(@"MOCK82 socket errno=%d", errno); return; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_port = htons(18882);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { oflog(@"MOCK82 bind errno=%d", errno); close(fd); return; }
    if (listen(fd, 16) != 0) { oflog(@"MOCK82 listen errno=%d", errno); close(fd); return; }
    oflog(@"MOCK82 listening on 127.0.0.1:18882");
    pthread_t th;
    pthread_create(&th, NULL, OF_Mock82Loop, (void *)(intptr_t)fd);
    pthread_detach(th);
}

static void *OF_Mock82Loop6(void *arg) {
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) { usleep(50000); continue; }
        pthread_t th;
        pthread_create(&th, NULL, OF_Mock82Worker, (void *)(intptr_t)c);
        pthread_detach(th);
    }
    return NULL;
}

static void OF_StartMock82v6(void) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) { oflog(@"MOCK82v6 socket errno=%d", errno); return; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof(a));
    a.sin6_len = sizeof(a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(18882);
    a.sin6_addr = in6addr_loopback;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { oflog(@"MOCK82v6 bind errno=%d", errno); close(fd); return; }
    if (listen(fd, 16) != 0) { oflog(@"MOCK82v6 listen errno=%d", errno); close(fd); return; }
    oflog(@"MOCK82v6 listening on [::1]:18882");
    pthread_t th;
    pthread_create(&th, NULL, OF_Mock82Loop6, (void *)(intptr_t)fd);
    pthread_detach(th);
}

static void OF_KillProxy(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;

    // force every NSURLSessionConfiguration to have an empty proxy dictionary
    Class cfgCls = [NSURLSessionConfiguration class];

    Method setP = class_getInstanceMethod(cfgCls, @selector(setConnectionProxyDictionary:));
    if (setP) {
        method_setImplementation(setP, imp_implementationWithBlock(^(id self_, NSDictionary *d) {
            oflog(@"PROXY suppressed setConnectionProxyDictionary %@", d);
            // deliberately ignore the value
        }));
    }

    Method getP = class_getInstanceMethod(cfgCls, @selector(connectionProxyDictionary));
    if (getP) {
        method_setImplementation(getP, imp_implementationWithBlock(^NSDictionary *(id self_) {
            return @{};
        }));
    }

    oflog(@"PROXY bypass installed");
}

static const void *kOFMockTaskKey = &kOFMockTaskKey;

/* v130: NSURLSession 在这个进程里连 127.0.0.1 也超时（NSURLTEST 实证），
   干脆不经网络：dataTask 返回一个「标记过的」真实 task，并立刻回调 200 响应；
   resume 被 swizzle 后对标记 task 不做任何事（不会真的发请求）。 */
static void OF_SwizzleTaskResume(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    Class cls = [NSURLSessionTask class];
    SEL sel = @selector(resume);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { oflog(@"SESSWZ resume method missing"); return; }
    IMP orig = method_getImplementation(m);
    typedef void (*of_resume_fn)(id, SEL);
    of_resume_fn origFn = (of_resume_fn)orig;
    method_setImplementation(m, imp_implementationWithBlock(^(id self_) {
        if (objc_getAssociatedObject(self_, kOFMockTaskKey)) {
            return;
        }
        origFn(self_, sel);
    }));
    oflog(@"SESSWZ task-resume swizzled");
}

/* v133: 跟踪 SDK 在处理 init 响应时到底读了哪些 NSDictionary 的 key
   （只在 fake200 返回后的 3 秒窗口内记录，最多 400 条） */
static volatile int g_trace_dict = 0;
static volatile int g_trace_dict_n = 0;
static void OF_TraceDictArm(void) {
    g_trace_dict = 1;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ g_trace_dict = 0; });
}

static void OF_InstallDictTrace(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    int n = objc_getClassList(NULL, 0);
    Class *cls = (Class *)malloc(sizeof(Class) * (n + 1));
    if (!cls) return;
    n = objc_getClassList(cls, n);
    int swizzled = 0;
    for (int i = 0; i < n; i++) {
        Class c = cls[i];
        Class sc = c; int isDict = 0;
        while (sc) { if (sc == [NSDictionary class]) { isDict = 1; break; } sc = class_getSuperclass(sc); }
        if (!isDict) continue;
        SEL sels[2] = { @selector(objectForKey:), @selector(valueForKey:) };
        for (int k = 0; k < 2; k++) {
            SEL sel = sels[k];
            unsigned int mc = 0;
            Method *mlist = class_copyMethodList(c, &mc);
            for (unsigned int j = 0; j < mc; j++) {
                if (method_getName(mlist[j]) == sel) {
                    IMP orig = method_getImplementation(mlist[j]);
                    id (^blk)(id, SEL, id) = ^id(id self_, SEL s2, id key) {
                        static volatile int inTr = 0;
                        if (g_trace_dict && g_trace_dict_n < 400 && !inTr) {
                            inTr = 1;
                            g_trace_dict_n++;
                            NSString *ks = [key isKindOfClass:[NSString class]] ? (NSString *)key : [key description];
                            oflog(@"DICTKEY %s %@", class_getName(c), ks);
                            inTr = 0;
                        }
                        return ((id (*)(id, SEL, id))orig)(self_, s2, key);
                    };
                    method_setImplementation(mlist[j], imp_implementationWithBlock(blk));
                    swizzled++;
                    break;
                }
            }
            if (mlist) free(mlist);
        }
    }
    free(cls);
    oflog(@"DICTTRACE installed on %d methods", swizzled);
}

/* v139: 探针 —— UnityWebRequest 走的是哪条 NSURLSession API？（我们只 swizzle 了
   dataTaskWithRequest:completionHandler:，dispatch 的请求不在其中） */
static const char *OF_EarlyDispatchBody(const char *path);
static void OF_SwizzleOneURLAPI(Class cls, SEL sel, const char *tag, int nargs) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    IMP orig = method_getImplementation(m);
    if (nargs == 3) {
        /* imp_implementationWithBlock 的 block 形参不含 SEL：第一个是 self，其后是方法实参 */
        id (^blk)(id, id) = ^id(id s, id arg) {
            if ([arg isKindOfClass:[NSURLRequest class]]) {
                NSURLRequest *rq = (NSURLRequest *)arg;
                NSString *u = [[rq URL] absoluteString];
                if (u && [u containsString:@"inutan.com"]) {
                    oflog(@"UWRAPI %s %@", tag, u);
                    /* v142: UnityWebRequest 走的是 dataTaskWithRequest:（delegate 版）。
                       把主机换成 127.0.0.1 保留端口，直接连本地 dispatch mock，绕开系统解析。 */
                    NSURLComponents *c = [NSURLComponents componentsWithURL:[rq URL] resolvingAgainstBaseURL:NO];
                    if (c) {
                        if (c.port == nil) c.port = @18882;
                        c.host = @"127.0.0.1";
                        c.scheme = @"http";
                        NSURL *nu = [c URL];
                        if (nu) {
                            NSMutableURLRequest *m2 = [rq mutableCopy];
                            [m2 setURL:nu];
                            oflog(@"UWRAPI rewrite -> %@", [nu absoluteString]);
                            /* v144: NSURLSession 在这个进程里连 loopback 也超时（v129 NSURLTEST 实证）。
                               改为进程内直接喂响应：建 task、标记让 resume 空操作，
                               再把 EARLYDISP 的 JSON 通过 session 的 delegate 回调送进去。 */
                            NSURLSessionDataTask *task = ((id (*)(id, SEL, id))orig)(s, sel, m2);
                            if (task) {
                                const char *cb = OF_EarlyDispatchBody([[nu path] UTF8String]);
                                NSData *body = [NSData dataWithBytes:cb length:strlen(cb)];
                                NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc]
                                    initWithURL:nu statusCode:200 HTTPVersion:@"HTTP/1.1"
                                    headerFields:@{@"Content-Type": @"application/json"}];
                                objc_setAssociatedObject(task, kOFMockTaskKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                                id del = [s delegate];
                                oflog(@"UWRAPI delegate %@ resp=%d data=%d done=%d",
                                      del ? NSStringFromClass([del class]) : @"(nil)",
                                      (int)[del respondsToSelector:@selector(URLSession:dataTask:didReceiveResponse:completionHandler:)],
                                      (int)[del respondsToSelector:@selector(URLSession:dataTask:didReceiveData:)],
                                      (int)[del respondsToSelector:@selector(URLSession:task:didCompleteWithError:)]);
                                dispatch_async(dispatch_get_main_queue(), ^{
                                    if ([del respondsToSelector:@selector(URLSession:dataTask:didReceiveResponse:completionHandler:)]) {
                                        [(id<NSURLSessionDataDelegate>)del URLSession:s dataTask:task didReceiveResponse:resp
                                            completionHandler:^(NSURLSessionResponseDisposition d) {}];
                                    }
                                    if ([del respondsToSelector:@selector(URLSession:dataTask:didReceiveData:)]) {
                                        [(id<NSURLSessionDataDelegate>)del URLSession:s dataTask:task didReceiveData:body];
                                    }
                                    if ([del respondsToSelector:@selector(URLSession:task:didCompleteWithError:)]) {
                                        [(id<NSURLSessionTaskDelegate>)del URLSession:s task:task didCompleteWithError:nil];
                                    }
                                });
                                oflog(@"UWRAPI fake-resp %@ len=%lu", [nu absoluteString], (unsigned long)body.length);
                                return task;
                            }
                            return ((id (*)(id, SEL, id))orig)(s, sel, m2);
                        }
                    }
                }
            } else if ([arg isKindOfClass:[NSURL class]]) {
                NSString *u = [arg absoluteString];
                if (u && [u containsString:@"inutan.com"]) {
                    oflog(@"UWRAPI %s %@", tag, u);
                    NSURLComponents *c = [NSURLComponents componentsWithURL:(NSURL *)arg resolvingAgainstBaseURL:NO];
                    if (c) {
                        if (c.port == nil) c.port = @18882;
                        c.host = @"127.0.0.1";
                        c.scheme = @"http";
                        NSURL *nu = [c URL];
                        if (nu) {
                            oflog(@"UWRAPI rewrite -> %@", [nu absoluteString]);
                            return ((id (*)(id, SEL, id))orig)(s, sel, nu);
                        }
                    }
                }
            }
            return ((id (*)(id, SEL, id))orig)(s, sel, arg);
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
    } else if (nargs == 5) {
        id (^blk)(id, id, id, id) = ^id(id s, id a1, id a2, id a3) {
            NSString *u = nil;
            if ([a1 isKindOfClass:[NSURLRequest class]]) u = [[a1 URL] absoluteString];
            if (u && ([u containsString:@"dsp-prod"] || [u containsString:@"inutan.com"]))
                oflog(@"UWRAPI %s %@", tag, u);
            return ((id (*)(id, SEL, id, id, id))orig)(s, sel, a1, a2, a3);
        };
        method_setImplementation(m, imp_implementationWithBlock(blk));
    }
}

static void OF_ProbeUnityWebRequestAPIs(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    Class c = [NSURLSession class];
    OF_SwizzleOneURLAPI(c, @selector(dataTaskWithRequest:), "dataTaskWithRequest:", 3);
    OF_SwizzleOneURLAPI(c, @selector(dataTaskWithURL:), "dataTaskWithURL:", 3);
    OF_SwizzleOneURLAPI(c, @selector(uploadTaskWithRequest:fromData:completionHandler:),
                        "uploadTaskWithRequest:fromData:completionHandler:", 5);
    OF_SwizzleOneURLAPI(c, @selector(uploadTaskWithRequest:fromFile:completionHandler:),
                        "uploadTaskWithRequest:fromFile:completionHandler:", 5);
    oflog(@"UWRAPI probe installed");
}

static void OF_SwizzleSession(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;

    Class cls = [NSURLSession class];
    SEL sel = @selector(dataTaskWithRequest:completionHandler:);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { oflog(@"SESSWZ method missing"); return; }

    IMP orig = method_getImplementation(m);
    typedef NSURLSessionDataTask *(*of_dt_fn)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *));
    of_dt_fn origFn = (of_dt_fn)orig;

    id (^block)(id, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)) =
    ^id(id self_, NSURLRequest *req, void (^cb)(NSData *, NSURLResponse *, NSError *)) {
        NSString *u = [[req URL] absoluteString];
        NSURLSessionConfiguration *cfg2 = [self_ configuration];
        oflog(@"SESSWZ task %@ %@ cls=%@ disc=%d timeout=%.0f", [req HTTPMethod], u,
              NSStringFromClass([cfg2 class]), (int)[cfg2 isDiscretionary], [cfg2 timeoutIntervalForRequest]);

        void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
            if (!err) OF_TraceDictArm();
            if (err) {
                oflog(@"SESSWZ error %@ code=%ld domain=%@", u, (long)[err code], [err domain]);
            } else {
                NSInteger code = [(NSHTTPURLResponse *)resp statusCode];
                oflog(@"SESSWZ done %@ status=%ld bytes=%lu", u, (long)code, (unsigned long)[data length]);
                if ([data length] > 0 && [data length] < 512) {
                    NSString *body = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
                    if (body) oflog(@"SESSWZ body %@", body);
                }
            }
            if (cb) cb(data, resp, err);
        };
        /* v130: 不经网络直接回调 —— 只要目标是我们拦截的 SDK init 地址 */
        if ([u containsString:@"/v2/system/init"] &&
            ([u containsString:@"127.0.0.1:18882"] || [u containsString:@"inutan.com"])) {
            NSURLSessionDataTask *task = origFn(self_, sel, req, wrapped);
            objc_setAssociatedObject(task, kOFMockTaskKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            /* v132: 原生 SDK 里有个 makeDic_resultCode:resultMsg:resultSeq: 的构造器，
               说明响应顶层字段可能是 resultCode / resultMsg / resultSeq；先都带上。 */
            NSData *data = [@"{\"resultCode\":\"0\",\"msg\":\"success\",\"resultMsg\":\"success\",\"resultSeq\":\"1\",\"result\":\"true\",\"data\":{}}" dataUsingEncoding:NSUTF8StringEncoding];
            NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:[req URL]
                                                                 statusCode:200
                                                                HTTPVersion:@"HTTP/1.1"
                                                               headerFields:@{@"Content-Type": @"application/json"}];
            oflog(@"SESSWZ fake200 %@ len=%lu", u, (unsigned long)data.length);
            dispatch_async(dispatch_get_main_queue(), ^{ wrapped(data, resp, nil); });
            return task;
        }
        /* v148: Nekotan 账号登录请求（/v2/user/loginByName）——原服务器已关，直接给一个成功响应 */
        if ([u containsString:@"/v2/user/loginByName"] &&
            ([u containsString:@"127.0.0.1:18882"] || [u containsString:@"inutan.com"])) {
            NSURLSessionDataTask *task = origFn(self_, sel, req, wrapped);
            objc_setAssociatedObject(task, kOFMockTaskKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            NSString *body = @"{\"resultCode\":\"0\",\"msg\":\"success\",\"resultMsg\":\"success\",\"resultSeq\":\"1\",\"result\":\"true\","
                             @"\"uid\":\"100001\",\"username\":\"1\",\"userName\":\"1\",\"token\":\"mocktoken\",\"userToken\":\"mocktoken\",\"authToken\":\"mocktoken\",\"timeleft\":\"-1\","
                             @"\"isBindPhone\":true,\"isbindPhone\":true,\"phone\":\"13800138000\","
                             @"\"data\":{\"uid\":\"100001\",\"userId\":\"100001\",\"userName\":\"1\",\"nickname\":\"1\",\"token\":\"mocktoken\","
                             @"\"sdkUid\":\"100001\",\"sdkToken\":\"mocktoken\",\"channelId\":\"8888\",\"accountType\":\"8888\","
                             @"\"isBindPhone\":true,\"isbindPhone\":true,\"phone\":\"13800138000\"}}";
            NSData *data = [body dataUsingEncoding:NSUTF8StringEncoding];
            NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:[req URL]
                                                                 statusCode:200
                                                                HTTPVersion:@"HTTP/1.1"
                                                               headerFields:@{@"Content-Type": @"application/json"}];
            oflog(@"SESSWZ fake-login %@ len=%lu", u, (unsigned long)data.length);
            dispatch_async(dispatch_get_main_queue(), ^{ wrapped(data, resp, nil); });
            return task;
        }
        /* v150: 其它 /v2/ 接口（user/sendCode、auth/bindPhone 等）——原服务器已关，统一回成功 */
        if ([u containsString:@"/v2/"] &&
            ([u containsString:@"127.0.0.1:18882"] || [u containsString:@"inutan.com"])) {
            NSURLSessionDataTask *task = origFn(self_, sel, req, wrapped);
            objc_setAssociatedObject(task, kOFMockTaskKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            NSData *data = [@"{\"resultCode\":\"0\",\"msg\":\"success\",\"resultMsg\":\"success\",\"resultSeq\":\"1\",\"result\":\"true\",\"uid\":\"100001\",\"username\":\"1\",\"userName\":\"1\",\"token\":\"mocktoken\",\"userToken\":\"mocktoken\",\"authToken\":\"mocktoken\",\"timeleft\":\"-1\",\"isBindPhone\":true,\"isbindPhone\":true,\"phone\":\"13800138000\",\"data\":{\"uid\":\"100001\",\"userId\":\"100001\",\"userName\":\"1\",\"username\":\"1\",\"nickname\":\"1\",\"token\":\"mocktoken\",\"userToken\":\"mocktoken\",\"authToken\":\"mocktoken\",\"timeleft\":\"-1\",\"sdkUid\":\"100001\",\"sdkToken\":\"mocktoken\",\"channelId\":\"8888\",\"accountType\":\"8888\",\"isBindPhone\":true,\"isbindPhone\":true,\"phone\":\"13800138000\"}}" dataUsingEncoding:NSUTF8StringEncoding];
            NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:[req URL]
                                                                 statusCode:200
                                                                HTTPVersion:@"HTTP/1.1"
                                                               headerFields:@{@"Content-Type": @"application/json"}];
            oflog(@"SESSWZ fake-v2 %@ len=%lu", u, (unsigned long)data.length);
            dispatch_async(dispatch_get_main_queue(), ^{ wrapped(data, resp, nil); });
            return task;
        }
        return origFn(self_, sel, req, wrapped);
    };
    method_setImplementation(m, imp_implementationWithBlock(block));
    oflog(@"SESSWZ installed");
}

static void OF_SwizzleURL(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;

    Class cls = [NSURL class];
    SEL sel = @selector(URLWithString:);
    Method m = class_getClassMethod(cls, sel);
    if (!m) { oflog(@"URLSWZ class_getClassMethod failed"); return; }

    IMP orig = method_getImplementation(m);
    typedef NSURL *(*of_url_fn)(id, SEL, NSString *);
    of_url_fn origFn = (of_url_fn)orig;

    id (^block)(id, NSString *) = ^id(id self_, NSString *s) {
        if ([s isKindOfClass:[NSString class]] &&
            ([s containsString:@"sdkapi-of.inutan.com"] ||
             [s containsString:@"dsp-prod-of.inutan.com"] ||
             [s containsString:@"dsp-global-of.inutan.com"])) {
            NSRange r = [s rangeOfString:@"//"];
            NSRange sub = [s rangeOfString:@"inutan.com"];
            if (r.location != NSNotFound && sub.location != NSNotFound) {
                NSUInteger start = r.location + r.length;
                NSUInteger end = sub.location + sub.length;
                NSString *tail = [s substringFromIndex:end];
                NSString *rewritten = nil;
                if ([tail hasPrefix:@":"] && tail.length > 1) {
                    /* 带端口的 URL（如 dsp-prod-of.inutan.com:18881）只换主机、保留端口，
                       否则会拼出 http://127.0.0.1:18882:18881/... 这种无效地址 */
                    rewritten = [NSString stringWithFormat:@"http://127.0.0.1%@", tail];
                } else {
                    rewritten = [NSString stringWithFormat:@"http://127.0.0.1:18882%@", tail];
                }
                oflog(@"URLSWZ %@ -> %@", s, rewritten);
                return origFn(self_, @selector(URLWithString:), rewritten);
            }
        }
        return origFn(self_, @selector(URLWithString:), s);
    };
    IMP newImp = imp_implementationWithBlock(block);
    method_setImplementation(m, newImp);
    oflog(@"URLSWZ installed on +[NSURL URLWithString:]");
}

static void OF_StartPort80Forwarder(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { oflog(@"PORT80 socket failed errno=%d", errno); return; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_port = htons(80);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        oflog(@"PORT80 bind failed errno=%d", errno);
        close(fd);
        return;
    }
    if (listen(fd, 16) != 0) { oflog(@"PORT80 listen failed errno=%d", errno); close(fd); return; }
    oflog(@"PORT80 forwarder listening on 127.0.0.1:80 -> 18881");
    pthread_t th;
    pthread_create(&th, NULL, OF_Port80Worker, (void *)(intptr_t)fd);
    pthread_detach(th);
}

static void OF_DrainSendRing(void) {
    while (g_ring_r != g_ring_w) {
        int idx = g_ring_r & (OF_RING - 1);
        OFSendRec *r = &g_ring[idx];
        char hex[3 * 21];
        memset(hex, 0, sizeof(hex));
        size_t n = r->len < 20 ? r->len : 20;
        for (size_t i = 0; i < n; i++) snprintf(hex + i * 3, 4, "%02x ", r->head[i]);

        Dl_info i0, i1;
        const char *s0 = "?", *s1 = "?";
        if (dladdr(r->ra0, &i0) && i0.dli_sname) s0 = i0.dli_sname;
        if (dladdr(r->ra1, &i1) && i1.dli_sname) s1 = i1.dli_sname;

        oflog(@"SENDREC fd=%d len=%zu %s ra0=%p(%s) ra1=%p(%s)",
              r->fd, r->len, hex, r->ra0, s0, r->ra1, s1);

        if (r->full_len > 0) {
            const unsigned char *fp = (const unsigned char *)r->full;
            size_t total = r->full_len;
            size_t shown = total < 384 ? total : 384;
            for (size_t off = 0; off < shown; off += 96) {
                size_t chunk = (shown - off) < 96 ? (shown - off) : 96;
                char *buf = (char *)malloc(chunk * 2 + 1);
                if (!buf) break;
                for (size_t i = 0; i < chunk; i++)
                    snprintf(buf + i * 2, 3, "%02x", fp[off + i]);
                buf[chunk * 2] = 0;
                oflog(@"PKT off=%zu/%zu %s", off, total, buf);
                free(buf);
            }
        }
        g_ring_r = g_ring_r + 1;
    }
}

static int my_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (!addr || addr->sa_family != AF_INET)
        return (int)syscall(SYS_connect, fd, addr, len);

    struct sockaddr_in sin;
    memcpy(&sin, addr, sizeof(sin));
    uint32_t ip = ntohl(sin.sin_addr.s_addr);
    int port = ntohs(sin.sin_port);

    int is_loop = (ip == 0x7F000001u);
    if (port == OF_GATE_PORT) {
        struct sockaddr_in redir;
        memset(&redir, 0, sizeof(redir));
        redir.sin_len = (uint8_t)sizeof(redir);
        redir.sin_family = AF_INET;
        redir.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        redir.sin_port = htons(OF_LOCAL_GATE);
        g_gate_redir++;
            if (g_stack_log < 6) {
                g_stack_log++;
                void *ra0 = __builtin_return_address(0);
                void *ra1 = __builtin_return_address(1);
                void *ra2 = __builtin_return_address(2);
                void *ra3 = __builtin_return_address(3);
                Dl_info d0, d1, d2, d3;
                const char *s0 = "?", *s1 = "?", *s2 = "?", *s3 = "?";
                if (dladdr(ra0, &d0) && d0.dli_sname) s0 = d0.dli_sname;
                if (dladdr(ra1, &d1) && d1.dli_sname) s1 = d1.dli_sname;
                if (dladdr(ra2, &d2) && d2.dli_sname) s2 = d2.dli_sname;
                if (dladdr(ra3, &d3) && d3.dli_sname) s3 = d3.dli_sname;
                {
                void *btbuf[16];
                int nbt = backtrace(btbuf, 16);
                NSMutableString *line = [NSMutableString stringWithFormat:@"OFGATEBT n=%d", nbt];
                for (int bi = 0; bi < nbt; bi++) {
                    [line appendFormat:@" 0x%lx", (unsigned long)(uintptr_t)btbuf[bi]];
                }
                oflog(@"%@", line);
            }
            if (0) oflog(@"GATESTACK fbase=%p %p(%s) <- %p(%s) <- %p(%s) <- %p(%s)", (void *)d0.dli_fbase,
                      ra0, s0, ra1, s1, ra2, s2, ra3, s3);
            }
        oflog(@"GATE redirect %d.%d.%d.%d:%d -> 127.0.0.1:%d",
              (int)(ip >> 24), (int)((ip >> 16) & 0xFF), (int)((ip >> 8) & 0xFF), (int)(ip & 0xFF),
              port, OF_LOCAL_GATE);
        return (int)syscall(SYS_connect, fd, (struct sockaddr *)&redir, sizeof(redir));
    }


    if ((ip == OF_DISPATCH_IP && (port == 80 || port == 443)) ||
        (ip == OF_CHECK_IP && port == 80) ||
        (is_loop && (port == 80 || port == 443))) {
        struct sockaddr_in redir;
        memset(&redir, 0, sizeof(redir));
        redir.sin_len = (uint8_t)sizeof(redir);
        redir.sin_family = AF_INET;
        redir.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        redir.sin_port = htons(18881);
        g_conn_redir++;
        if (g_conn_log < 60) {
            g_conn_log++;
            oflog(@"CONN redirect %d.%d.%d.%d:80 -> 127.0.0.1:18881",
                  (int)(ip >> 24), (int)((ip >> 16) & 0xFF), (int)((ip >> 8) & 0xFF), (int)(ip & 0xFF));
        }
        return (int)syscall(SYS_connect, fd, (struct sockaddr *)&redir, sizeof(redir));
    }

    if (g_conn_log < 120) {
        g_conn_log++;
        oflog(@"CONN open %d.%d.%d.%d:%d",
              (int)(ip >> 24), (int)((ip >> 16) & 0xFF), (int)((ip >> 8) & 0xFF), (int)(ip & 0xFF), port);
    }
    return (int)syscall(SYS_connect, fd, addr, len);
}
DYLD_INTERPOSE(my_getaddrinfo, getaddrinfo)
DYLD_INTERPOSE(my_gethostbyname, gethostbyname)
// Network.framework uses connectx() instead of connect(); intercept it too so the
// hard-coded dispatch host still lands on our local mock.
// Capture whatever the engine writes to stdout/stderr (Unity log, YooAsset errors).
static int g_cap_fd = -1;
static ssize_t my_write(int fd, const void *buf, size_t n) {
    if ((fd == 1 || fd == 2) && g_cap_fd >= 0 && buf && n > 0) {
        (void)syscall(SYS_write, g_cap_fd, buf, n);
    }
    return (ssize_t)syscall(SYS_write, fd, buf, n);
}

static volatile int g_send_log = 0;

static void OF_DumpBytes(const char *what, int fd, const void *buf, size_t len) {
    if (!buf || len == 0 || g_send_log >= 60) return;
    char hex[3 * 25];
    memset(hex, 0, sizeof(hex));
    size_t n = len < 24 ? len : 24;
    for (size_t i = 0; i < n; i++)
        snprintf(hex + i * 3, 4, "%02x ", ((const unsigned char *)buf)[i]);
    g_send_log++;
    oflog(@"%s fd=%d len=%zu %s", what, fd, len, hex);
}

static ssize_t my_sendto(int fd, const void *buf, size_t len, int flags,
                         const struct sockaddr *to, socklen_t tolen) {
    OF_DumpBytes("SENDTO", fd, buf, len);
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, to, tolen);
}

static ssize_t my_write_probe(int fd, const void *buf, size_t len) {
    if (fd > 2) OF_DumpBytes("WRITE", fd, buf, len);
    return (ssize_t)syscall(SYS_write, fd, buf, len);
}

static int my_connectx(int fd, const sa_endpoints_t *eps, sae_associd_t associd,
                       unsigned int flags, const struct iovec *iov, unsigned int iovcnt,
                       size_t *len, sae_connid_t *connid) {
    typedef int (*of_cx_fn)(int, const sa_endpoints_t *, sae_associd_t, unsigned int,
                            const struct iovec *, unsigned int, size_t *, sae_connid_t *);
    static of_cx_fn real_cx = NULL;
    if (!real_cx) real_cx = (of_cx_fn)dlsym(RTLD_NEXT, "connectx");

    if (!real_cx) return -1;
    if (!eps || !eps->sae_dstaddr || eps->sae_dstaddr->sa_family != AF_INET) {
        // IPv6 / unix sockets / anything else: hand it to the real implementation.
        if (g_conn_log < 60) { g_conn_log++; oflog(@"CONNX passthru (non-IPv4)"); }
        return real_cx(fd, eps, associd, flags, iov, iovcnt, len, connid);
    }

    struct sockaddr_in sin;
    memcpy(&sin, eps->sae_dstaddr, sizeof(sin));
    uint32_t ip = ntohl(sin.sin_addr.s_addr);
    int port = ntohs(sin.sin_port);
    int is_loop = (ip == 0x7F000001u);

    struct sockaddr_in redir;
    uint16_t newPort = 0;

    if (port == OF_GATE_PORT) {
        newPort = OF_LOCAL_GATE;
    } else if ((ip == OF_DISPATCH_IP && (port == 80 || port == 443)) ||
               (ip == OF_CHECK_IP && port == 80) ||
               (is_loop && (port == 80 || port == 443))) {
        newPort = 18881;
    }

    if (newPort == 0) {
        if (g_conn_log < 60) {
            g_conn_log++;
            oflog(@"CONNX passthru %d.%d.%d.%d:%d",
                  (int)(ip >> 24), (int)((ip >> 16) & 0xFF), (int)((ip >> 8) & 0xFF), (int)(ip & 0xFF), port);
        }
        return real_cx(fd, eps, associd, flags, iov, iovcnt, len, connid);
    }

    memset(&redir, 0, sizeof(redir));
    redir.sin_len = (uint8_t)sizeof(redir);
    redir.sin_family = AF_INET;
    redir.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    redir.sin_port = htons(newPort);

    sa_endpoints_t newEps = *eps;
    newEps.sae_dstaddr = (const struct sockaddr *)&redir;
    newEps.sae_dstaddrlen = sizeof(redir);

    if (newPort == OF_LOCAL_GATE) g_gate_redir++; else g_conn_redir++;
    if (g_conn_log < 60) {
        g_conn_log++;
        oflog(@"CONNX redirect %d.%d.%d.%d:%d -> 127.0.0.1:%d",
              (int)(ip >> 24), (int)((ip >> 16) & 0xFF), (int)((ip >> 8) & 0xFF), (int)(ip & 0xFF),
              port, newPort);
    }
    return real_cx(fd, &newEps, associd, flags, iov, iovcnt, len, connid);
}

DYLD_INTERPOSE(my_connectx, connectx)
DYLD_INTERPOSE(my_reach_flags, SCNetworkReachabilityGetFlags)
DYLD_INTERPOSE(my_send, send)
// DYLD_INTERPOSE(my_sendto_hook, sendto)  // crashes at startup
// DYLD_INTERPOSE(my_write_hook, write)  // crashes at startup
// DYLD_INTERPOSE(my_sendto, sendto)  // removed: crashed the app at startup
// DYLD_INTERPOSE(my_write_probe, write)  // removed: crashed the app at startup
DYLD_INTERPOSE(my_connect, connect)

// ---------------------------------------------------------------- log overlay
static NSString *TailOfFile(NSString *path, NSUInteger lines) {
    NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!text) return @"";
    NSArray *parts = [text componentsSeparatedByString:@"\n"];
    if (parts.count <= lines) return text;
    return [[parts subarrayWithRange:NSMakeRange(parts.count - lines, lines)] componentsJoinedByString:@"\n"];
}

// overlay as a subview of the game window: does not steal key-window focus and
// inherits the game's orientation automatically.
@interface OFLogView : UIView
@property (nonatomic, strong) UITextView *text;
@property (nonatomic, strong) UILabel *title;
@property (nonatomic, strong) NSDate *started;
@property (nonatomic, strong) NSTimer *timer;
@end

@implementation OFLogView
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (!self) return nil;
    self.backgroundColor = [UIColor colorWithWhite:0.04 alpha:0.95];
    self.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;

    _title = [[UILabel alloc] initWithFrame:CGRectMake(16, 46, frame.size.width - 32, 32)];
    _title.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    _title.numberOfLines = 2;
    _title.font = [UIFont boldSystemFontOfSize:13];
    _title.textColor = [UIColor colorWithRed:0.45 green:1.0 blue:0.65 alpha:1.0];
    _title.text = @"OverField local server starting...";
    [self addSubview:_title];

    _text = [[UITextView alloc] initWithFrame:CGRectMake(10, 82, frame.size.width - 20, frame.size.height - 132)];
    _text.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _text.editable = NO; _text.selectable = NO;
    _text.backgroundColor = [UIColor clearColor];
    _text.textColor = [UIColor colorWithWhite:0.88 alpha:1.0];
    UIFont *mono = [UIFont fontWithName:@"Menlo" size:9];
    _text.font = mono ? mono : [UIFont systemFontOfSize:9];
    [self addSubview:_text];

    UILabel *hint = [[UILabel alloc] initWithFrame:CGRectMake(16, frame.size.height - 34, frame.size.width - 32, 24)];
    hint.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleTopMargin;
    hint.text = @"tap to close, auto-close in 12s";
    hint.textAlignment = NSTextAlignmentCenter;
    hint.textColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    hint.font = [UIFont systemFontOfSize:10];
    [self addSubview:hint];

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(close)];
    [self addGestureRecognizer:tap];

    _started = [NSDate date];
    _timer = [NSTimer scheduledTimerWithTimeInterval:0.7 target:self selector:@selector(refresh) userInfo:nil repeats:YES];
    return self;
}

- (void)refresh {
    self.text.text = [NSString stringWithFormat:@"%@\n\n---- server ----\n%@",
                      TailOfFile(gMainLog, 5), TailOfFile(gPyLog, 18)];
    if (self.text.text.length > 1) [self.text scrollRangeToVisible:NSMakeRange(self.text.text.length - 1, 1)];
    NSTimeInterval elapsed = -[self.started timeIntervalSinceNow];
    BOOL ready = [self.text.text containsString:@"tcp gateway listening"] ||
                 [self.text.text containsString:@"control panel:"];
    if ((ready && elapsed > 5) || elapsed > 12) [self close];
}

- (void)close {
    [self.timer invalidate]; self.timer = nil;
    [UIView animateWithDuration:0.25 animations:^{ self.alpha = 0; } completion:^(BOOL ok) { [self removeFromSuperview]; }];
}
@end

static UIWindow *GameWindow(void) {
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        for (UIWindow *w in ((UIWindowScene *)s).windows) {
            if (w.rootViewController) return w;
        }
    }
    return [UIApplication sharedApplication].keyWindow;
}

static void ShowOverlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *host = GameWindow();
        if (!host) { return; }
        OFLogView *v = [[OFLogView alloc] initWithFrame:host.bounds];
        [host addSubview:v];
        oflog(@"overlay attached (host=%@)", NSStringFromClass([host class]));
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
        g_py = py;
        g_py_run = py_run;
        g_gil_ensure = (void *(*)(void))dlsym(py, "PyGILState_Ensure");
        g_gil_release = (void (*)(void *))dlsym(py, "PyGILState_Release");
        oflog(@"py gil helpers: ensure=%p release=%p", (void *)g_gil_ensure, (void *)g_gil_release);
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
        ResolveNextSymbols();

        py_init();
        if (py_ver) oflog(@"python %s", py_ver());

        py_run("import os,sys\n"
               "_p=os.path.join(os.environ['OF_DOCS'],'ofhost-py.log')\n"
               "_f=open(_p,'a',buffering=1,encoding='utf-8',errors='replace')\n"
               "import os as _os\n"
               "_rel='Assets/ResBundle/CodePatch/iOS/Assembly-CSharp.patch.bytes'\n"
               "_cands=[os.environ['OF_DOCS'], _os.path.join(os.environ['OF_DOCS'],'Documents'), os.environ['OF_BASE'], _os.path.join(os.environ['OF_BASE'],'Data/Raw'), _os.path.join(os.environ['OF_DOCS'],'yoo/DefaultPackage')]\n"
               "for _root in _cands:\n"
               "    try:\n"
               "        _p2=_os.path.join(_root,_rel); _os.makedirs(_os.path.dirname(_p2),exist_ok=True); open(_p2,'wb').write(b'OFHOST-PLACEHOLDER'); print('PATCH ok:',_p2)\n"
               "    except Exception as _e: print('PATCH fail:',_root,_e)\n"
               "sys.stdout=_f; sys.stderr=_f\n"
               "print('--- python booted', sys.version)\n");

        const char *script =
            "import os,sys,traceback\n"
            "def _main():\n"
            "    docs=os.environ['OF_DOCS']; base=os.environ['OF_BASE']\n"
            "    work=os.path.join(docs,'ofserver')\n"
            "    marker=os.path.join(work,'out','game_server','server.py')\n"
            "    import tarfile, shutil\n"
            "    _tar=os.path.join(base,'payload','server.tar.gz')\n"
            "    try:\n"
            "        _st=os.stat(_tar); _stamp='%d_%d' % (int(_st.st_mtime), int(_st.st_size))\n"
            "    except OSError:\n"
            "        _stamp='missing'\n"
            "    _sf=os.path.join(work,'.payload_stamp')\n"
            "    _old=None\n"
            "    if os.path.exists(_sf):\n"
            "        try: _old=open(_sf).read().strip()\n"
            "        except OSError: _old=None\n"
            "    if _old != _stamp:\n"
            "        shutil.rmtree(work, ignore_errors=True)\n"
            "        os.makedirs(work,exist_ok=True)\n"
            "        tarfile.open(_tar,'r:gz').extractall(work)\n"
            "        open(_sf,'w').write(_stamp)\n"
            "        print('payload re-extracted (%s -> %s)' % (_old, _stamp),flush=True)\n"
            "    elif not os.path.exists(marker):\n"
            "        tarfile.open(_tar,'r:gz').extractall(work)\n"
            "        print('extracted ok (no marker)',flush=True)\n"
            "    skel=os.path.join(work,'out','server_skel')\n"
            "    sys.path.insert(0,skel)\n"
            "    try:\n"
            "        import threading, dispatch_mock\n"
            "        threading.Thread(target=dispatch_mock.main,args=(18881,),daemon=True).start()\n"
            "        print('dispatch mock on 18881',flush=True)\n"
            "    except BaseException:\n"
            "        print('dispatch mock failed:',flush=True); traceback.print_exc()\n"
            "    try:\n"
            "        import socket as _so, threading as _th\n"
            "        def _gp():\n"
            "            import time as _tm\n"
            "            _tm.sleep(15)\n"
            "            try:\n"
            "                _s=_so.socket(); _s.settimeout(3); _r=_s.connect_ex(('127.0.0.1',11001)); print('GATEPROBE 11001 rc=%d'%_r, flush=True); _s.close()\n"
            "            except Exception as _e:\n"
            "                print('GATEPROBE exc', repr(_e), flush=True)\n"
            "        _th.Thread(target=_gp, daemon=True).start()\n"
            "        def _gd():\n"
            "            import time as _tm2, sys as _sy, traceback as _tb\n"
            "            for _wait in (12, 35):\n"
            "                _tm2.sleep(_wait)\n"
            "                try:\n"
            "                    _fr=_sy._current_frames()\n"
            "                    print('GATEDUMP frames=%d'%len(_fr), flush=True)\n"
            "                    for _tid,_f in _fr.items():\n"
            "                        print('GATEDUMP thread %s'%_tid, flush=True)\n"
            "                        _tb.print_stack(_f)\n"
            "                except Exception as _ee:\n"
            "                    print('GATEDUMP exc', repr(_ee), flush=True)\n"
            "        _th.Thread(target=_gd, daemon=True).start()\n"
            "        print('GATEPROBE thread started', flush=True)\n"
            "    except Exception as _e2:\n"
            "        print('GATEPROBE setup fail', repr(_e2), flush=True)\n"
            "    try:\n"
            "        import socket as _sk2\n"
            "        _sk2.gethostname=lambda: '127.0.0.1'\n"
            "        _orig_gai=_sk2.getaddrinfo\n"
            "        def _of_gai(host, port, family=0, type=0, proto=0, flags=0):\n"
            "            try:\n"
            "                _h='127.0.0.1' if host in (None,'','127.0.0.1','localhost','::1','0.0.0.0') else host\n"
            "                _p=int(port) if port not in (None,'') else 0\n"
            "                if _h=='127.0.0.1':\n"
            "                    return [(2,1,6,'',('127.0.0.1',_p))]\n"
            "            except Exception:\n"
            "                pass\n"
            "            return _orig_gai(host, port, family, type, proto, flags)\n"
            "        _sk2.getaddrinfo=_of_gai\n"
            "        print('GATEPROBE patched gethostname/getaddrinfo -> 127.0.0.1', flush=True)\n"
            "    except Exception as _e4:\n"
            "        print('GATEPROBE patch fail', repr(_e4), flush=True)\n"
            "    print('GATEPROBE starting server.py now', flush=True)\n"
            "    os.chdir(os.path.join(work,'out','game_server'))\n"
            "    sys.argv=['server.py']\n"
            "    import runpy\n"
            "    try:\n"
            "        runpy.run_path('server.py',run_name='__main__')\n"
            "        print('GATEPROBE server.py returned', flush=True)\n"
            "    except SystemExit as _e3:\n"
            "        print('GATEPROBE server.py SystemExit', repr(_e3), flush=True)\n"
            "    except BaseException:\n"
            "        print('GATEPROBE server.py exception:', flush=True); traceback.print_exc()\n"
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

static void PokeUnity(void);

static void PokeUnity(void) {
    @autoreleasepool {
        Class fw = NSClassFromString(@"UnityFramework");
        oflog(@"UNITY class=%p", fw);
        if (fw && [fw respondsToSelector:@selector(getInstance)]) {
            id inst = ((id (*)(id, SEL))objc_msgSend)((id)fw, @selector(getInstance));
            oflog(@"UNITY inst=%p", inst);
            if (inst && [inst respondsToSelector:@selector(appRemoveLaunchScreen)]) {
                ((void (*)(id, SEL))objc_msgSend)(inst, @selector(appRemoveLaunchScreen));
                oflog(@"UNITY removed launch screen");
            }
        }
        Class ac = NSClassFromString(@"UnityAppController");
        oflog(@"UNITY appController=%@", ac ? NSStringFromClass(ac) : @"nil");
    }
}

static void DumpUIState(void);

static void DumpViewTree(UIView *v, int depth, NSMutableString *out, int *metal) {
    if (!v || depth > 3) return;
    for (int i = 0; i < depth; i++) [out appendString:@"  "];
    [out appendFormat:@"%@ frame=%.0fx%.0f hidden=%d",
     NSStringFromClass([v class]), v.frame.size.width, v.frame.size.height, (int)v.isHidden];
    if ([[v layer] isKindOfClass:NSClassFromString(@"CAMetalLayer")]) {
        [out appendString:@" [METAL]"];
        (*metal)++;
    }
    [out appendString:@"\n"];
    for (UIView *s in [v subviews]) DumpViewTree(s, depth + 1, out, metal);
}

static void DumpUIState(void) {
    @autoreleasepool {
        UIApplication *app = [UIApplication sharedApplication];
        NSArray *windows = [[app windows] copy];
        NSMutableString *desc = [NSMutableString string];
        int metal = 0;
        for (UIWindow *w in windows) {
            [desc appendFormat:@"WINDOW %@ hidden=%d\n", NSStringFromClass([w class]), (int)w.isHidden];
            if ([[w layer] isKindOfClass:NSClassFromString(@"CAMetalLayer")]) metal++;
            for (UIView *v in [w subviews]) DumpViewTree(v, 1, desc, &metal);
        }
        oflog(@"UI state=%ld windows=%lu metal=%d\n%@",
              (long)app.applicationState, (unsigned long)[windows count], metal, desc);
    }
}

static void SampleAllThreads(void);

// Skip the App Tracking Transparency prompt so the game never blocks on it.
static void SuppressATT(void) {
    Class att = NSClassFromString(@"ATTrackingManager");
    if (!att) { oflog(@"ATT class missing"); return; }
    SEL sel = NSSelectorFromString(@"requestTrackingAuthorizationWithCompletionHandler:");
    Method m = class_getClassMethod(att, sel);
    if (!m) { oflog(@"ATT method missing"); return; }
    IMP imp = imp_implementationWithBlock(^(id _self, void (^completion)(NSInteger)) {
        oflog(@"ATT suppressed -> denied");
        if (completion) completion(2);
    });
    method_setImplementation(m, imp);
    oflog(@"ATT interposed");
}

static void OF_FlushState(const char *why) {
    @autoreleasepool {
        // 1) sentinel: the server's asyncio loop picks this up within 1s.
        //    A tiny file write, safe on the main thread.
        NSString *dir = NSTemporaryDirectory();
        NSString *path = [dir stringByAppendingPathComponent:@"ofhost_flush.now"];
        NSError *err = nil;
        BOOL ok = [@"1" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&err];
        oflog(@"FLUSH[%s] sentinel=%s", why, ok ? "ok" : "fail");

        // 2) best-effort direct flush, but NEVER on the main thread: taking the
        //    GIL there could block and trip the iOS watchdog (0x8badf00d).
        // at most one background flush in flight; never block the caller
        if (__sync_bool_compare_and_swap(&g_flush_busy, 0, 1)) {
            char *tag = strdup(why ? why : "?");
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                if (g_py && g_py_run && g_gil_ensure && g_gil_release) {
                    void *st = g_gil_ensure();
                    if (st) {
                        g_py_run("try:\n"
                                 "    import ofhost_flush as _of\n"
                                 "    _of.flush()\n"
                                 "except Exception:\n"
                                 "    pass\n");
                        g_gil_release(st);
                    }
                    oflog(@"FLUSH[%s] direct done", tag);
                }
                free(tag);
                __sync_lock_release(&g_flush_busy);
            });
        } else {
            oflog(@"FLUSH[%s] skipped (already running)", why);
        }
    }
}

// Low battery / power-mode / memory pressure are also good moments to persist:
// iOS may jetsam us right after any of them, and none of these need the main
// thread to do anything heavier than touching a file.
static void OF_InstallExtraFlushTriggers(void) {
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    NSOperationQueue *mq = [NSOperationQueue mainQueue];

    UIDevice *dev = [UIDevice currentDevice];
    dev.batteryMonitoringEnabled = YES;

    [nc addObserverForName:UIDeviceBatteryLevelDidChangeNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) {
        float lvl = [UIDevice currentDevice].batteryLevel;
        oflog(@"FLUSH trigger: battery level %.0f%%", lvl * 100.0f);
        if (lvl >= 0.0f && lvl <= 0.20f) {
            OF_FlushState("low-battery");
        }
    }];

    [nc addObserverForName:UIDeviceBatteryStateDidChangeNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) {
        UIDeviceBatteryState st = [UIDevice currentDevice].batteryState;
        oflog(@"FLUSH trigger: battery state %ld", (long)st);
        if (st == UIDeviceBatteryStateUnplugged) {
            OF_FlushState("unplugged");
        }
    }];

    [nc addObserverForName:NSProcessInfoPowerStateDidChangeNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) {
        oflog(@"FLUSH trigger: low power mode %d", (int)[[NSProcessInfo processInfo] isLowPowerModeEnabled]);
        OF_FlushState("power-mode");
    }];

    [nc addObserverForName:UIApplicationDidReceiveMemoryWarningNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) {
        oflog(@"FLUSH trigger: memory warning");
        OF_FlushState("memory-warning");
    }];

    oflog(@"extra flush triggers installed");
}

// ---- screen-off / lock: flush immediately (lock can suspend us before background) ----
static void OF_InstallScreenOffFlush(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    NSOperationQueue *mq = [NSOperationQueue mainQueue];

    [nc addObserverForName:UIApplicationProtectedDataWillBecomeUnavailable
                    object:nil queue:mq
                usingBlock:^(NSNotification *n) {
        oflog(@"FLUSH trigger: protected-data-unavailable (lock)");
        OF_FlushState("lock");
    }];

    int token = 0;
    notify_register_dispatch("com.apple.springboard.hasBlankedScreen", &token,
                             dispatch_get_main_queue(), ^(int t) {
        uint64_t state = 0;
        notify_get_state(t, &state);
        oflog(@"FLUSH trigger: screen-blanked state=%llu", (unsigned long long)state);
        if (state != 0) OF_FlushState("screen-off");
    });

    int token2 = 0;
    notify_register_dispatch("com.apple.springboard.lockstate", &token2,
                             dispatch_get_main_queue(), ^(int t) {
        uint64_t state = 0;
        notify_get_state(t, &state);
        oflog(@"FLUSH trigger: lockstate=%llu", (unsigned long long)state);
        if (state != 0) OF_FlushState("locked");
    });

    oflog(@"screen-off flush installed (blanked=%d lock=%d)", token, token2);
}

static void OF_UncaughtHandler(NSException *e) {
    oflog(@"UNCAUGHT %@: %@", e.name, e.reason);
    NSArray *st = [e callStackSymbols];
    for (NSUInteger i = 0; i < st.count && i < 40; i++) oflog(@"UNCAUGHT   %@", st[i]);
}

static void OF_InstallFlushObservers(void) {
    NSSetUncaughtExceptionHandler(&OF_UncaughtHandler);
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    NSOperationQueue *mq = [NSOperationQueue mainQueue];

    [nc addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) { OF_FlushState("resign-active(call/switcher)"); }];
    [nc addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) { OF_FlushState("background"); }];
    [nc addObserverForName:UIApplicationWillTerminateNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) { OF_FlushState("terminate"); }];
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:mq
                usingBlock:^(NSNotification *n) { oflog(@"FLUSH app active again"); }];
    oflog(@"flush observers installed");
    OF_InstallScreenOffFlush();
}

static void WritePatchPlaceholders(void) {
    NSString *rel = @"Assets/ResBundle/CodePatch/iOS/Assembly-CSharp.patch.bytes";
    NSMutableArray *roots = [NSMutableArray array];
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (docs.count) {
        [roots addObject:docs[0]];
        [roots addObject:[docs[0] stringByAppendingPathComponent:@"Documents"]];
    }
    if (gBase) {
        [roots addObject:gBase];
        [roots addObject:[gBase stringByAppendingPathComponent:@"Data/Raw"]];
    }
    NSData *payload = [@"OFHOST-PLACEHOLDER-PATCH" dataUsingEncoding:NSUTF8StringEncoding];
    for (NSString *root in roots) {
        NSString *full = [root stringByAppendingPathComponent:rel];
        NSString *dir = [full stringByDeletingLastPathComponent];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES attributes:nil error:NULL];
        BOOL ok = [payload writeToFile:full atomically:YES];
        oflog(@"PATCH %@ %@", ok ? @"wrote" : @"FAILED", full);
    }
}

static void SampleMainThread(void);

static void *MonitorThread(void *arg) {
    int tick = 0;
    for (;;) {
        sleep(2);
        tick++;
        @autoreleasepool {
            oflog(@"stats dns_game=%d dns_block=%d conn_redir=%d failfast=%d reach=%d gate=%d",
                  g_hit_game, g_hit_block, g_conn_redir, g_failfast, g_reach_fake, g_gate_redir);


            OF_DrainSendRing();
    SampleMainThread();
            if (tick >= 2 && tick <= 8) SampleAllThreads();
            if (tick >= 5 && !g_il2cpp_ready) OF_InstallIl2CppHooks();
            if (tick == 6) { OF_LogProxySettings(); OF_KillProxy(); OF_ForceForegroundSession(); OF_InstallMockProtocol(); OF_StartMock82(); OF_StartMock82v6(); OF_SwizzleSession(); OF_SwizzleTaskResume(); OF_SwizzleURL(); OF_ProbeUnityWebRequestAPIs(); OF_StartPort80Forwarder(); }
            if (tick == 8) OF_SelfTestLoopback();
            if (tick == 9) OF_NSURLSelfTest();
            if (tick >= 10 && !g_sdk_invoked) OF_FindSdkInit();
            if (tick >= 2) OF_HookQuickListener();
            if (tick >= 10 && !g_ql_self && (tick % 5 == 0)) OF_LookupSDKHandler();
            /* v122: instance-field scan crashes on this il2cpp build - never call it again */
            if (tick >= 12 && (tick % 4 == 0)) OF_TryConcreteInitSuccess();
            if (tick >= 14) OF_FireQuickListener();
            if (tick >= 50 && !g_login_invoked) OF_FindLoginSuccess();
            if (tick >= 60 && !g_scanlogo_done) OF_ScanLogoClasses();
            if (tick >= 70 && !g_splash_done) OF_TrySplashOver();
            /* v163: SCENEP 探针把 App 搞崩（v162：onLoginSuccess 后 proc 0）——关掉；SplashOver 探针（v161）没崩过保留 */
            if (0 && tick >= 80 && !g_scene_probe_done) OF_ProbeScene();
            /* v163: 点标题会再次走 LoginSDK → 原生回「已有用户登录」→ 游戏循环；v164 先关掉 20 秒一次的补注入（它让公告/登录界面反复重置） */
            if (0 && tick >= 50 && g_login_invoked && g_login_method && g_gate_redir == 0 && (tick % 10 == 0)) {
                oflog(@"LOGINCB re-inject tick=%d", tick);
                OF_UserInfoInvoke(g_login_method);
            }
            if (tick >= 56) OF_ProbeSDKState();
            if (tick >= 70) OF_ProbeGatePort();
            if (tick >= 70 && tick <= 110 && (tick % 10 == 0)) OF_ProbeDownloaderState();
            if (tick == 14) { pthread_t t; pthread_create(&t, NULL, OF_SelfTestPorts, NULL); pthread_detach(t); }
                            if (tick == 3 || tick == 10 || tick == 30) {
                uint32_t n = _dyld_image_count();
                int unity = 0, metal = 0, python = 0, il2cpp = 0;
                uintptr_t ufBase = 0;
                for (uint32_t k = 0; k < n; k++) {
                    const char *nm2 = _dyld_get_image_name(k);
                    if (nm2 && strstr(nm2, "UnityFramework")) {
                        ufBase = (uintptr_t)_dyld_get_image_header(k);
                        break;
                    }
                }
                for (uint32_t i = 0; i < n; i++) {
                    const char *nm = _dyld_get_image_name(i);
                    if (!nm) continue;
                    if (strstr(nm, "UnityFramework")) unity = 1;
                    if (strstr(nm, "Metal")) metal = 1;
                    if (strstr(nm, "Python")) python = 1;
                    if (strstr(nm, "il2cpp") || strstr(nm, "GameAssembly")) il2cpp = 1;
                }
                oflog(@"images=%u unity=%d metal=%d python=%d il2cpp=%d UFBASE=0x%lx",
                      (unsigned)n, unity, metal, python, il2cpp, (unsigned long)ufBase);
            }
        }
    }
    return NULL;
}

// ---- main-thread sampler via Mach thread state (safe: no signals, no hooks) ----
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <pthread.h>
static pthread_t g_main_pthread = 0;

static void SampleMainThread(void) {
    if (!g_main_pthread) return;
    mach_port_t mt = pthread_mach_thread_np(g_main_pthread);
    if (!mt) return;
    thread_basic_info_data_t info;
    mach_msg_type_number_t ic = THREAD_BASIC_INFO_COUNT;
    kern_return_t kr = thread_info(mt, THREAD_BASIC_INFO, (thread_info_t)&info, &ic);
    int run_state = (kr == KERN_SUCCESS) ? info.run_state : -1;
    int cpu_pct = (kr == KERN_SUCCESS) ? (int)info.cpu_usage : -1;

#if defined(__arm64__)
    arm_thread_state64_t st;
    mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
    kern_return_t kr2 = thread_get_state(mt, ARM_THREAD_STATE64, (thread_state_t)&st, &sc);
    if (kr2 == KERN_SUCCESS) {
        Dl_info d1 = {0}, d2 = {0};
        int s1 = dladdr((void *)st.__pc, &d1);
        int s2 = dladdr((void *)st.__lr, &d2);
        oflog(@"MAIN state=%d cpu=%d pc=%p lr=%p pc_sym=%s lr_sym=%s",
              run_state, cpu_pct,
              (void *)st.__pc, (void *)st.__lr,
              (s1 && d1.dli_sname) ? d1.dli_sname : "?",
              (s2 && d2.dli_sname) ? d2.dli_sname : "?");
    } else {
        oflog(@"MAIN state=%d cpu=%d (state read failed %d)", run_state, cpu_pct, (int)kr2);
    }
#else
    oflog(@"MAIN state=%d cpu=%d", run_state, cpu_pct);
#endif
}

static void SampleAllThreads(void) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) return;
    int logged = 0;
    for (mach_msg_type_number_t i = 0; i < count && logged < 6; i++) {
        thread_basic_info_data_t info;
        mach_msg_type_number_t ic = THREAD_BASIC_INFO_COUNT;
        if (thread_info(threads[i], THREAD_BASIC_INFO, (thread_info_t)&info, &ic) != KERN_SUCCESS) continue;
        if (info.cpu_usage < 30 && info.run_state != 2) continue;
#if defined(__arm64__)
        arm_thread_state64_t st;
        mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
        const char *sym = "?";
        if (thread_get_state(threads[i], ARM_THREAD_STATE64, (thread_state_t)&st, &sc) == KERN_SUCCESS) {
            Dl_info d = {0};
            if (dladdr((void *)st.__pc, &d) && d.dli_sname) sym = d.dli_sname;
        }
        oflog(@"THR cpu=%d state=%d sym=%s", (int)info.cpu_usage, (int)info.run_state, sym);
#else
        oflog(@"THR cpu=%d state=%d", (int)info.cpu_usage, (int)info.run_state);
#endif
        logged++;
    }
    for (mach_msg_type_number_t i = 0; i < count; i++) mach_port_deallocate(mach_task_self(), threads[i]);
    // threads array intentionally leaked (mach_vm.h unavailable in the iOS SDK)
}

/* v143: 早启动的 dispatch mock（18881）。
   游戏在 SDK init 后约 26 秒就请求 dsp-prod-of.inutan.com:18881 的 dispatch 配置，
   而 python 里的 dispatch_mock 要等 python 引导（约 50-80 秒）后才监听 18881，
   期间的请求全部超时 → 游戏弹「配置信息丢失」。这里用 C 先把 18881 占住并应答，
   常量取自 dispatch_mock.py 的 tap 通道（channel=tap, gate 11001, log 21002）。 */
static const char *OF_EarlyDispatchBody(const char *path) {
    if (strstr(path, "/client_hot_update")) {
        return "{\"status\":true,\"message\":\"success\","
               "\"hotOssUrl\":\"http://127.0.0.1:18881/Resources\","
               "\"currentVersion\":\"2026-10-21-14-01-40_2026-10-21-14-01-40\",\"server\":\"cn_prod_main\","
               "\"ssAppId\":\"3e9b196609224f889fbc769234200511\","
               "\"ssServerUrl\":\"https://te-receiver-aws.thinkingdata.jp\","
               "\"open_gm\":false,\"open_error_log\":false,\"open_netConnecting_log\":false,"
               "\"ipAddress\":\"127.0.0.1\",\"payUrl\":\"http://150.5.131.114:19701\","
               "\"isTestServer\":false,\"error_log_level\":2,\"server_id\":\"10001\",\"open_cs\":false}";
    }
    if (strstr(path, "/region_info")) {
        return "{\"status\":true,\"message\":\"success\",\"gate_tcp_ip\":\"127.0.0.1\","
               "\"gate_tcp_port\":11001,\"is_server_open\":true,\"text\":\"\","
               "\"client_log_tcp_ip\":\"127.0.0.1\",\"client_log_tcp_port\":21002,"
               "\"currentVersion\":\"2026-10-21-14-01-40_2026-10-21-14-01-40\","
               "\"photo_share_cdn_url\":\"https://cdn-of.inutan.com/photo\"}";
    }
    if (strstr(path, "/gate_info")) {
        return "{\"gate_tcp_ip\":\"127.0.0.1\",\"gate_tcp_port\":11001}";
    }
    if (strstr(path, "/get_notice_list") || strstr(path, "/get_notice_url_list")) {
        return "{\"status\":true,\"message\":\"success\",\"data\":[]}";
    }
    if (strstr(path, "/get_login_url_list")) {
        return "";
    }
    return "{\"status\":true,\"message\":\"success\"}";
}

static void *OF_EarlyDispatchWorker(void *arg) {
    int fd = (int)(intptr_t)arg;
    char buf[8192];
    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) { close(fd); return NULL; }
    buf[n] = 0;
    const char *body = "";
    char *sp1 = strchr(buf, ' ');
    if (sp1) {
        char *p = sp1 + 1;
        char *sp2 = strchr(p, ' ');
        if (sp2) *sp2 = 0;
        if (strncmp(p, "/Resources/", 11) == 0) {
            const char *nm = strrchr(p, '/');
            nm = nm ? nm + 1 : p;
            NSString *fp = [NSString stringWithFormat:@"%@/Data/Raw/yoo/DefaultPackage/%s", gBase, nm];
            NSFileManager *fm = [NSFileManager defaultManager];
            if ([fm fileExistsAtPath:fp]) {
                unsigned long long fsz = [[fm attributesOfItemAtPath:fp error:nil] fileSize];
                unsigned long long start = 0;
                int partial = 0;
                char *rg = strstr(buf, "Range: bytes=");
                if (rg) {
                    start = strtoull(rg + 13, NULL, 10);
                    if (start < fsz) partial = 1; else start = 0;
                }
                oflog(@"RESDL serve %s size=%llu start=%llu", nm, fsz, start);
                char head[320];
                if (partial) {
                    snprintf(head, sizeof(head), "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Length: %llu\r\nContent-Range: bytes %llu-%llu/%llu\r\nConnection: close\r\n\r\n", fsz - start, start, fsz - 1, fsz);
                } else {
                    snprintf(head, sizeof(head), "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %llu\r\nConnection: close\r\n\r\n", fsz);
                }
                write(fd, head, strlen(head));
                int f = open([fp UTF8String], O_RDONLY);
                if (f >= 0) {
                    if (start > 0) lseek(f, (off_t)start, SEEK_SET);
                    char cbuf[65536];
                    ssize_t r;
                    while ((r = read(f, cbuf, sizeof(cbuf))) > 0) {
                        ssize_t off = 0;
                        while (off < r) { ssize_t w = write(fd, cbuf + off, (size_t)(r - off)); if (w <= 0) break; off += w; }
                    }
                    close(f);
                }
            } else {
                oflog(@"RESDL miss %s", p);
                const char *nf = "not found";
                char head[200];
                snprintf(head, sizeof(head), "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(nf));
                write(fd, head, strlen(head));
                write(fd, nf, strlen(nf));
            }
            close(fd);
            return NULL;
        }
        body = OF_EarlyDispatchBody(p);
        oflog(@"EARLYDISP %s %s", p, body[0] ? "json" : "empty");
    }
    size_t blen = strlen(body);
    char head[256];
    snprintf(head, sizeof(head),
             "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
             blen);
    write(fd, head, strlen(head));
    if (blen) write(fd, body, blen);
    close(fd);
    return NULL;
}

static void *OF_EarlyDispatchLoop(void *arg) {
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) { usleep(50000); continue; }
        pthread_t th;
        pthread_create(&th, NULL, OF_EarlyDispatchWorker, (void *)(intptr_t)c);
        pthread_detach(th);
    }
    return NULL;
}

static void OF_StartEarlyDispatch(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { oflog(@"EARLYDISP socket fail errno=%d", errno); return; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_port = htons(18881);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        oflog(@"EARLYDISP bind fail errno=%d", errno); close(fd); return;
    }
    if (listen(fd, 16) != 0) {
        oflog(@"EARLYDISP listen fail errno=%d", errno); close(fd); return;
    }
    pthread_t th;
    pthread_create(&th, NULL, OF_EarlyDispatchLoop, (void *)(intptr_t)fd);
    pthread_detach(th);
    oflog(@"EARLYDISP listening on 127.0.0.1:18881");
}

/* v153: 原生 SDK 传给 C# onLoginSuccess 的 uid/username/token 一直为空（ClientLog 实证：
   "QuickSDK_cn_ios onLoginSuccess uid:  username:  token:" 后游戏就循环 LoginSDK）。
   这里直接从 il2cpp 调 QuickSDK_cn_ios.onLoginSuccess，把真值喂给游戏。
   只在参数全是 System.String（3 个字符串 或 1 个 JSON 字符串）时才调用，其余情况只打日志。 */
typedef void *(*of_inv_fn_t)(void *, void *, void **, void **);
/* v154: onLoginSuccess 的参数是 quickgame.UserInfo（不是字符串）——用 il2cpp 造一个 UserInfo 对象，
   把它的字符串字段（uid/username/token...）填上，再调 onLoginSuccess。 */
static void OF_UserInfoInvokeMain(void *method) {
    typedef void *(*of_mp_fn)(void *, uint32_t);
    typedef void *(*of_cft_fn)(void *);
    typedef const char *(*of_tn_fn)(void *);
    typedef void *(*of_cfields_fn)(void *, void **);
    typedef const char *(*of_fname_fn)(void *);
    typedef void *(*of_ftype_fn)(void *);
    typedef void *(*of_obj_new_fn)(void *);
    typedef void *(*of_snew_fn)(const char *);
    typedef void (*of_fset_fn)(void *, void *, void *);
    of_mp_fn mp = dlsym(RTLD_DEFAULT, "il2cpp_method_get_param");
    of_cft_fn cft = dlsym(RTLD_DEFAULT, "il2cpp_class_from_il2cpp_type");
    of_tn_fn tn = dlsym(RTLD_DEFAULT, "il2cpp_type_get_name");
    of_cfields_fn cf = dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    of_fname_fn fname = dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    of_ftype_fn ftype = dlsym(RTLD_DEFAULT, "il2cpp_field_get_type");
    of_obj_new_fn objnew = dlsym(RTLD_DEFAULT, "il2cpp_object_new");
    of_snew_fn snew = dlsym(RTLD_DEFAULT, "il2cpp_string_new");
    of_fset_fn fset = dlsym(RTLD_DEFAULT, "il2cpp_field_set_value");
    of_inv_fn_t inv = dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!mp || !cft || !tn || !cf || !fname || !ftype || !objnew || !snew || !fset || !inv) {
        oflog(@"USERINFO missing syms mp=%p cft=%p tn=%p cf=%p objnew=%p snew=%p fset=%p inv=%p", mp, cft, tn, cf, objnew, snew, fset, inv);
        return;
    }
    void *pt = mp(method, 0);
    void *klass = pt ? cft(pt) : NULL;
    if (!klass) { oflog(@"USERINFO klass null"); return; }
    {
        typedef void *(*of_cinit_fn)(void *);
        of_cinit_fn cinit = (of_cinit_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_class_init");
        if (cinit) cinit(klass);
        oflog(@"USERINFO step class_init done klass=%p", klass);
    }
    int nf = 0;
    void *it = NULL, *f;
    while ((f = cf(klass, &it)) && nf < 40) {
        const char *fn = fname(f);
        void *ft = ftype(f);
        const char *ftn = ft ? tn(ft) : NULL;
        oflog(@"USERINFO field %s : %s", fn ? fn : "?", ftn ? ftn : "?");
        nf++;
    }
    oflog(@"USERINFO step objnew klass=%p", klass);
    {
        typedef void *(*of_cm2_fn)(void *, void **);
        typedef const char *(*of_mn2_fn)(void *);
        typedef uint32_t (*of_pc2_fn)(void *);
        of_cm2_fn cm2 = (of_cm2_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
        of_mn2_fn mn2 = (of_mn2_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
        of_pc2_fn pc2 = (of_pc2_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param_count");
        if (cm2 && mn2 && pc2) {
            void *mi = NULL, *mm;
            int cnt = 0;
            while ((mm = cm2(klass, &mi)) && cnt < 20) {
                oflog(@"USERINFO method %s params=%u", mn2(mm) ? mn2(mm) : "?", pc2(mm));
                cnt++;
            }
        }
    }
    void *obj = objnew(klass);
    oflog(@"USERINFO obj=%p", obj);
    if (!obj) { oflog(@"USERINFO obj null"); return; }
    void *it2 = NULL; int setn = 0;
    while ((f = cf(klass, &it2)) && setn < 40) {
        const char *fn = fname(f);
        void *ft = ftype(f);
        const char *ftn = ft ? tn(ft) : NULL;
        if (!fn || !ftn || !strstr(ftn, "String")) continue;
        const char *val = NULL;
        if (strcmp(fn, "uid") == 0 || strcasecmp(fn, "userid") == 0 || strcasecmp(fn, "user_id") == 0) val = "100001";
        else if (strcasestr(fn, "token")) val = "mocktoken";
        else if (strcasestr(fn, "name")) val = "1";
        else if (strcasestr(fn, "time")) val = "-1";
        else if (strcasestr(fn, "phone")) val = "13800138000";
        else if (strcasestr(fn, "channel")) val = "8888";
        if (val) {
            oflog(@"USERINFO set step snew %s", fn);
            void *s = snew(val);
            oflog(@"USERINFO set step snew ok %p", s);
            /* v158: il2cpp_field_set_value 会崩（v157 实测：snew 成功后无日志）→ 直接按字段偏移写指针 */
            typedef size_t (*of_foff_fn)(void *);
            of_foff_fn foff = (of_foff_fn)dlsym(RTLD_DEFAULT, "il2cpp_field_get_offset");
            size_t off = foff ? foff(f) : 0;
            if (off >= 16 && off < 4096) {
                *(void **)((char *)obj + off) = s;
                oflog(@"USERINFO set %s = %s (offset=%zu)", fn, val, off);
                setn++;
            } else {
                oflog(@"USERINFO offset bad %zu for %s", off, fn);
            }
        }
    }
    oflog(@"USERINFO step invoke setn=%d obj=%p inst=%p", setn, obj, (void *)g_qsdk_inst);
    void *a[1]; a[0] = obj;
    void *exc = NULL;
    inv(method, g_qsdk_inst, a, &exc);
    oflog(@"USERINFO invoked exc=%p setn=%d", exc, setn);
}

/* v155: il2cpp API（object_new / field_set / invoke）必须在 Unity 主线程上调用；
   v154 在后台线程造对象直接把 App 干崩了（ClientLog 停在 onLoginSuccess 空值，客户端退出） */
static void OF_UserInfoInvoke(void *method) {
    dispatch_async(dispatch_get_main_queue(), ^{ OF_UserInfoInvokeMain(method); });
}

static void OF_FindLoginSuccess(void) {
    static int tries = 0;
    static int logged = 0;
    if (g_login_invoked) return;
    if (++tries > 300) return;

    of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_methods_fn cm = (of_class_methods_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    of_method_name_fn mname = (of_method_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    of_method_paramcount_fn mpc = (of_method_paramcount_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param_count");
    of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    if (!asms || !cc || !cg || !cm || !mname || !mpc || !cname || !imgFn) return;

    typedef void *(*of_mp_fn)(void *, uint32_t);
    typedef const char *(*of_tn_fn)(void *);
    of_mp_fn mp = (of_mp_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param");
    of_tn_fn tn = (of_tn_fn)dlsym(RTLD_DEFAULT, "il2cpp_type_get_name");

    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    if (!asmv || n == 0) return;

    for (size_t i = 0; i < n; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t cn2 = cc(img);
        for (size_t j = 0; j < cn2; j++) {
            void *k = cg(img, j);
            if (!k) continue;
            const char *kn = (const char *)cname(k);
            if (!kn) continue;
            void *it = NULL, *m;
            while ((m = cm(k, &it)) != NULL) {
                const char *mn2 = mname(m);
                if (!mn2) continue;
                if (strcmp(mn2, "onLoginSuccess") != 0 && strcmp(mn2, "OnLoginSuccess") != 0) continue;
                uint32_t pc = mpc ? mpc(m) : 0;
                int isStr = (pc >= 1 && tn && mp);
                if (!logged) {
                    oflog(@"LOGINCB found %s.%s params=%u method=%p", kn, mn2, pc, m);
                    if (tn && mp) {
                        for (uint32_t q = 0; q < pc && q < 6; q++) {
                            const char *tnm = tn(mp(m, q));
                            oflog(@"LOGINCB   param[%u] %s", q, tnm ? tnm : "?");
                        }
                    }
                    logged = 1;
                }
                if (isStr && pc <= 6) {
                    for (uint32_t q = 0; q < pc; q++) {
                        const char *tnm = tn(mp(m, q));
                        if (!tnm || !strstr(tnm, "String")) { isStr = 0; break; }
                    }
                } else isStr = 0;

                if (strcmp(kn, "QuickSDK_cn_ios") == 0 && pc == 1 && !g_login_invoked && g_qsdk_inst) {
                    const char *t0 = (tn && mp) ? tn(mp(m, 0)) : NULL;
                    if (t0 && strstr(t0, "UserInfo")) {
                        g_login_method = m; g_login_pc = 1; g_login_invoked = 1;
                        oflog(@"USERINFO found method=%p", m);
                        OF_UserInfoInvoke(m);
                        return;
                    }
                }
                if (strcmp(kn, "QuickSDK_cn_ios") == 0 && isStr && (pc == 3 || pc == 1) && g_qsdk_inst) {
                    g_login_method = m;
                    g_login_pc = (int)pc;
                    g_login_invoked = 1;
                    dispatch_async(dispatch_get_main_queue(), ^{
                        typedef void *(*of_inv_fn)(void *, void *, void **, void **);
                        typedef void *(*of_snew_fn)(const char *);
                        of_inv_fn inv = (of_inv_fn)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
                        of_snew_fn snew = (of_snew_fn)dlsym(RTLD_DEFAULT, "il2cpp_string_new");
                        if (!inv || !snew) { oflog(@"LOGINCB invoke symbols missing inv=%p snew=%p", inv, snew); return; }
                        void *exc = NULL;
                        if (g_login_pc == 3) {
                            void *a[3];
                            a[0] = snew("100001"); a[1] = snew("1"); a[2] = snew("mocktoken");
                            inv(g_login_method, g_qsdk_inst, a, &exc);
                        } else {
                            const char *js = "{\"uid\":\"100001\",\"username\":\"1\",\"token\":\"mocktoken\",\"userToken\":\"mocktoken\",\"authToken\":\"mocktoken\",\"timeleft\":\"-1\"}";
                            void *a[1];
                            a[0] = snew(js);
                            inv(g_login_method, g_qsdk_inst, a, &exc);
                        }
                        oflog(@"LOGINCB invoked pc=%d exc=%p", g_login_pc, exc);
                    });
                    return;
                }
            }
        }
    }
}

/* v159: 扫描名字含 Logo/Title 的 C# 类，列出点击/开始相关方法（找标题画面入口，后续直接调用来模拟点击） */
static void OF_ScanLogoClasses(void) {
    if (g_scanlogo_done) return;
    if (!g_login_invoked) return;
    g_scanlogo_done = 1;
    of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_methods_fn cm = (of_class_methods_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    of_method_name_fn mname = (of_method_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    of_method_paramcount_fn mpc = (of_method_paramcount_fn)dlsym(RTLD_DEFAULT, "il2cpp_method_get_param_count");
    of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    if (!asms || !cc || !cg || !cm || !mname || !mpc || !cname || !imgFn) return;
    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    if (!asmv) return;
    int lines = 0;
    for (size_t i = 0; i < n && lines < 300; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t cn2 = cc(img);
        for (size_t j = 0; j < cn2 && lines < 300; j++) {
            void *k = cg(img, j);
            if (!k) continue;
            const char *kn = (const char *)cname(k);
            if (!kn) continue;
            if (!strcasestr(kn, "Logo") && !strcasestr(kn, "Login")) continue;
            oflog(@"UISCAN class %s", kn);
            lines++;
            void *it = NULL, *m;
            while ((m = cm(k, &it)) && lines < 600) {
                const char *mn = mname(m);
                if (!mn) continue;
                oflog(@"UISCAN   %s params=%u", mn, mpc(m));
                lines++;
            }
        }
    }
    oflog(@"UISCAN done lines=%d", lines);
}

/* v161: 用 UnityEngine.Resources.FindObjectsOfTypeAll(System.Type) 找到 SceneLogoController 实例，
   再调它的 SplashOver()（0 参）——等同于在标题画面上点一下 */
static void OF_TrySplashOver(void) {
    if (g_splash_done) return;
    g_splash_done = 1;
    dispatch_async(dispatch_get_main_queue(), ^{
        typedef const char *(*of_ns_fn)(void *);
        typedef void *(*of_cgt_fn)(void *);
        typedef void *(*of_tgo_fn)(void *);
        typedef void *(*of_mfn_fn)(void *, const char *, int);
        of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
        of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
        of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
        of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
        of_ns_fn cns = (of_ns_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_namespace");
        fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
        of_cgt_fn class_get_type = (of_cgt_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_type");
        of_tgo_fn type_get_object = (of_tgo_fn)dlsym(RTLD_DEFAULT, "il2cpp_type_get_object");
        of_mfn_fn method_from_name = (of_mfn_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
        of_inv_fn_t inv = dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
        uint32_t (*arr_len)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_array_length");
        void *(*obj_get_class)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
        if (!asms || !cc || !cg || !cname || !cns || !imgFn || !class_get_type || !type_get_object ||
            !method_from_name || !inv || !arr_len || !obj_get_class) {
            oflog(@"SPLASH missing syms");
            return;
        }
        size_t n = 0;
        const void **asmv = asms(NULL, &n);
        if (!asmv) return;
        void *logoCls = NULL, *resCls = NULL;
        for (size_t i = 0; i < n; i++) {
            void *img = imgFn((void *)asmv[i]);
            if (!img) continue;
            size_t cn2 = cc(img);
            for (size_t j = 0; j < cn2; j++) {
                void *k = cg(img, j);
                if (!k) continue;
                const char *kn = (const char *)cname(k);
                const char *ns = (const char *)cns(k);
                if (!kn) continue;
                if (strcmp(kn, "SceneLogoController") == 0) logoCls = k;
                if (strcmp(kn, "Resources") == 0 && ns && strcmp(ns, "UnityEngine") == 0) resCls = k;
                if (logoCls && resCls) break;
            }
            if (logoCls && resCls) break;
        }
        oflog(@"SPLASH logoCls=%p resCls=%p", logoCls, resCls);
        if (!logoCls || !resCls) return;
        void *tobj = type_get_object(class_get_type(logoCls));
        oflog(@"SPLASH typeObj=%p", tobj);
        if (!tobj) return;
        void *findM = method_from_name(resCls, "FindObjectsOfTypeAll", 1);
        if (!findM) findM = method_from_name(resCls, "FindObjectsOfType", 1);
        oflog(@"SPLASH findM=%p", findM);
        if (!findM) return;
        void *args[1]; args[0] = tobj;
        void *exc = NULL;
        void *arr = inv(findM, NULL, args, &exc);
        oflog(@"SPLASH arr=%p exc=%p", arr, exc);
        if (!arr || exc) return;
        uint32_t alen = arr_len(arr);
        oflog(@"SPLASH arr len=%u", alen);
        void *logoInst = NULL;
        for (uint32_t q = 0; q < alen && q < 64; q++) {
            void *elem = *(void **)((char *)arr + 0x20 + (size_t)q * 8);
            if (!elem) continue;
            void *kl = obj_get_class(elem);
            const char *kn = kl ? (const char *)cname(kl) : NULL;
            if (kn && strcmp(kn, "SceneLogoController") == 0) { logoInst = elem; break; }
        }
        oflog(@"SPLASH logoInst=%p", logoInst);
        if (!logoInst) return;
        void *mm = method_from_name(logoCls, "SplashOver", 0);
        oflog(@"SPLASH SplashOver method=%p", mm);
        if (!mm) return;
        void *e2 = NULL;
        inv(mm, logoInst, NULL, &e2);
        oflog(@"SPLASH invoked SplashOver exc=%p", e2);
    });
}

/* v162: 用 Resources.FindObjectsOfTypeAll(UnityEngine.Component) 枚举当前所有组件，
   看当前场景里都有哪些类（找标题/登录场景的控制器，验证上一版 SceneLogoController 不在场景里） */
static volatile int g_scene_probe_done = 0;
static void OF_ProbeScene(void) {
    if (g_scene_probe_done) return;
    g_scene_probe_done = 1;
    dispatch_async(dispatch_get_main_queue(), ^{
        typedef const char *(*of_ns_fn)(void *);
        typedef void *(*of_cgt_fn)(void *);
        typedef void *(*of_tgo_fn)(void *);
        typedef void *(*of_mfn_fn)(void *, const char *, int);
        typedef void *(*of_cog_fn)(void *);
        of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
        of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
        of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
        of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
        of_ns_fn cns = (of_ns_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_namespace");
        fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
        of_cgt_fn class_get_type = (of_cgt_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_type");
        of_tgo_fn type_get_object = (of_tgo_fn)dlsym(RTLD_DEFAULT, "il2cpp_type_get_object");
        of_mfn_fn method_from_name = (of_mfn_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
        of_inv_fn_t inv = dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
        uint32_t (*arr_len)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_array_length");
        of_cog_fn obj_get_class = (of_cog_fn)dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
        if (!asms || !cc || !cg || !cname || !cns || !imgFn || !class_get_type || !type_get_object ||
            !method_from_name || !inv || !arr_len || !obj_get_class) return;
        size_t n = 0;
        const void **asmv = asms(NULL, &n);
        if (!asmv) return;
        void *compCls = NULL, *resCls = NULL;
        for (size_t i = 0; i < n && (!compCls || !resCls); i++) {
            void *img = imgFn((void *)asmv[i]);
            if (!img) continue;
            size_t cn2 = cc(img);
            for (size_t j = 0; j < cn2; j++) {
                void *k = cg(img, j);
                if (!k) continue;
                const char *kn = (const char *)cname(k);
                const char *ns = (const char *)cns(k);
                if (!kn || !ns || strcmp(ns, "UnityEngine") != 0) continue;
                if (strcmp(kn, "Component") == 0) compCls = k;
                if (strcmp(kn, "Resources") == 0) resCls = k;
            }
        }
        oflog(@"SCENEP compCls=%p resCls=%p", compCls, resCls);
        if (!compCls || !resCls) return;
        void *tobj = type_get_object(class_get_type(compCls));
        void *findM = method_from_name(resCls, "FindObjectsOfTypeAll", 1);
        oflog(@"SCENEP typeObj=%p findM=%p", tobj, findM);
        if (!tobj || !findM) return;
        void *args[1]; args[0] = tobj;
        void *exc = NULL;
        void *arr = inv(findM, NULL, args, &exc);
        if (!arr || exc) { oflog(@"SCENEP arr=%p exc=%p", arr, exc); return; }
        uint32_t alen = arr_len(arr);
        oflog(@"SCENEP components=%u", alen);
        int shown = 0;
        for (uint32_t q = 0; q < alen && q < 20000; q++) {
            void *elem = *(void **)((char *)arr + 0x20 + (size_t)q * 8);
            if (!elem) continue;
            void *kl = obj_get_class(elem);
            const char *kn = kl ? (const char *)cname(kl) : NULL;
            if (!kn) continue;
            if (strstr(kn, "Logo") || strstr(kn, "Scene") || strstr(kn, "Login") || strstr(kn, "Title")) {
                if (shown < 60) { oflog(@"SCENEP comp %s", kn); shown++; }
            }
        }
        oflog(@"SCENEP done shown=%d", shown);
    });
}

/* v165: 注入 onLoginSuccess 之后读 SDKHandler 的登录状态（IsSDKHasLogin / SDKUid / SDKToken / 渠道 / 账号类型），
   判断游戏 C# 侧到底有没有认这个登录 */
static void OF_ProbeSDKState(void) {
    static int done = 0;
    if (done || !g_login_invoked) return;
    done = 1;
    dispatch_async(dispatch_get_main_queue(), ^{
        of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
        of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
        of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
        of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
        fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
        typedef void *(*of_mfn_fn)(void *, const char *, int);
        of_mfn_fn mfn = (of_mfn_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
        of_inv_fn_t inv = (of_inv_fn_t)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
        if (!asms || !cc || !cg || !cname || !imgFn || !mfn || !inv) { oflog(@"SDKSTATE missing syms"); return; }
        void *sdkCls = NULL;
        size_t n = 0;
        const void **asmv = asms(NULL, &n);
        for (size_t i = 0; i < n && !sdkCls; i++) {
            void *img = imgFn((void *)asmv[i]);
            if (!img) continue;
            size_t cn2 = cc(img);
            for (size_t j = 0; j < cn2; j++) {
                void *k = cg(img, j);
                if (!k) continue;
                const char *kn = (const char *)cname(k);
                if (kn && strcmp(kn, "SDKHandler") == 0) { sdkCls = k; break; }
            }
        }
        oflog(@"SDKSTATE class=%p", sdkCls);
        if (!sdkCls) return;
        void *inst = NULL;
        void *mGetInst = mfn(sdkCls, "get_Instance", 0);
        if (mGetInst) {
            void *e = NULL;
            inst = inv(mGetInst, NULL, NULL, &e);
            oflog(@"SDKSTATE inst=%p exc=%p", inst, e);
        }
        if (!inst) return;
        int switched = 0;
        {
            void *(*cgfn)(void *, const char *) = (void *(*)(void *, const char *))dlsym(RTLD_DEFAULT, "il2cpp_class_get_field_from_name");
            size_t (*foff)(void *) = (size_t (*)(void *))dlsym(RTLD_DEFAULT, "il2cpp_field_get_offset");
            oflog(@"SDKSTATE step field-lookup syms cgfn=%p foff=%p", cgfn, foff);
            void *fld = (cgfn && foff) ? cgfn(sdkCls, "_mainSDK") : NULL;
            oflog(@"SDKSTATE step _mainSDK field=%p", fld);
            if (fld && foff) {
                size_t off = foff(fld);
                oflog(@"SDKSTATE step _mainSDK offset=%zu", off);
                if (off >= 16 && off < 4096) {
                    void *mainSDK = *(void **)((char *)inst + off);
                    oflog(@"SDKSTATE _mainSDK=%p g_qsdk_inst=%p same=%d", mainSDK, (void *)g_qsdk_inst, mainSDK == (void *)g_qsdk_inst);
                    if (mainSDK && (void *)g_qsdk_inst != mainSDK) {
                        g_qsdk_inst = mainSDK;
                        switched = 1;
                        oflog(@"SDKSTATE switch g_qsdk_inst -> _mainSDK %p (re-invoking onLoginSuccess)", mainSDK);
                    }
                }
            }
        }
        if (switched && g_login_method) OF_UserInfoInvoke(g_login_method);
        void *mHas = mfn(sdkCls, "get_IsSDKHasLogin", 0);
        if (mHas) {
            void *e = NULL;
            void *r = inv(mHas, inst, NULL, &e);
            oflog(@"SDKSTATE IsSDKHasLogin raw=%p exc=%p byte=%d", r, e, r ? (int)(*(unsigned char *)r) : -1);
        }
        uint32_t (*slen)(void *) = (uint32_t (*)(void *))dlsym(RTLD_DEFAULT, "il2cpp_string_length");
        const uint16_t *(*schars)(void *) = (const uint16_t *(*)(void *))dlsym(RTLD_DEFAULT, "il2cpp_string_chars");
        const char *names[] = { "get_SDKUid", "get_SDKToken", "get_SDKChannelId", "get_SDKAccountType", "get_ShareSDKUid", "get_ShareSDKToken", "get_LastLoginSDKUID" };
        for (int q = 0; q < 7; q++) {
            void *mm = mfn(sdkCls, names[q], 0);
            if (!mm) continue;
            void *e = NULL;
            void *r = inv(mm, inst, NULL, &e);
            if (r && slen && schars) {
                NSString *str = [NSString stringWithCharacters:(const unichar *)schars(r) length:slen(r)];
                oflog(@"SDKSTATE %s = %@ exc=%p", names[q], str ? str : @"(null)", e);
            } else {
                oflog(@"SDKSTATE %s raw=%p exc=%p", names[q], r, e);
            }
        }
    });
}

/* v173: 读 BackGroundDownloadSystem 的下载器状态（YooAsset） */
static void *OF_ClassByName(const char *want) {
    of_domain_asms_fn asms = (of_domain_asms_fn)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    of_img_class_count_fn cc = (of_img_class_count_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    of_img_class_fn cg = (of_img_class_fn)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    of_class_get_name_fn cname = (of_class_get_name_fn)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    fn_asm_image imgFn = (fn_asm_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    if (!asms || !cc || !cg || !cname || !imgFn) return NULL;
    size_t n = 0;
    const void **asmv = asms(NULL, &n);
    for (size_t i = 0; i < n; i++) {
        void *img = imgFn((void *)asmv[i]);
        if (!img) continue;
        size_t cn = cc(img);
        for (size_t j = 0; j < cn; j++) {
            void *k = cg(img, j);
            if (!k) continue;
            const char *kn = (const char *)cname(k);
            if (kn && strcmp(kn, want) == 0) return k;
        }
    }
    return NULL;
}

static void OF_ProbeDownloaderState(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        void *cls = OF_ClassByName("BackGroundDownloadSystem");
        typedef void *(*mfn_t)(void *, const char *, int);
        mfn_t mfn = (mfn_t)dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
        of_inv_fn_t inv = (of_inv_fn_t)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
        void *(*getParent)(void *) = (void *(*)(void *))dlsym(RTLD_DEFAULT, "il2cpp_class_get_parent");
        if (!cls || !mfn || !inv) { oflog(@"DLPROBE class=%p syms=%p/%p", cls, (void *)mfn, (void *)inv); return; }
        void *inst = NULL;
        void *c = cls;
        for (int up = 0; c && up < 4 && !inst; up++) {
            void *mi = mfn(c, "get_Instance", 0);
            if (mi) { void *e = NULL; inst = inv(mi, NULL, NULL, &e); }
            c = getParent ? getParent(c) : NULL;
        }
        oflog(@"DLPROBE class=%p inst=%p", cls, inst);
        if (!inst) return;
        void *mdl = mfn(cls, "get_CurrentDownloader", 0);
        if (!mdl) { oflog(@"DLPROBE no get_CurrentDownloader"); return; }
        void *e = NULL;
        void *dl = inv(mdl, inst, NULL, &e);
        oflog(@"DLPROBE downloader=%p exc=%p", dl, e);
        if (!dl) return;
        int status = *(int *)((char *)dl + 0x2c);
        int steps = *(int *)((char *)dl + 0xac);
        int totalCount = *(int *)((char *)dl + 0xb0);
        long long totalBytes = *(long long *)((char *)dl + 0xb8);
        int cachedCount = *(int *)((char *)dl + 0xa8);
        long long cachedBytes = *(long long *)((char *)dl + 0xa0);
        int lastCount = *(int *)((char *)dl + 0x98);
        long long lastBytes = *(long long *)((char *)dl + 0x90);
        int paused = *(unsigned char *)((char *)dl + 0x88);
        oflog(@"DLPROBE status=%d steps=%d totalCount=%d totalBytes=%lld cachedCount=%d cachedBytes=%lld lastCount=%d lastBytes=%lld paused=%d",
              status, steps, totalCount, totalBytes, cachedCount, cachedBytes, lastCount, lastBytes, paused);
    });
}

/* v168: 从进程内直接 connect 127.0.0.1:11001，看网关端口在不在听 */
static void OF_ProbeGatePort(void) {
    static int done = 0;
    if (done) return;
    done = 1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { oflog(@"GATEPROBE socket fail errno=%d", errno); return; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_port = htons(11001);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(s, (struct sockaddr *)&a, sizeof(a));
    oflog(@"GATEPROBE connect rc=%d errno=%d", rc, rc ? errno : 0);
    close(s);
}

static void *ServerThread(void *arg) {
    oflog(@"BUILD_TAG v173 %s %s", __DATE__, __TIME__); sleep(1); OF_StartEarlyDispatch(); StartServer(); return NULL; }

__attribute__((constructor))
static void ofhost_init(void) {
    @autoreleasepool {
        gBase = [[[NSBundle mainBundle] bundlePath] copy];
        gDocs = [NSTemporaryDirectory() copy];
        gMainLog = [[gDocs stringByAppendingPathComponent:@"ofhost.log"] copy];
        gPyLog = [[gDocs stringByAppendingPathComponent:@"ofhost-py.log"] copy];

        // no on-screen overlay: the log goes to tmp/ofhost*.log only

        OF_InstallFlushObservers();
        OF_InstallExtraFlushTriggers();
        SuppressATT();
        WritePatchPlaceholders();
        {
            NSString *capPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"ofhost-stdio.log"];
            int capFd = open([capPath UTF8String], O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (capFd >= 0) {
                dup2(capFd, 1);
                dup2(capFd, 2);
                g_cap_fd = capFd;
                oflog(@"stdio redirected to %@", capPath);
            } else {
                oflog(@"stdio redirect failed errno=%d", errno);
            }
        }
        g_main_pthread = pthread_self();
        pthread_t th; pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, ServerThread, NULL);
        pthread_t mth;
        pthread_create(&mth, &attr, MonitorThread, NULL);
    }
}
