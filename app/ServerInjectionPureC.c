// Pure C injection, defensive: nothing heavy runs in the constructor.
// Waits 2s, then boots Python from the bundled framework, redirects Python's
// stdout/stderr into a log file, and runs the local game server.
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int (*py_init_t)(void);
typedef int (*py_run_t)(const char *);
typedef const char *(*py_ver_t)(void);

static FILE *gLog;

static void oflog(const char *fmt, ...) {
    char line[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);

    if (!gLog) {
        const char *tmp = getenv("TMPDIR");
        char path[1024];
        snprintf(path, sizeof(path), "%s/ofhost.log", tmp ? tmp : "/tmp");
        gLog = fopen(path, "a");
    }
    if (gLog) {
        fprintf(gLog, "[OFHOST] %s\n", line);
        fflush(gLog);
    }
    dprintf(2, "[OFHOST] %s\n", line);
}

static void app_dir(char *out, size_t cap) {
    char exe[1024];
    uint32_t size = sizeof(exe);
    out[0] = 0;
    if (_NSGetExecutablePath(exe, &size) != 0) return;
    char *slash = strrchr(exe, '/');
    if (!slash) return;
    *slash = 0;
    snprintf(out, cap, "%s", exe);
}

static void *thread_main(void *arg) {
    sleep(2);
    char base[1024];
    app_dir(base, sizeof(base));
    oflog("app dir: %s", base);
    if (!base[0]) return NULL;

    char pybin[1200], home[1200], site[1200], docs[1200];
    snprintf(pybin, sizeof(pybin), "%s/Frameworks/Python.framework/Python", base);
    snprintf(home, sizeof(home), "%s/Frameworks/Python.framework", base);
    snprintf(site, sizeof(site), "%s/payload/site-packages", base);
    const char *tmp = getenv("TMPDIR");
    snprintf(docs, sizeof(docs), "%s", tmp ? tmp : "/tmp");

    oflog("dlopen %s", pybin);
    void *py = dlopen(pybin, RTLD_NOW | RTLD_GLOBAL);
    if (!py) {
        oflog("dlopen python failed: %s", dlerror());
        return NULL;
    }
    py_init_t py_init = (py_init_t)dlsym(py, "Py_Initialize");
    py_run_t py_run = (py_run_t)dlsym(py, "PyRun_SimpleString");
    py_ver_t py_ver = (py_ver_t)dlsym(py, "Py_GetVersion");
    if (!py_init || !py_run) {
        oflog("python symbols missing");
        return NULL;
    }

    setenv("PYTHONHOME", home, 1);
    setenv("PYTHONPATH", site, 1);
    setenv("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python", 1);
    setenv("PYTHONUNBUFFERED", "1", 1);
    setenv("PYTHONDONTWRITEBYTECODE", "1", 1);
    setenv("GS_TCP_HOST", "127.0.0.1", 1);
    setenv("OVERFIELD_BIND", "127.0.0.1", 1);
    setenv("OVERFIELD_UID", "100000", 1);
    setenv("OF_BASE", base, 1);
    setenv("OF_DOCS", docs, 1);
    setenv("OVERFIELD_CHANNEL", "tap", 1);

    oflog("Py_Initialize");
    py_init();
    if (py_ver) oflog("python %s", py_ver());

    py_run(
        "import os,sys\n"
        "_p=os.path.join(os.environ['OF_DOCS'],'ofhost-py.log')\n"
        "_f=open(_p,'a',buffering=1,encoding='utf-8',errors='replace')\n"
        "sys.stdout=_f; sys.stderr=_f\n"
        "print('--- python booted', sys.version)\n");

    const char *script =
        "import os,sys,traceback\n"
        "def _main():\n"
        "    docs=os.environ['OF_DOCS']; base=os.environ['OF_BASE']\n"
        "    print('OF_BASE=',base,'OF_DOCS=',docs,flush=True)\n"
        "    work=os.path.join(docs,'ofserver')\n"
        "    marker=os.path.join(work,'out','game_server','server.py')\n"
        "    print('marker=',marker,'exists=',os.path.exists(marker),flush=True)\n"
        "    if not os.path.exists(marker):\n"
        "        tar=os.path.join(base,'payload','server.tar.gz')\n"
        "        print('extract',tar,'exists=',os.path.exists(tar),flush=True)\n"
        "        os.makedirs(work,exist_ok=True)\n"
        "        import tarfile\n"
        "        tarfile.open(tar,'r:gz').extractall(work)\n"
        "        print('extracted ok',flush=True)\n"
        "    skel=os.path.join(work,'out','server_skel')\n"
        "    sys.path.insert(0,skel)\n"
        "    try:\n"
        "        import threading, dispatch_mock\n"
        "        threading.Thread(target=dispatch_mock.main,args=(18881,),daemon=True).start()\n"
        "        print('dispatch mock started on 18881',flush=True)\n"
        "    except BaseException:\n"
        "        print('dispatch mock failed:',flush=True); traceback.print_exc()\n"
        "    os.chdir(os.path.join(work,'out','game_server'))\n"
        "    print('cwd=',os.getcwd(),flush=True)\n"
        "    sys.argv=['server.py']\n"
        "    import runpy\n"
        "    runpy.run_path('server.py',run_name='__main__')\n"
        "try:\n"
        "    _main()\n"
        "except SystemExit as e:\n"
        "    print('SystemExit',e,flush=True)\n"
        "except BaseException:\n"
        "    traceback.print_exc()\n";

    oflog("starting server.py");
    int rc = py_run(script);
    oflog("server exited rc=%d (details in ofhost-py.log)", rc);
    return NULL;
}

__attribute__((constructor))
static void ofhost_init(void) {
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, thread_main, NULL) != 0) {
        dprintf(2, "[OFHOST] pthread_create failed\n");
    }
}
