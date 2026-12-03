//
//  NESiriFix.m  —  只修一个点：让 Intents 的 INPreferences 能力检查通过
//
//  报错原文：
//    Use of the class <INPreferences: 0x...> from an app requires the entitlement
//    com.apple.developer.siri. Did you enable the Siri capability in your Xcode project?
//
//  机理：LiveContainer 用自己那张证书（AAAAA11111.com.kdt.livecontainer）重签 guest app，
//        运行时 entitlements 变成 LC.app 的那一套，com.apple.developer.siri 不存在；
//        Intents 在 INPreferences 初始化时用 SecTaskCopyValueForEntitlement 查这个键，
//        拿到 NULL 就抛 NSException，未捕获 → 进程死。
//
//  做法：只拦 SecTaskCopyValueForEntitlement / SecTaskCopyValuesForEntitlements，
//        对 com.apple.developer.siri 返回 kCFBooleanTrue，其它键原样透传。
//        两条通道同时挂：MSHookFunction（有 ellekit 时）+ __DATA,__interpose（无引擎也能生效）。
//
//  除此之外不碰任何东西：不改 app group、不改 keychain、不拦 exit、不遮注入痕迹。
//

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <unistd.h>
#import <time.h>
#import <stdarg.h>

typedef struct __SecTask *NESecTaskRef;

extern CFTypeRef SecTaskCopyValueForEntitlement(NESecTaskRef task, CFStringRef key, CFErrorRef *error);
extern CFDictionaryRef SecTaskCopyValuesForEntitlements(NESecTaskRef task, CFArrayRef keys, CFErrorRef *error);

static const char *kSiriKey = "com.apple.developer.siri";

#pragma mark - 日志

static void NESiriLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[NESiriFix] %@", msg);

    const char *lcHome = getenv("LC_HOME_PATH");
    NSString *base = lcHome && *lcHome ? [NSString stringWithUTF8String:lcHome] : NSHomeDirectory();
    NSString *dir = [base stringByAppendingPathComponent:@"Documents"];
    NSString *path = [dir stringByAppendingPathComponent:@"NESiriFix.log"];
    char ts[32] = "00:00:00";
    time_t now = time(NULL);
    struct tm tmv;
    if (localtime_r(&now, &tmv)) strftime(ts, sizeof(ts), "%H:%M:%S", &tmv);
    NSString *line = [NSString stringWithFormat:@"%s %@\n", ts, msg];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) {
        [line writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
}

#pragma mark - 真实函数指针

static CFTypeRef (*gRealGetEnt)(NESecTaskRef, CFStringRef, CFErrorRef *) = NULL;
static CFDictionaryRef (*gRealGetEnts)(NESecTaskRef, CFArrayRef, CFErrorRef *) = NULL;

#pragma mark - 替换实现

static CFTypeRef ne_getEnt(NESecTaskRef task, CFStringRef key, CFErrorRef *err) {
    if (gRealGetEnt) {
        CFTypeRef v = gRealGetEnt(task, key, err);
        if (v) return v;                       // 真有这个能力（比如 LC 自带的 healthkit）就原样给
    }
    if (key && CFGetTypeID(key) == CFStringGetTypeID() &&
        CFStringCompare(key, CFSTR("com.apple.developer.siri"), 0) == kCFCompareEqualTo) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{ NESiriLog(@"[+] granted com.apple.developer.siri"); });
        return (CFTypeRef)CFRetain(kCFBooleanTrue);
    }
    return NULL;
}

static CFDictionaryRef ne_getEnts(NESecTaskRef task, CFArrayRef keys, CFErrorRef *err) {
    CFMutableDictionaryRef out = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!out) return NULL;
    CFIndex n = keys ? CFArrayGetCount(keys) : 0;
    for (CFIndex i = 0; i < n; i++) {
        CFStringRef k = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
        if (!k) continue;
        CFTypeRef v = ne_getEnt(task, k, NULL);
        if (v) {
            CFDictionarySetValue(out, k, v);
            CFRelease(v);
        }
    }
    (void)err;
    return out;
}

#pragma mark - 装载

__attribute__((constructor))
static void NESiriFixInit(void) {
    @autoreleasepool {
        void *symVal = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        void *symVals = dlsym(RTLD_DEFAULT, "SecTaskCopyValuesForEntitlements");
        gRealGetEnt = (CFTypeRef (*)(NESecTaskRef, CFStringRef, CFErrorRef *))symVal;
        gRealGetEnts = (CFDictionaryRef (*)(NESecTaskRef, CFArrayRef, CFErrorRef *))symVals;

        typedef void (*MSHookFn)(void *, void *, void **);
        MSHookFn hookFn = (MSHookFn)dlsym(RTLD_DEFAULT, "MSHookFunction");
        if (!hookFn) {
            void *h = dlopen("/usr/lib/libsubstrate.dylib", RTLD_NOW);
            if (!h) h = dlopen("/usr/lib/libellekit.dylib", RTLD_NOW);
            if (h) hookFn = (MSHookFn)dlsym(h, "MSHookFunction");
        }
        if (hookFn && symVal) {
            void *old = NULL;
            hookFn(symVal, (void *)ne_getEnt, &old);
            if (old) gRealGetEnt = (CFTypeRef (*)(NESecTaskRef, CFStringRef, CFErrorRef *))old;
        }
        if (hookFn && symVals) {
            void *old = NULL;
            hookFn(symVals, (void *)ne_getEnts, &old);
            if (old) gRealGetEnts = (CFDictionaryRef (*)(NESecTaskRef, CFArrayRef, CFErrorRef *))old;
        }

        NESiriLog(@"=== NESiriFix 1.0.0 boot (pid=%d, engine=%s, getEnt=%s) ===",
                  (int)getpid(), hookFn ? "MSHookFunction" : "interpose-only",
                  gRealGetEnt ? "ok" : "nil");
    }
}

#pragma mark - interpose 表（无 hook 引擎时由 dyld 重定向）

typedef struct {
    const void *replacement;
    const void *replacee;
} NEInterposeTuple;

__attribute__((used, section("__DATA,__interpose")))
static const NEInterposeTuple gNESiriInterpose[] = {
    { (const void *)ne_getEnt,  (const void *)SecTaskCopyValueForEntitlement },
    { (const void *)ne_getEnts, (const void *)SecTaskCopyValuesForEntitlements },
};
