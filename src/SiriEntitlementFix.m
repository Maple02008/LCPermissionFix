//
//  SiriEntitlementFix.m  —  v2.0.0
//
//  取代原来的 SiriEntitlementFix.dylib（旧版只 swizzle 了 +[INVocabulary alloc] /
//  -[INVocabulary init] 让它返回 nil）。旧版为什么没用：
//
//    报错里的类名是 <INPreferences>，不是 INVocabulary。
//    iOS 的「能力门控类」（entitlement-gated classes）在**任何一个**被门控的类第一次
//    真正使用时检查一次进程 entitlements；报错文本里的 <INPreferences> 只是这一次
//    撞上的那个类。把 INVocabulary 拦掉，只是让 Intents 换个类名继续抛。
//    真正要拦的是「查 entitlements」这个动作本身。
//
//  LiveContainer 里 guest app 的运行时 entitlements 来自 LC.app 的签名
//  （AAAAA11111.com.kdt.livecontainer），没有 com.apple.developer.siri，于是门控必炸。
//
//  本库只做一件事：
//    SecTaskCopyValueForEntitlement / SecTaskCopyValuesForEntitlements
//      → 键以 com.apple.developer. 开头时返回 kCFBooleanTrue，其它键原样透传。
//    两条通道同时挂：MSHookFunction（有 ellekit 时）+ __DATA,__interpose（无引擎也生效）。
//
//  除此之外什么都不改：不碰 app group、keychain、exit/abort、DYLD_*、越狱路径。
//
//  可选开关（默认关闭，需要时在 Documents/ 下建同名空文件）：
//    SiriBlockINVocabulary  —— 恢复旧版行为：+[INVocabulary alloc] / -[INVocabulary init] 返回 nil
//    SiriGateStrict         —— 只放行 com.apple.developer.siri，其它 com.apple.developer.* 透传
//

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <unistd.h>
#import <time.h>
#import <stdarg.h>

typedef struct __SecTask *NESecTaskRef;

typedef CFTypeRef (*NESecGetEntFn)(NESecTaskRef, CFStringRef, CFErrorRef *);
typedef CFDictionaryRef (*NESecGetEntsFn)(NESecTaskRef, CFArrayRef, CFErrorRef *);

extern CFTypeRef SecTaskCopyValueForEntitlement(NESecTaskRef task, CFStringRef key, CFErrorRef *error);
extern CFDictionaryRef SecTaskCopyValuesForEntitlements(NESecTaskRef task, CFArrayRef keys, CFErrorRef *error);

static NESecGetEntFn gRealGetEnt = NULL;
static NESecGetEntsFn gRealGetEnts = NULL;

#pragma mark - 路径

static NSString *NEFixHome(void) {
    const char *lc = getenv("LC_HOME_PATH");
    if (lc && *lc) return [NSString stringWithUTF8String:lc];
    return NSHomeDirectory();
}

static BOOL NEFlagFile(NSString *name) {
    NSString *p = [[NEFixHome() stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:name];
    return [[NSFileManager defaultManager] fileExistsAtPath:p];
}

#pragma mark - 日志

static void NEFixLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    NSLog(@"[SiriEntitlementFix] %@", msg);

    char ts[32] = "00:00:00";
    time_t now = time(NULL);
    struct tm tmv;
    if (localtime_r(&now, &tmv)) strftime(ts, sizeof(ts), "%H:%M:%S", &tmv);

    NSString *path = [[NEFixHome() stringByAppendingPathComponent:@"Documents"]
                      stringByAppendingPathComponent:@"SiriEntitlementFix.log"];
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

#pragma mark - 被门控能力的判定

static BOOL NEShouldGrant(CFStringRef key) {
    if (!key || CFGetTypeID(key) != CFStringGetTypeID()) return NO;
    if (CFStringCompare(key, CFSTR("com.apple.developer.siri"), 0) == kCFCompareEqualTo) return YES;
    if (NEFlagFile(@"SiriGateStrict")) return NO;
    static CFStringRef prefix = NULL;
    if (!prefix) prefix = CFStringCreateWithCString(NULL, "com.apple.developer.", kCFStringEncodingUTF8);
    return CFStringHasPrefix(key, prefix);
}

#pragma mark - 替换实现

static CFTypeRef ne_getEnt(NESecTaskRef task, CFStringRef key, CFErrorRef *err) {
    if (gRealGetEnt) {
        CFTypeRef v = gRealGetEnt(task, key, err);
        if (v) return v;                       // 进程真有这个能力就原样给
    }
    if (NEShouldGrant(key)) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{ NEFixLog(@"[+] granting %@", (__bridge NSString *)key); });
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

#pragma mark - 旧版遗留行为（默认关闭）

static id ne_block_init(id self, SEL _cmd) {
    NEFixLog(@"[-] blocked -[INVocabulary init]");
    return nil;
}

static id ne_block_alloc(id self, SEL _cmd) {
    NEFixLog(@"[-] blocked +[INVocabulary alloc]");
    return nil;
}

static void NEInstallINVocabularyBlock(void) {
    if (!NEFlagFile(@"SiriBlockINVocabulary")) return;
    Class cls = objc_getClass("INVocabulary");
    if (!cls) {
        void *h = dlopen("/System/Library/Frameworks/Intents.framework/Intents", RTLD_LAZY);
        if (h) { dlsym(h, "OBJC_CLASS_$_INVocabulary"); cls = objc_getClass("INVocabulary"); }
    }
    if (!cls) { NEFixLog(@"[-] INVocabulary not found"); return; }
    Method mInit = class_getInstanceMethod(cls, sel_registerName("init"));
    if (mInit) method_setImplementation(mInit, (IMP)ne_block_init);
    Method mAlloc = class_getClassMethod(cls, sel_registerName("alloc"));
    if (mAlloc) method_setImplementation(mAlloc, (IMP)ne_block_alloc);
    NEFixLog(@"[.] INVocabulary block: init=%s alloc=%s", mInit ? "yes" : "no", mAlloc ? "yes" : "no");
}

#pragma mark - 装载

__attribute__((constructor))
static void SiriEntitlementFixInit(void) {
    @autoreleasepool {
        void *symVal = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        void *symVals = dlsym(RTLD_DEFAULT, "SecTaskCopyValuesForEntitlements");
        gRealGetEnt = (NESecGetEntFn)symVal;
        gRealGetEnts = (NESecGetEntsFn)symVals;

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
            if (old) gRealGetEnt = (NESecGetEntFn)old;
        }
        if (hookFn && symVals) {
            void *old = NULL;
            hookFn(symVals, (void *)ne_getEnts, &old);
            if (old) gRealGetEnts = (NESecGetEntsFn)old;
        }

        NEFixLog(@"=== SiriEntitlementFix 2.0.0 boot (pid=%d, engine=%s, getEnt=%s, strict=%s) ===",
                 (int)getpid(),
                 hookFn ? "MSHookFunction" : "interpose-only",
                 gRealGetEnt ? "ok" : "nil",
                 NEFlagFile(@"SiriGateStrict") ? "yes" : "no");

        NEInstallINVocabularyBlock();
    }
}

#pragma mark - interpose 表

typedef struct {
    const void *replacement;
    const void *replacee;
} NEInterposeTuple;

__attribute__((used, section("__DATA,__interpose")))
static const NEInterposeTuple gNEInterposeTable[] = {
    { (const void *)ne_getEnt,  (const void *)SecTaskCopyValueForEntitlement },
    { (const void *)ne_getEnts, (const void *)SecTaskCopyValuesForEntitlements },
};
