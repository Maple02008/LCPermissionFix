//
//  LCProbe.m — LiveContainer 注入探针（只观测，不 hook）
//
//  用途：把本 dylib 放进 LiveContainer 的 tweak 目录后启动 guest app：
//    · 如果 app 能起来、并且 Documents/LCShim/probe.log 出现 → dynld/签名/架构都正常，
//      闪退来自 LCPermissionFix 的 hook 逻辑（下一步换主库 + LCVerbose 抓点）。
//    · 如果 app 依旧秒退、probe.log 完全没有 → 根本没加载进来：
//      未签名 / 签名无效 / 架构不匹配 / LC 没开 TweakLoader。
//
//  本文件刻意不 import UIKit、不做任何 swizzle、不注册异常处理器，
//  所有逻辑包在 @try 里，保证"加载即记录、绝不主动杀进程"。
//

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>

static NSString *LCProbeHomePath(void) {
    const char *p = getenv("LC_HOME_PATH");
    if (p && strlen(p) > 1) return [NSString stringWithUTF8String:p];
    return NSHomeDirectory();
}

static void LCProbeAppend(NSString *text) {
    if (!text) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dir = [LCProbeHomePath() stringByAppendingPathComponent:@"Documents/LCShim"];
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL];
    NSString *path = [dir stringByAppendingPathComponent:@"probe.log"];
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
    if (![fm fileExistsAtPath:path]) {
        [fm createFileAtPath:path contents:data attributes:nil];
        return;
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) { [text writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:NULL]; return; }
    [fh seekToEndOfFile];
    [fh writeData:data];
    [fh closeFile];
}

static void LCProbeLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"yyyy-MM-dd HH:mm:ss.SSS";
    LCProbeAppend([NSString stringWithFormat:@"[%@] %@\n", [df stringFromDate:[NSDate date]], msg]);
}

static NSString *LCProbeEnvDump(void) {
    NSMutableString *s = [NSMutableString string];
    extern char **environ;
    for (char **e = environ; e && *e; e++) {
        if (strncmp(*e, "LC_", 3) == 0 || strncmp(*e, "DYLD_", 5) == 0) {
            [s appendFormat:@"    %s\n", *e];
        }
    }
    return s.length ? s : @"    (no LC_*/DYLD_* env)\n";
}

__attribute__((constructor))
static void LCProbeInit(void) {
    @try {
        LCProbeLog(@"=== LCProbe 1.0.0 loaded (pid=%d, uid=%d) ===", getpid(), getuid());

        uint32_t size = 0;
        _NSGetExecutablePath(NULL, &size);
        char *buf = (char *)calloc(size ? size : 4096, 1);
        if (buf && _NSGetExecutablePath(buf, &size) == 0) {
            LCProbeLog(@"    executable: %s", buf);
        }
        free(buf);

        CFBundleRef mainBundle = CFBundleGetMainBundle();
        CFStringRef ident = mainBundle ? CFBundleGetIdentifier(mainBundle) : NULL;
        LCProbeLog(@"    CFBundleIdentifier: %@",
                   ident ? (__bridge NSString *)ident : @"(nil)");

        LCProbeLog(@"    NSHomeDirectory: %@", LCProbeHomePath());
        LCProbeLog(@"    image count: %u", _dyld_image_count());

        Dl_info info;
        if (dladdr((const void *)&LCProbeInit, &info) && info.dli_fname) {
            LCProbeLog(@"    self image: %s", info.dli_fname);
        }

        void *sub = dlsym(RTLD_DEFAULT, "MSHookFunction");
        LCProbeLog(@"    MSHookFunction: %s", sub ? "present" : "absent");

        LCProbeLog(@"    env:\n%@", LCProbeEnvDump());
        LCProbeLog(@"=== LCProbe done (host bundle=%@) ===",
                   [[NSBundle mainBundle] bundleIdentifier] ?: @"(nil)");
    } @catch (NSException *e) {
        LCProbeAppend([NSString stringWithFormat:@"[!] probe exception %@: %@\n", e.name, e.reason]);
    }
}
