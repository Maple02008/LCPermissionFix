// NEMusicFix.dylib —— 网易云音乐 (com.netease.cloudmusic) 在 LiveContainer 容器内启动即闪退的修复库
//
// 实测依据（来自 网易云音乐_9.6.35_decrypted.ipa 的 Payload/neteasemusic.app/neteasemusic）：
//   * 原始 App Store entitlements（code signature slot 5）：
//       application-identifier                = 43B53CMF9D.com.netease.cloudmusic
//       com.apple.developer.team-identifier   = 43B53CMF9D
//       com.apple.security.application-groups = ['group.com.netease.cloudmusic']
//       keychain-access-groups                = ['43B53CMF9D.com.netease.playlive']
//       aps-environment                       = production
//       com.apple.developer.associated-domains = applinks:music.163.com / m.music.163.com / m.igame.163.com
//       com.apple.developer.applesignin        = ['Default']
//       com.apple.developer.mediasetup         = ['5F9F6C8A-3FDB-4C25-99E5-DBEB5D735E94']
//       + networking.wifi-info / multicast / siri / carplay-audio / playable-content /
//         usernotifications.time-sensitive / usernotifications.communication /
//         device-information.user-assigned-device-name / kernel.increased-memory-limit /
//         kernel.extended-virtual-addressing / beta-reports-active
//   * 二进制里有 __RESTRICT,__restrict 段（dyld 会忽略所有 DYLD_* 环境变量），
//     以及 APSecuritySDK（支付宝风控，内置越狱 / 重签名 / 注入扫描：路径列表、
//     DYLD_INSERT_LIBRARIES、restict、resign、rebuild、personSign、Injectplugs、
//     mobileprovision、<key>TeamName</key>）。
//   * header 还有 15016 字节 slack，LiveContainer 用 insertDylibCommand 注入是可行的。
//
// LiveContainer 里 guest app 拿不到任何 provisioning entitlements：app group 查不到
// （containerURLForSecurityApplicationGroupIdentifier: 返回 nil → Swift 强解包 / 字典取值直接崩）、
// keychain 组对不上（SecItemAdd 返回 -34018）、aps/associated-domains 全空，
// 再叠加越狱/注入扫描把 LC 的 TweakLoader 当成作弊环境 → 启动阶段就退出。
// 本库就是把这三层全部补上。
//
// 日志: <LC_HOME_PATH>/Documents/NEFix/nefix.log
// 配置: <LC_HOME_PATH>/Documents/NEFix.plist（全部默认 YES）
// 禁用: 建一个空文件 Documents/NEFix.disable 即整体跳过

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <unistd.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <errno.h>
#import <signal.h>
#import <fcntl.h>
#import <time.h>

static NSString *const kNEFixVersion = @"1.0.3";

#pragma mark - 裸启动标记（纯 C，不碰 Objective-C / 不依赖 Foundation 初始化）
//
// 目的：dyld 加载成功 / 构造函数被调用 / 走到哪一步，都要留下痕迹。
// 如果连 nefix-boot.log 都没有，就说明 dylib 根本没加载（签名被拒 / 注入没生效），
// 与库内部代码无关。写到 5 个候选位置，任何一个能读到就够。

static void NERawWriteAll(const char *msg) {
    const char *lc  = getenv("LC_HOME_PATH");
    const char *home = getenv("HOME");
    char paths[5][PATH_MAX];
    int n = 0;
    if (lc && *lc)   snprintf(paths[n++], PATH_MAX, "%s/Documents/nefix-boot.log", lc);
    if (home && *home) {
        snprintf(paths[n++], PATH_MAX, "%s/Documents/nefix-boot.log", home);
        snprintf(paths[n++], PATH_MAX, "%s/tmp/nefix-boot.log", home);
        snprintf(paths[n++], PATH_MAX, "%s/Library/Caches/nefix-boot.log", home);
    }
    snprintf(paths[n++], PATH_MAX, "/tmp/nefix-boot.log");

    size_t len = strlen(msg);
    for (int i = 0; i < n; i++) {
        int fd = open(paths[i], O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd < 0) continue;
        ssize_t w = write(fd, msg, len);
        (void)w;
        close(fd);
    }
}

__attribute__((constructor(101)))
static void NERawBootMark(void) {
    char buf[PATH_MAX * 3];
    char exe[PATH_MAX];
    uint32_t sz = (uint32_t)sizeof(exe);
    if (_NSGetExecutablePath(exe, &sz) != 0) snprintf(exe, sizeof(exe), "?");

    Dl_info di;
    const char *self = "?";
    if (dladdr((void *)&NERawBootMark, &di) && di.dli_fname) self = di.dli_fname;

    const char *lch  = getenv("LC_HOME_PATH")  ? getenv("LC_HOME_PATH")  : "(unset)";
    const char *home = getenv("HOME")          ? getenv("HOME")          : "(unset)";
    const char *ins  = getenv("DYLD_INSERT_LIBRARIES") ? getenv("DYLD_INSERT_LIBRARIES") : "(unset)";

    snprintf(buf, sizeof(buf),
             "=== RAW BOOT pid=%d self=%s exe=%s home=%s LC_HOME_PATH=%s DYLD_INSERT=%s images=%u t=%ld ===\n",
             (int)getpid(), self, exe, home, lch, ins, _dyld_image_count(), (long)time(NULL));
    NERawWriteAll(buf);
    NSLog(@"[NEMusicFix] %s", buf);
}

#pragma mark - 路径 / 日志

static NSString *gNEHomePath = nil;

static NSString *NEHomePath(void) {
    if (gNEHomePath) return gNEHomePath;
    const char *env = getenv("LC_HOME_PATH");
    if (env && *env) {
        gNEHomePath = [NSString stringWithUTF8String:env];
    } else {
        gNEHomePath = NSHomeDirectory();
    }
    if (!gNEHomePath) gNEHomePath = @"/tmp";
    return gNEHomePath;
}

static NSString *NELogDir(void) {
    return [NEHomePath() stringByAppendingPathComponent:@"Documents/NEFix"];
}

static void NEAppendFile(NSString *path, NSString *text) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) {
        [fm createDirectoryAtPath:[path stringByDeletingLastPathComponent]
      withIntermediateDirectories:YES attributes:nil error:NULL];
        [text writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) return;
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[text dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } @catch (NSException *e) {
        (void)e;
    }
}

static BOOL gNEVerbose = NO;

static void NELog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    static NSDateFormatter *df = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        df = [NSDateFormatter new];
        df.dateFormat = @"HH:mm:ss.SSS";
    });
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [df stringFromDate:[NSDate date]], msg];
    // 双写：nefix.log（人看）+ NSLog（LiveContainer 的控制台/系统日志里也能看到）
    NSLog(@"[NEMusicFix] %@", msg);
    NSString *path = [NELogDir() stringByAppendingPathComponent:@"nefix.log"];
    NEAppendFile(path, line);
    // 备用落点：Documents/nefix.log（万一 NEFix 子目录建不出来）
    NSString *alt = [NEHomePath() stringByAppendingPathComponent:@"Documents/nefix.log"];
    NEAppendFile(alt, line);
}

#pragma mark - 配置

static id NEOpt(NSString *key, id fallback) {
    static NSDictionary *cfg = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *p = [NEHomePath() stringByAppendingPathComponent:@"Documents/NEFix.plist"];
        cfg = [NSDictionary dictionaryWithContentsOfFile:p];
        if (!cfg) cfg = @{};
    });
    id v = cfg[key];
    return v ?: fallback;
}

static BOOL NEFlag(NSString *key) {
    return [NEOpt(key, @YES) boolValue];
}

#pragma mark - 通用 hook 工具

typedef void (*NEMSHookFunction_t)(void *function, void *replacement, void **result);

static NEMSHookFunction_t gMSHook = NULL;
static BOOL gHookAvailable = NO;

static void NEResolveHookEngine(void) {
    gMSHook = (NEMSHookFunction_t)dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!gMSHook) {
        void *h = dlopen("/usr/lib/libsubstrate.dylib", RTLD_NOW);
        if (!h) h = dlopen("/usr/lib/libellekit.dylib", RTLD_NOW);
        if (h) gMSHook = (NEMSHookFunction_t)dlsym(h, "MSHookFunction");
    }
    gHookAvailable = (gMSHook != NULL);
}

static void *NEHookSymbol(const char *name, void *replacement, const char *tag) {
    void *want = dlsym(RTLD_DEFAULT, name);
    if (!want) { NELog(@"[-] symbol %s not found (%s)", name, tag); return NULL; }
    if (!gHookAvailable) {
        // 没有 ellekit / MSHookFunction：只靠 __DATA,__interpose 表接住调用
        NELog(@"[-] no MSHookFunction, interpose-only for %s", tag);
        return want;
    }
    void *old = NULL;
    gMSHook(want, replacement, &old);
    return old ? old : want;
}

static BOOL NESwizzleClassMethod(Class cls, SEL sel, IMP newImp, IMP *outOld) {
    Method m = class_getClassMethod(cls, sel);
    if (!m) return NO;
    if (outOld) *outOld = method_getImplementation(m);
    method_setImplementation(m, newImp);
    return YES;
}

static BOOL NESwizzleInstanceMethod(Class cls, SEL sel, IMP newImp, IMP *outOld) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NO;
    if (outOld) *outOld = method_getImplementation(m);
    method_setImplementation(m, newImp);
    return YES;
}

#pragma mark - ① 自身 entitlement

#pragma mark - dyld interpose (无 hook 引擎时的兜底通道)

typedef struct {
    const void *replacement;
    const void *replacee;
} NEInterposeTuple;

static int NEInterposeCount(void);

static CFTypeRef (*orig_SecTaskCopyValueForEntitlement)(void *task, CFStringRef key, CFErrorRef *err);
static CFDictionaryRef (*orig_SecTaskCopyValuesForEntitlements)(void *task, CFArrayRef keys, CFErrorRef *err);

static CFTypeRef NEPlainEntitlement(CFStringRef key);

static CFTypeRef NEOwnEntitlement(CFStringRef key) {
    if (!orig_SecTaskCopyValueForEntitlement) return NULL;
    void *(*createFromSelf)(void) = (void *(*)(void))dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
    if (!createFromSelf) return NULL;
    void *task = createFromSelf();
    if (!task) return NULL;
    return orig_SecTaskCopyValueForEntitlement(task, key, NULL);
}

static NSString *NETeamID(void) {
    static NSString *team = nil;
    if (team) return team;
    CFTypeRef v = NEOwnEntitlement(CFSTR("application-identifier"));
    if (v) {
        if (CFGetTypeID(v) == CFStringGetTypeID()) {
            NSString *s = (__bridge NSString *)v;
            NSArray *parts = [s componentsSeparatedByString:@"."];
            if (parts.count > 1) team = parts.firstObject;
        }
        CFRelease(v);
    }
    if (!team) team = @"43B53CMF9D";
    return team;
}

static NSString *NEKeychainGroup(void) {
    static NSString *grp = nil;
    if (grp) return grp;
    CFTypeRef v = NEOwnEntitlement(CFSTR("keychain-access-groups"));
    if (v) {
        if (CFGetTypeID(v) == CFArrayGetTypeID()) {
            NSArray *a = (__bridge NSArray *)v;
            if (a.count) grp = a.firstObject;
        }
        CFRelease(v);
    }
    return grp;
}

static NSString *NEGuestBundleId(void) {
    static NSString *bid = nil;
    if (bid) return bid;
    NSArray *envKeys = @[@"LC_BUNDLE_ID", @"LCGuestBundleIdentifier", @"LC_APP_BUNDLE_ID"];
    for (NSString *k in envKeys) {
        const char *v = getenv(k.UTF8String);
        if (v && *v) { bid = [NSString stringWithUTF8String:v]; break; }
    }
    if (!bid) bid = [[NSBundle mainBundle] bundleIdentifier];
    if ([bid isEqualToString:@"com.kdt.livecontainer"] ||
        [bid isEqualToString:@"com.kdt.livecontainer.LiveProcess"]) {
        bid = @"com.netease.cloudmusic";
    }
    return bid ?: @"com.netease.cloudmusic";
}

#pragma mark - ② entitlement 合成（网易云真实值）

static CFTypeRef NESynthesizeEntitlement(CFStringRef key) {
    NSString *k = (__bridge NSString *)key;
    NSString *bid = NEGuestBundleId();
    NSString *team = NETeamID();

    static NSDictionary *bools = nil;
    static NSDictionary *arrays = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        bools = @{
            @"com.apple.developer.kernel.increased-memory-limit": @YES,
            @"com.apple.developer.kernel.extended-virtual-addressing": @YES,
            @"com.apple.developer.networking.wifi-info": @YES,
            @"com.apple.developer.networking.multicast": @YES,
            @"com.apple.developer.siri": @YES,
            @"com.apple.developer.carplay-audio": @YES,
            @"com.apple.developer.playable-content": @YES,
            @"com.apple.developer.usernotifications.time-sensitive": @YES,
            @"com.apple.developer.usernotifications.communication": @YES,
            @"com.apple.developer.device-information.user-assigned-device-name": @YES,
            @"com.apple.developer.homekit": @YES,
            @"com.apple.developer.game-center": @YES,
            @"com.apple.developer.family-controls": @YES,
            @"com.apple.developer.sensorkit": @YES,
            @"com.apple.developer.healthkit": @YES,
            @"com.apple.developer.contacts.notes": @YES,
            @"com.apple.developer.avfoundation.multitasking-camera-access": @YES,
            @"com.apple.developer.coremedia.hls.low-latency": @YES,
            @"com.apple.developer.media-device-identifiers": @YES,
            @"com.apple.developer.location.push": @YES,
            @"com.apple.developer.payment-pass-provisioning": @YES,
            @"com.apple.developer.in-app-payments": @YES,
            @"beta-reports-active": @YES,
        };
        arrays = @{
            @"com.apple.developer.associated-domains": @[
                @"applinks:music.163.com",
                @"applinks:m.music.163.com",
                @"applinks:m.igame.163.com",
                @"webcredentials:music.163.com",
            ],
            @"com.apple.developer.applesignin": @[@"Default"],
            @"com.apple.security.application-groups": @[@"group.com.netease.cloudmusic"],
            @"com.apple.developer.mediasetup": @[@"5F9F6C8A-3FDB-4C25-99E5-DBEB5D735E94"],
            @"com.apple.developer.icloud-services": @[@"CloudKit"],
            @"com.apple.developer.icloud-container-identifiers": @[[NSString stringWithFormat:@"iCloud.%@", bid]],
            @"com.apple.developer.ubiquity-kvstore-identifier": @[[NSString stringWithFormat:@"%@.%@", team, bid]],
            @"com.apple.developer.nfc.readersession.formats": @[@"NDEF", @"TAG"],
            @"com.apple.developer.pass-type-identifiers": @[[NSString stringWithFormat:@"%@.*", team]],
            @"com.apple.developer.networking.networkextension": @[@"packet-tunnel-provider", @"app-proxy-provider"],
            @"com.apple.developer.networking.vpn.api": @[@"allow-vpn"],
        };
    });

    if ([k isEqualToString:@"aps-environment"]) {
        return (CFTypeRef)CFBridgingRetain(@"production");
    }
    if ([k isEqualToString:@"application-identifier"]) {
        return (CFTypeRef)CFBridgingRetain([NSString stringWithFormat:@"%@.%@", team, bid]);
    }
    if ([k isEqualToString:@"com.apple.developer.team-identifier"]) {
        return (CFTypeRef)CFBridgingRetain(team);
    }
    if ([k isEqualToString:@"keychain-access-groups"]) {
        // 只能给 LiveContainer 宿主真实的 keychain 组，否则 SecItemAdd 直接 -34018
        NSString *grp = NEKeychainGroup();
        if (grp) return (CFTypeRef)CFBridgingRetain(@[grp]);
        return NULL;
    }
    id v = bools[k];
    if (v) return (CFTypeRef)CFBridgingRetain(v);
    v = arrays[k];
    if (v) return (CFTypeRef)CFBridgingRetain(v);
    if ([k hasPrefix:@"com.apple.developer."]) {
        // Intents / HealthKit / HomeKit 这类框架一看到 nil 就抛 NSException，
        // 对没显式建模的能力统一回 YES，把「缺键」变成「有键但功能会失败」。
        if (gNEVerbose) NELog(@"[+] fallback entitlement %@ -> YES", k);
        return (CFTypeRef)CFBridgingRetain(@YES);
    }
    return NULL;
}

static CFTypeRef ne_SecTaskCopyValueForEntitlement(void *task, CFStringRef key, CFErrorRef *err) {
    CFTypeRef v = orig_SecTaskCopyValueForEntitlement ? orig_SecTaskCopyValueForEntitlement(task, key, err) : NULL;
    if (v) return v;
    CFTypeRef s = NESynthesizeEntitlement(key);
    if (s) {
        if (gNEVerbose) NELog(@"[+] synthesized entitlement %@", (__bridge NSString *)key);
        return s;
    }
    return NULL;
}

static CFDictionaryRef ne_SecTaskCopyValuesForEntitlements(void *task, CFArrayRef keys, CFErrorRef *err) {
    CFMutableDictionaryRef out = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!out) return NULL;
    for (CFIndex i = 0; i < CFArrayGetCount(keys); i++) {
        CFStringRef k = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
        if (!k) continue;
        CFTypeRef v = ne_SecTaskCopyValueForEntitlement(task, k, NULL);
        if (v) {
            CFDictionarySetValue(out, k, v);
            CFRelease(v);
        }
    }
    (void)err;
    return out;
}

#pragma mark - ③ app group 容器

static NSString *NESanitize(NSString *s) {
    NSMutableString *m = [NSMutableString stringWithString:s ?: @"unknown"];
    NSCharacterSet *bad = [[NSCharacterSet alphanumericCharacterSet] invertedSet];
    NSRange r;
    while ((r = [m rangeOfCharacterFromSet:bad]).location != NSNotFound) {
        [m replaceCharactersInRange:r withString:@"_"];
    }
    return m;
}

static NSURL *NEGroupContainerURL(NSString *group) {
    if (!group.length) return nil;
    NSString *base = [NEHomePath() stringByAppendingPathComponent:@"Library/Group Containers"];
    NSString *dir = [base stringByAppendingPathComponent:NESanitize(group)];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:dir]) {
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL];
    }
    return [NSURL fileURLWithPath:dir isDirectory:YES];
}

static id (*orig_containerURLForGroup)(id, SEL, NSString *);
static id ne_containerURLForGroup(id self, SEL _cmd, NSString *group) {
    id url = orig_containerURLForGroup ? orig_containerURLForGroup(self, _cmd, group) : nil;
    if (url) return url;
    NSURL *u = NEGroupContainerURL(group);
    if (u) NELog(@"[+] app group %@ -> %@", group, u.path);
    return u;
}

#pragma mark - ④ keychain

static NSString *gNEKCGroup = nil;

static void NEPrepareKeychainGroup(void) {
    gNEKCGroup = NEKeychainGroup();
    NELog(@"[.] keychain group = %@", gNEKCGroup ?: @"(none)");
}

static NSMutableDictionary *NERewriteKeychainQuery(NSDictionary *query) {
    if (![query isKindOfClass:[NSDictionary class]]) return nil;
    NSMutableDictionary *q = [query mutableCopy];
    NSString *group = q[(__bridge id)kSecAttrAccessGroup];
    if (!gNEKCGroup) return q;
    if (group && ![group isEqualToString:gNEKCGroup]) {
        if (gNEVerbose) NELog(@"[*] rewrite keychain group %@ -> %@", group, gNEKCGroup);
        q[(__bridge id)kSecAttrAccessGroup] = gNEKCGroup;
    }
    return q;
}

static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);

static OSStatus ne_SecItemAdd(CFDictionaryRef attrs, CFTypeRef *result) {
    NSMutableDictionary *q = NERewriteKeychainQuery((__bridge NSDictionary *)attrs);
    OSStatus st = orig_SecItemAdd ? orig_SecItemAdd((__bridge CFDictionaryRef)q, result) : errSecUnimplemented;
    if (st == errSecMissingEntitlement && orig_SecItemAdd) {
        NSMutableDictionary *q2 = [q mutableCopy];
        [q2 removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
        st = orig_SecItemAdd((__bridge CFDictionaryRef)q2, result);
        NELog(@"[*] SecItemAdd -34018 retry -> %d", (int)st);
    }
    return st;
}

static OSStatus ne_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    NSMutableDictionary *q = NERewriteKeychainQuery((__bridge NSDictionary *)query);
    OSStatus st = orig_SecItemCopyMatching ? orig_SecItemCopyMatching((__bridge CFDictionaryRef)q, result) : errSecUnimplemented;
    if (st == errSecMissingEntitlement && orig_SecItemCopyMatching) {
        NSMutableDictionary *q2 = [q mutableCopy];
        [q2 removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
        st = orig_SecItemCopyMatching((__bridge CFDictionaryRef)q2, result);
        NELog(@"[*] SecItemCopyMatching -34018 retry -> %d", (int)st);
    }
    return st;
}

static OSStatus ne_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs) {
    NSMutableDictionary *q = NERewriteKeychainQuery((__bridge NSDictionary *)query);
    OSStatus st = orig_SecItemUpdate ? orig_SecItemUpdate((__bridge CFDictionaryRef)q, attrs) : errSecUnimplemented;
    if (st == errSecMissingEntitlement && orig_SecItemUpdate) {
        NSMutableDictionary *q2 = [q mutableCopy];
        [q2 removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
        st = orig_SecItemUpdate((__bridge CFDictionaryRef)q2, attrs);
    }
    return st;
}

static OSStatus ne_SecItemDelete(CFDictionaryRef query) {
    NSMutableDictionary *q = NERewriteKeychainQuery((__bridge NSDictionary *)query);
    OSStatus st = orig_SecItemDelete ? orig_SecItemDelete((__bridge CFDictionaryRef)q) : errSecUnimplemented;
    if (st == errSecMissingEntitlement && orig_SecItemDelete) {
        NSMutableDictionary *q2 = [q mutableCopy];
        [q2 removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
        st = orig_SecItemDelete((__bridge CFDictionaryRef)q2);
    }
    return st;
}

#pragma mark - ⑤ 越狱 / 重签名 / 注入痕迹遮蔽

static NSArray<NSString *> *NEJailbreakPaths(void) {
    static NSArray *paths = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        paths = @[
            @"/Applications/Cydia.app",
            @"/Library/MobileSubstrate",
            @"/Library/MobileSubstrate/MobileSubstrate.dylib",
            @"/Library/MobileSubstrate/CydiaSubstrate.dylib",
            @"/Library/MobileSubstrate/DynamicLibraries",
            @"/var/jb",
            @"/jb",
            @"/var/lib/cydia",
            @"/var/lib/dpkg/info/mobilesubstrate.md5sums",
            @"/etc/apt",
            @"/etc/apt/sources.list.d/electra.list",
            @"/etc/apt/sources.list.d/sileo.sources",
            @"/etc/apt/undecimus/undecimus.list",
            @"/.bootstrapped_electra",
            @"/.installed_unc0ver",
            @"/.cydia_no_stash",
            @"/usr/sbin/sshd",
            @"/usr/sbin/frida-server",
            @"/usr/bin/ssh",
            @"/usr/libexec/ssh-keysign",
            @"/usr/libexec/cydia/firmware.sh",
            @"/usr/lib/libjailbreak.dylib",
            @"/usr/lib/nekojb",
            @"/usr/share/jailbreak/injectme.plist",
            @"/private/var/mobile/Library/SBSettings/Themes",
            @"/private/var/cache/apt",
            @"/var/cache/apt",
            @"/var/cache/clutch_cracked.plist",
            @"/var/lib/clutch/overdrive.dylib",
            @"/cores/jbloader",
            @"/var/tmp/entitlements_afc2d.xml",
            @"/Applications/blackra1n.app",
            @"/Applications/FakeCarrier.app",
            @"/Applications/IntelliScreen.app",
            @"/var/log/apt",
            @"/etc/ssh/sshd_config",
        ];
    });
    return paths;
}

static BOOL NEPathIsSuspicious(NSString *path) {
    if (!NEFlag(@"NEJailbreakFilter") || !path.length) return NO;
    for (NSString *p in NEJailbreakPaths()) {
        if ([path isEqualToString:p] || [path hasPrefix:[p stringByAppendingString:@"/"]]) return YES;
    }
    return NO;
}

static int (*orig_access)(const char *, int);
static int ne_access(const char *path, int mode) {
    if (path && NEPathIsSuspicious([NSString stringWithUTF8String:path])) {
        if (gNEVerbose) NELog(@"[*] access blocked %s", path);
        errno = ENOENT;
        return -1;
    }
    return orig_access ? orig_access(path, mode) : -1;
}

static int (*orig_stat)(const char *, struct stat *);
static int ne_stat(const char *path, struct stat *buf) {
    if (path && NEPathIsSuspicious([NSString stringWithUTF8String:path])) {
        errno = ENOENT;
        return -1;
    }
    return orig_stat ? orig_stat(path, buf) : -1;
}

static int (*orig_lstat)(const char *, struct stat *);
static int ne_lstat(const char *path, struct stat *buf) {
    if (path && NEPathIsSuspicious([NSString stringWithUTF8String:path])) {
        errno = ENOENT;
        return -1;
    }
    return orig_lstat ? orig_lstat(path, buf) : -1;
}

static FILE *(*orig_fopen)(const char *, const char *);
static FILE *ne_fopen(const char *path, const char *mode) {
    if (path && NEPathIsSuspicious([NSString stringWithUTF8String:path])) {
        errno = ENOENT;
        return NULL;
    }
    return orig_fopen ? orig_fopen(path, mode) : NULL;
}

static BOOL (*orig_fm_fileExists)(id, SEL, NSString *);
static BOOL ne_fm_fileExists(id self, SEL _cmd, NSString *path) {
    if (NEPathIsSuspicious(path)) {
        if (gNEVerbose) NELog(@"[*] fileExists blocked %@", path);
        return NO;
    }
    return orig_fm_fileExists ? orig_fm_fileExists(self, _cmd, path) : NO;
}

static BOOL (*orig_fm_fileExistsIsDir)(id, SEL, NSString *, BOOL *);
static BOOL ne_fm_fileExistsIsDir(id self, SEL _cmd, NSString *path, BOOL *isDir) {
    if (NEPathIsSuspicious(path)) {
        if (isDir) *isDir = NO;
        return NO;
    }
    return orig_fm_fileExistsIsDir ? orig_fm_fileExistsIsDir(self, _cmd, path, isDir) : NO;
}

// 隐藏我们自己和 LC 的 image 名，避免 NEHook / APSecuritySDK 枚举 _dyld_get_image_name 抓到注入痕迹
static const char *(*orig_dyld_get_image_name)(uint32_t);
static const char *ne_dyld_get_image_name(uint32_t idx) {
    const char *name = orig_dyld_get_image_name ? orig_dyld_get_image_name(idx) : NULL;
    if (!name) return name;
    static int hiding = -1;
    if (hiding < 0) hiding = NEFlag(@"NEHideInjection") ? 1 : 0;
    if (!hiding) return name;
    if (strstr(name, "TweakLoader") || strstr(name, "Tweaks") ||
        strstr(name, "NEMusicFix") || strstr(name, "LCPermission") ||
        strstr(name, "frida") || strstr(name, "Substrate") ||
        strstr(name, "LiveContainer")) {
        // 返回编译期常量，绝不留共享可变缓冲区（这条路径会被 dyld / 第三方反复调用）
        return "/usr/lib/libSystem.B.dylib";
    }
    return name;
}

static char *(*orig_getenv)(const char *);
static char *ne_getenv(const char *name) {
    if (!name || !NEFlag(@"NEHideInjection")) return orig_getenv ? orig_getenv(name) : NULL;
    if (strcmp(name, "DYLD_INSERT_LIBRARIES") == 0 ||
        strcmp(name, "DYLD_LIBRARY_PATH") == 0 ||
        strcmp(name, "DYLD_FRAMEWORK_PATH") == 0 ||
        strcmp(name, "DYLD_FORCE_FLAT_NAMESPACE") == 0 ||
        strncmp(name, "LC_", 3) == 0) {
        return NULL;
    }
    return orig_getenv ? orig_getenv(name) : NULL;
}

#pragma mark - ⑥ exit / abort 兜底（把暗杀改成写日志）

static void (*orig_exit)(int);
static void (*orig__exit)(int);
static void (*orig_abort)(void);
static int (*orig_kill)(pid_t, int);
static int (*orig_raise)(int);

static void NEDumpBacktrace(const char *why) {
    int (*bt)(void **, int) = (int (*)(void **, int))dlsym(RTLD_DEFAULT, "backtrace");
    char **(*bts)(void *const *, int) = (char **(*)(void *const *, int))dlsym(RTLD_DEFAULT, "backtrace_symbols");
    if (!bt || !bts) { NELog(@"[!] %s (no backtrace)", why); return; }
    void *frames[48];
    int n = bt(frames, 48);
    char **syms = bts(frames, n);
    NSMutableString *s = [NSMutableString stringWithFormat:@"\n===== %s =====", why];
    if (syms) {
        for (int i = 0; i < n; i++) [s appendFormat:@"\n  #%d %s", i, syms[i]];
        free(syms);
    }
    NELog(@"%@", s);
}

static int gNEExitGuard = 0;

static void ne_exit(int code) {
    if (NEFlag(@"NEGuardExit") && gNEExitGuard < 3) {
        gNEExitGuard++;
        NEDumpBacktrace("exit() intercepted");
        return;
    }
    if (orig_exit) orig_exit(code);
}

static void ne__exit(int code) {
    if (NEFlag(@"NEGuardExit") && gNEExitGuard < 3) {
        gNEExitGuard++;
        NEDumpBacktrace("_exit() intercepted");
        return;
    }
    if (orig__exit) orig__exit(code);
}

static void ne_abort(void) {
    if (NEFlag(@"NEGuardExit") && gNEExitGuard < 3) {
        gNEExitGuard++;
        NEDumpBacktrace("abort() intercepted");
        return;
    }
    if (orig_abort) orig_abort();
}

static int ne_kill(pid_t pid, int sig) {
    if (NEFlag(@"NEGuardExit") && pid == getpid() && (sig == SIGKILL || sig == SIGABRT || sig == SIGTERM)) {
        NEDumpBacktrace("kill(self) intercepted");
        return 0;
    }
    return orig_kill ? orig_kill(pid, sig) : -1;
}

static int ne_raise(int sig) {
    if (NEFlag(@"NEGuardExit") && (sig == SIGKILL || sig == SIGABRT)) {
        NEDumpBacktrace("raise() intercepted");
        return 0;
    }
    return orig_raise ? orig_raise(sig) : -1;
}

#pragma mark - ⑦ 未捕获异常

static void NEUncaughtHandler(NSException *e) {
    NELog(@"[x] uncaught %@: %@\n%@", e.name, e.reason, [e callStackSymbols]);
}

#pragma mark - 启动

__attribute__((constructor)) static void NEMusicFixInit(void) {
    @autoreleasepool {
        @try {
            if ([[NSFileManager defaultManager] fileExistsAtPath:
                 [NEHomePath() stringByAppendingPathComponent:@"Documents/NEFix.disable"]]) {
                NELog(@"=== NEMusicFix %@ disabled by NEFix.disable ===", kNEFixVersion);
                return;
            }

            gNEVerbose = NEFlag(@"NEVerbose");
            NELog(@"=== NEMusicFix %@ boot (pid=%d, bundle=%@, home=%@) ===",
                  kNEFixVersion, getpid(), [[NSBundle mainBundle] bundleIdentifier], NEHomePath());

            NEResolveHookEngine();
            NELog(@"[.] hook engine: %s", gHookAvailable ? "ok" : "none");

            NELog(@"[>] stage1 entitlement");
            // ① entitlement
            if (NEFlag(@"NEEnableEntitlementShim")) {
                orig_SecTaskCopyValueForEntitlement = (CFTypeRef (*)(void *, CFStringRef, CFErrorRef *))
                    NEHookSymbol("SecTaskCopyValueForEntitlement", (void *)ne_SecTaskCopyValueForEntitlement, "SecTaskCopyValueForEntitlement");
                orig_SecTaskCopyValuesForEntitlements = (CFDictionaryRef (*)(void *, CFArrayRef, CFErrorRef *))
                    NEHookSymbol("SecTaskCopyValuesForEntitlements", (void *)ne_SecTaskCopyValuesForEntitlements, "SecTaskCopyValuesForEntitlements");
                NELog(@"[.] entitlement shim: %@", orig_SecTaskCopyValueForEntitlement ? @"hooked" : @"miss");
            NELog(@"[.] interpose table: %d entries", NEInterposeCount());
            }

            NELog(@"[>] stage2 app group");
            // ② app group
            if (NEFlag(@"NEEnableAppGroupShim")) {
                IMP old = NULL;
                if (NESwizzleInstanceMethod([NSFileManager class],
                        @selector(containerURLForSecurityApplicationGroupIdentifier:),
                        (IMP)ne_containerURLForGroup, &old)) {
                    orig_containerURLForGroup = (id (*)(id, SEL, NSString *))old;
                    NELog(@"[.] app group shim: hooked");
                } else {
                    NELog(@"[.] app group shim: miss");
                }
            }

            NELog(@"[>] stage3 keychain");
            // ③ keychain
            if (NEFlag(@"NEEnableKeychainShim")) {
                NEPrepareKeychainGroup();
                orig_SecItemAdd = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))
                    NEHookSymbol("SecItemAdd", (void *)ne_SecItemAdd, "SecItemAdd");
                orig_SecItemCopyMatching = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))
                    NEHookSymbol("SecItemCopyMatching", (void *)ne_SecItemCopyMatching, "SecItemCopyMatching");
                orig_SecItemUpdate = (OSStatus (*)(CFDictionaryRef, CFDictionaryRef))
                    NEHookSymbol("SecItemUpdate", (void *)ne_SecItemUpdate, "SecItemUpdate");
                orig_SecItemDelete = (OSStatus (*)(CFDictionaryRef))
                    NEHookSymbol("SecItemDelete", (void *)ne_SecItemDelete, "SecItemDelete");
                NELog(@"[.] keychain shim: %@", orig_SecItemAdd ? @"hooked" : @"miss");
            }

            NELog(@"[>] stage4 hide injection");
            // ④ 痕迹遮蔽
            if (NEFlag(@"NEHideInjection")) {
                unsetenv("DYLD_INSERT_LIBRARIES");
                unsetenv("DYLD_FORCE_FLAT_NAMESPACE");
                orig_getenv = (char *(*)(const char *))NEHookSymbol("getenv", (void *)ne_getenv, "getenv");
                orig_dyld_get_image_name = (const char *(*)(uint32_t))
                    NEHookSymbol("_dyld_get_image_name", (void *)ne_dyld_get_image_name, "_dyld_get_image_name");
                NELog(@"[.] injection hiding: %@", orig_getenv ? @"hooked" : @"miss");
            }

            NELog(@"[>] stage5 jailbreak filter");
            // ⑤ 越狱路径过滤
            if (NEFlag(@"NEJailbreakFilter")) {
                orig_access = (int (*)(const char *, int))NEHookSymbol("access", (void *)ne_access, "access");
                orig_stat = (int (*)(const char *, struct stat *))NEHookSymbol("stat", (void *)ne_stat, "stat");
                orig_lstat = (int (*)(const char *, struct stat *))NEHookSymbol("lstat", (void *)ne_lstat, "lstat");
                orig_fopen = (FILE *(*)(const char *, const char *))NEHookSymbol("fopen", (void *)ne_fopen, "fopen");
                IMP old = NULL;
                if (NESwizzleInstanceMethod([NSFileManager class], @selector(fileExistsAtPath:),
                                            (IMP)ne_fm_fileExists, &old)) {
                    orig_fm_fileExists = (BOOL (*)(id, SEL, NSString *))old;
                }
                old = NULL;
                if (NESwizzleInstanceMethod([NSFileManager class], @selector(fileExistsAtPath:isDirectory:),
                                            (IMP)ne_fm_fileExistsIsDir, &old)) {
                    orig_fm_fileExistsIsDir = (BOOL (*)(id, SEL, NSString *, BOOL *))old;
                }
                NELog(@"[.] jailbreak filter: %d paths", (int)NEJailbreakPaths().count);
            }

            NELog(@"[>] stage6 exit guard");
            // ⑥ exit/abort 兜底
            if (NEFlag(@"NEGuardExit")) {
                orig_exit = (void (*)(int))NEHookSymbol("exit", (void *)ne_exit, "exit");
                orig__exit = (void (*)(int))NEHookSymbol("_exit", (void *)ne__exit, "_exit");
                orig_abort = (void (*)(void))NEHookSymbol("abort", (void *)ne_abort, "abort");
                orig_kill = (int (*)(pid_t, int))NEHookSymbol("kill", (void *)ne_kill, "kill");
                orig_raise = (int (*)(int))NEHookSymbol("raise", (void *)ne_raise, "raise");
                NELog(@"[.] exit guard: %@", orig_exit ? @"hooked" : @"miss");
            }

            NSSetUncaughtExceptionHandler(NEUncaughtHandler);

            NELog(@"=== NEMusicFix ready (hook=%s, kc=%@) ===",
                  gHookAvailable ? "ellekit" : "none", gNEKCGroup ?: @"none");

            {
                NSString *okPath = [NELogDir() stringByAppendingPathComponent:@"OK"];
                NSString *okBody = [NSString stringWithFormat:@"ready %@ pid=%d\n", kNEFixVersion, (int)getpid()];
                [okBody writeToFile:okPath atomically:NO encoding:NSUTF8StringEncoding error:NULL];
            }
        } @catch (NSException *e) {
            NELog(@"[x] init aborted at %@: %@", e.name, e.reason);
        }
    }
}

#pragma mark - interpose 表（dyld 在加载时把其它镜像对这些符号的引用重定向到此处）

typedef struct __SecTask *NESecTaskRef;
extern CFTypeRef SecTaskCopyValueForEntitlement(NESecTaskRef task, CFStringRef key, CFErrorRef *error);
extern CFDictionaryRef SecTaskCopyValuesForEntitlements(NESecTaskRef task, CFArrayRef keys, CFErrorRef *error);

__attribute__((used, section("__DATA,__interpose")))
static const NEInterposeTuple gNEInterposeTable[] = {
    { (const void *)ne_SecTaskCopyValueForEntitlement,   (const void *)SecTaskCopyValueForEntitlement },
    { (const void *)ne_SecTaskCopyValuesForEntitlements, (const void *)SecTaskCopyValuesForEntitlements },
    { (const void *)ne_getenv,  (const void *)getenv },
    { (const void *)ne_access,  (const void *)access },
    { (const void *)ne_stat,    (const void *)stat },
    { (const void *)ne_lstat,   (const void *)lstat },
    { (const void *)ne_fopen,   (const void *)fopen },
    { (const void *)ne_exit,    (const void *)exit },
    { (const void *)ne__exit,   (const void *)_exit },
    { (const void *)ne_abort,   (const void *)abort },
    { (const void *)ne_kill,    (const void *)kill },
    { (const void *)ne_raise,   (const void *)raise },
};

static int NEInterposeCount(void) {
    return (int)(sizeof(gNEInterposeTable) / sizeof(gNEInterposeTable[0]));
}
