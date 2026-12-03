// LCPermissionFix.m
// LiveContainer guest-app permission / entitlement shim.
//
// Injected into the process that hosts a guest IPA (LiveContainer.app or,
// on iOS 26 JITLess mode, LiveProcess.appex). Guest apps run with
// LiveContainer's code signature, so every entitlement that the guest
// declared in its own provisioning profile is gone. Frameworks that
// pre-flight such entitlements either @throw (CKContainer, WCSession,
// CoreNFC, WatchConnectivity, ...) or trap (TCC "missing usage string"),
// which shows up as an instant crash ("闂€€") the moment the guest touches
// a permission-gated API.
//
// Strategy
//   1. usage-string shim   : every *UsageDescription key resolves to a
//                            non-nil string, so TCC never traps.
//   2. entitlement shim    : SecTaskCopyValueForEntitlement gains the
//                            answers a guest app expects (push, iCloud,
//                            NFC, HomeKit, Sign in with Apple, ...).
//   3. app-group shim      : containerURLForSecurityApplicationGroupIdentifier:
//                            returns a real, writable directory instead of nil.
//   4. keychain shim       : strips foreign kSecAttrAccessGroup so guest
//                            keychain items land in LC's own group
//                            (no more errSecMissingEntitlement -34018).
//   5. framework guards    : entitlement-gated initialisers are wrapped and
//                            return nil instead of raising.
//   6. iCloud-doc shim     : URLForUbiquityContainerIdentifier: returns a local dir.
//   7. optional fake APNs  : synthesises a device token so apps that force
//                            unwrap one do not die.
//
// Everything is best effort and logged to <home>/Documents/LCShim/shim.log.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <stdlib.h>
#import <string.h>

#pragma mark - version / logging

static NSString *const kLCShimVersion = @"1.0.4";
static NSString *const kLCShimLogDir  = @"LCShim";

static BOOL LCVerboseEnabled = NO;

static NSString *LCHomePath(void) {
    const char *p = getenv("LC_HOME_PATH");
    if (p && strlen(p) > 1) return [NSString stringWithUTF8String:p];
    return NSHomeDirectory();
}

static NSString *LCLogFilePath(void) {
    NSString *dir = [LCHomePath() stringByAppendingPathComponent:@"Documents/LCShim"];
    static NSString *cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:NULL];
        cached = [dir stringByAppendingPathComponent:@"shim.log"];
    });
    return cached;
}

static void LCLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!msg) return;
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n",
                      [NSDate date], msg];
    NSString *path = LCLogFilePath();
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) {
        [fm createFileAtPath:path contents:[line dataUsingEncoding:NSUTF8StringEncoding] attributes:nil];
        return;
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [line writeToFile:LCLogFilePath()
               atomically:NO
                 encoding:NSUTF8StringEncoding
                    error:NULL];
        return;
    }
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } @catch (NSException *e) {}
}

#define LCVA(fmt, ...) do { if (LCVerboseEnabled) LCLog(fmt, ##__VA_ARGS__); } while (0)

#pragma mark - config

static NSDictionary *LCConfig(void) {
    static NSDictionary *cfg;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *p = [LCHomePath() stringByAppendingPathComponent:@"Documents/LCShim.plist"];
        cfg = [NSDictionary dictionaryWithContentsOfFile:p] ?: @{};
    });
    return cfg;
}

static BOOL LCOpt(NSString *key, BOOL fallback) {
    id v = LCConfig()[key];
    return v ? [v boolValue] : fallback;
}

#pragma mark - ids

static NSString *LCGuestBundleId(void) {
    static NSString *bid;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSDictionary *env = [[NSProcessInfo processInfo] environment];
        for (NSString *k in @[@"LC_BUNDLE_ID", @"LCGuestBundleIdentifier", @"LC_APP_BUNDLE_ID"]) {
            NSString *v = env[k];
            if (v.length) { bid = v; break; }
        }
        if (!bid) {
            NSString *main = [[NSBundle mainBundle] bundleIdentifier];
            if (main.length &&
                ![main isEqualToString:@"com.kdt.livecontainer.LiveProcess"] &&
                ![main isEqualToString:@"com.kdt.livecontainer"]) {
                bid = main;
            } else {
                bid = @"com.kdt.livecontainer.guest";
            }
        }
    });
    return bid;
}

#pragma mark - MSHookFunction (ellekit / CydiaSubstrate)

typedef void (*LCMSHookFunction_t)(void *symbol, void *replace, void **result);

static LCMSHookFunction_t LCMSHookFunction(void) {
    static LCMSHookFunction_t fn;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        fn = (LCMSHookFunction_t)dlsym(RTLD_DEFAULT, "MSHookFunction");
        if (!fn) {
            void *h = dlopen("/usr/lib/libsubstrate.dylib", RTLD_NOW);
            if (h) fn = (LCMSHookFunction_t)dlsym(h, "MSHookFunction");
        }
    });
    return fn;
}

static BOOL LCHookSymbol(const char *name, void *replacement, void **original) {
    LCMSHookFunction_t hook = LCMSHookFunction();
    if (!hook) { LCLog(@"[-] MSHookFunction unavailable, cannot hook %s", name); return NO; }
    void *sym = dlsym(RTLD_DEFAULT, name);
    if (!sym) { LCVA(@"[-] symbol %s not found", name); return NO; }
    hook(sym, replacement, original);
    LCVA(@"[+] hooked %s", name);
    return YES;
}

#pragma mark - own entitlements

typedef struct __SecTask *LCSecTaskRef;
static LCSecTaskRef (*orig_SecTaskCreateFromSelf)(CFAllocatorRef);
static CFTypeRef     (*orig_SecTaskCopyValueForEntitlement)(LCSecTaskRef, CFStringRef, CFErrorRef *);

static id LCOwnEntitlement(NSString *key) {
    if (!orig_SecTaskCreateFromSelf || !orig_SecTaskCopyValueForEntitlement) return nil;
    LCSecTaskRef task = orig_SecTaskCreateFromSelf(kCFAllocatorDefault);
    if (!task) return nil;
    CFTypeRef v = orig_SecTaskCopyValueForEntitlement(task, (__bridge CFStringRef)key, NULL);
    id out = v ? (__bridge_transfer id)v : nil;
    CFRelease(task);
    return out;
}

static NSString *LCTeamID(void) {
    static NSString *team;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *appid = LCOwnEntitlement(@"application-identifier");
        NSRange dot = [appid rangeOfString:@"."];
        team = (dot.location != NSNotFound) ? [appid substringToIndex:dot.location] : @"AAAAA11111";
    });
    return team;
}

static NSString *LCFirstKeychainGroup(void) {
    static NSString *group;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *groups = LCOwnEntitlement(@"keychain-access-groups");
        group = [groups isKindOfClass:[NSArray class]] ? groups.firstObject : nil;
        if (!group.length) group = [NSString stringWithFormat:@"%@.com.kdt.livecontainer.shared", LCTeamID()];
    });
    return group;
}

#pragma mark - 1. usage string shim

static NSString *LCUsageStringFor(NSString *key) {
    if (![key hasSuffix:@"UsageDescription"]) return nil;
    if ([key isEqualToString:@"NSUserTrackingUsageDescription"]) {
        return @"This app would like to track your activity across other companies' apps and websites.";
    }
    if ([key isEqualToString:@"NSLocalNetworkUsageDescription"]) {
        return @"This app needs local network access to discover and connect to devices on your network.";
    }
    if ([key isEqualToString:@"NSBluetoothAlwaysUsageDescription"] ||
        [key isEqualToString:@"NSBluetoothPeripheralUsageDescription"]) {
        return @"This app uses Bluetooth to connect to nearby accessories.";
    }
    return @"This app requests this permission on behalf of the guest app running inside LiveContainer.";
}

static CFTypeRef (*orig_CFBundleGetValueForInfoDictionaryKey)(CFBundleRef, CFStringRef);

static CFTypeRef lc_CFBundleGetValueForInfoDictionaryKey(CFBundleRef bundle, CFStringRef key) {
    CFTypeRef v = orig_CFBundleGetValueForInfoDictionaryKey(bundle, key);
    if (v) return v;
    if (!LCOpt(@"LCEnableUsageDescriptionShim", YES)) return NULL;
    NSString *s = LCUsageStringFor((__bridge NSString *)key);
    if (!s) return NULL;
    LCVA(@"[i] synthesised usage string for %@", key);
    return (CFTypeRef)CFBridgingRetain(s);   // +1: caller owns a Get/Copy result
}

static id (*orig_NSBundle_objForInfoDictionaryKey)(id, SEL, NSString *);

static id lc_NSBundle_objForInfoDictionaryKey(id self, SEL _cmd, NSString *key) {
    id v = orig_NSBundle_objForInfoDictionaryKey
        ? orig_NSBundle_objForInfoDictionaryKey(self, _cmd, key) : nil;
    if (v || !LCOpt(@"LCEnableUsageDescriptionShim", YES)) return v;
    return LCUsageStringFor(key);
}

#pragma mark - 2. entitlement shim

static CFTypeRef LCSynthesizeEntitlement(CFStringRef entRef) {
    if (!entRef) return NULL;
    if (!LCOpt(@"LCEnableEntitlementShim", YES)) return NULL;

    NSString *key = (__bridge NSString *)entRef;
    NSString *bid = LCGuestBundleId();
    NSString *team = LCTeamID();

    static NSDictionary *booleans;
    static NSDictionary *arrays;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        booleans = @{
            @"com.apple.developer.homekit" : @YES,
            @"com.apple.developer.game-center" : @YES,
            @"com.apple.developer.siri" : @YES,
            @"com.apple.developer.family-controls" : @YES,
            @"com.apple.developer.sensorkit" : @YES,
            @"com.apple.developer.usernotifications.time-sensitive" : @YES,
            @"com.apple.developer.contacts.notes" : @YES,
            @"com.apple.developer.avfoundation.multitasking-camera-access" : @YES,
            @"com.apple.developer.coremedia.hls.low-latency" : @YES,
            @"com.apple.developer.media-device-identifiers" : @YES,
            @"com.apple.developer.networking.wifi-info" : @YES,
            @"com.apple.developer.location.push" : @YES,
            @"com.apple.developer.payment-pass-provisioning" : @YES,
            @"com.apple.developer.healthkit" : @YES,
            @"com.apple.developer.healthkit.background-delivery" : @YES,
        };
        arrays = @{
            @"com.apple.developer.associated-domains" : @[
                [NSString stringWithFormat:@"applinks:%@", bid],
                [NSString stringWithFormat:@"webcredentials:%@", bid],
            ],
            @"com.apple.developer.applesignin" : @[@"Default"],
            @"com.apple.developer.icloud-services" : @[@"CloudKit"],
            @"com.apple.developer.icloud-container-identifiers" : @[
                [NSString stringWithFormat:@"iCloud.%@", bid],
            ],
            @"com.apple.developer.ubiquity-container-identifiers" : @[
                [NSString stringWithFormat:@"iCloud.%@", bid],
            ],
            @"com.apple.developer.ubiquity-kvstore-identifier" : @[
                [NSString stringWithFormat:@"%@.%@", team, bid],
            ],
            @"com.apple.developer.nfc.readersession.formats" : @[@"NDEF", @"TAG"],
            @"com.apple.developer.pass-type-identifiers" : @[
                [NSString stringWithFormat:@"%@.*", team],
            ],
            @"com.apple.developer.networking.networkextension" : @[
                @"packet-tunnel-provider", @"app-proxy-provider",
            ],
            @"com.apple.developer.networking.vpn.api" : @[@"allow-vpn"],
            @"com.apple.developer.in-app-payments" : @[
                [NSString stringWithFormat:@"merchant.%@", bid],
            ],
        };
    });

    if ([key isEqualToString:@"aps-environment"]) return CFBridgingRetain(@"production");
    if ([key isEqualToString:@"com.apple.developer.team-identifier"]) return CFBridgingRetain(team);
    if ([key isEqualToString:@"application-identifier"]) {
        return CFBridgingRetain([NSString stringWithFormat:@"%@.%@", team, bid]);
    }

    NSNumber *b = booleans[key];
    if (b) return (CFTypeRef)CFBridgingRetain(@(b.boolValue));

    NSArray *a = arrays[key];
    if (a) return (CFTypeRef)CFBridgingRetain(a);
    return NULL;
}

static CFTypeRef lc_SecTaskCopyValueForEntitlement(LCSecTaskRef task, CFStringRef ent, CFErrorRef *err) {
    CFTypeRef v = orig_SecTaskCopyValueForEntitlement(task, ent, err);
    if (v) return v;
    CFTypeRef fake = LCSynthesizeEntitlement(ent);
    if (fake) LCVA(@"[i] entitlement backfill: %@", (__bridge NSString *)ent);
    return fake;
}

static CFDictionaryRef (*orig_SecTaskCopyValuesForEntitlements)(LCSecTaskRef, CFArrayRef, CFErrorRef *);

static CFDictionaryRef lc_SecTaskCopyValuesForEntitlements(LCSecTaskRef task, CFArrayRef ents, CFErrorRef *err) {
    CFDictionaryRef real = orig_SecTaskCopyValuesForEntitlements(task, ents, err);
    if (!LCOpt(@"LCEnableEntitlementShim", YES)) return real;
    NSMutableDictionary *merged = real ? [(__bridge NSDictionary *)real mutableCopy] : [NSMutableDictionary dictionary];
    for (id key in (__bridge NSArray *)ents) {
        if (merged[key]) continue;
        CFTypeRef v = LCSynthesizeEntitlement((__bridge CFStringRef)key);
        if (v) { merged[key] = (__bridge_transfer id)v; }
    }
    if (real) CFRelease(real);
    return (__bridge_retained CFDictionaryRef)[merged copy];
}

#pragma mark - 3. app group filesystem shim

static NSString *LCSanitizeGroupId(NSString *gid) {
    NSCharacterSet *bad = [[NSCharacterSet characterSetWithCharactersInString:
                            @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"] invertedSet];
    return [[gid componentsSeparatedByCharactersInSet:bad] componentsJoinedByString:@"_"];
}

static NSURL *LCGroupDirectory(NSString *gid) {
    NSString *base = [LCHomePath() stringByAppendingPathComponent:
                      [@"Library/Application Support/LCShim/Groups" stringByAppendingPathComponent:
                       LCSanitizeGroupId(gid)]];
    [[NSFileManager defaultManager] createDirectoryAtPath:base
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:NULL];
    // Make the canonical group path usable as well (some SDKs build it by hand).
    NSString *canonical = [LCHomePath() stringByAppendingPathComponent:
                           [@"Library/Group Containers" stringByAppendingPathComponent:gid]];
    if (![[NSFileManager defaultManager] fileExistsAtPath:canonical]) {
        [[NSFileManager defaultManager] createDirectoryAtPath:
            [canonical stringByDeletingLastPathComponent]
                                  withIntermediateDirectories:YES attributes:nil error:NULL];
        [[NSFileManager defaultManager] createSymbolicLinkAtPath:canonical
                                             withDestinationPath:base
                                                           error:NULL];
    }
    return [NSURL fileURLWithPath:base isDirectory:YES];
}

static NSURL *(*orig_containerURLForGroup)(id, SEL, NSString *);

static NSURL *lc_containerURLForGroup(id self, SEL _cmd, NSString *gid) {
    NSURL *u = orig_containerURLForGroup(self, _cmd, gid);
    if (u) return u;
    if (!LCOpt(@"LCEnableAppGroupShim", YES) || gid.length == 0) return nil;
    LCVA(@"[i] app group fallback for %@", gid);
    return LCGroupDirectory(gid);
}

static NSURL *(*orig_URLForUbiquityContainer)(id, SEL, NSString *);

static NSURL *lc_URLForUbiquityContainer(id self, SEL _cmd, NSString *ident) {
    NSURL *u = orig_URLForUbiquityContainer(self, _cmd, ident);
    if (u) return u;
    if (!LCOpt(@"LCEnableAppGroupShim", YES)) return nil;
    NSString *p = [LCHomePath() stringByAppendingPathComponent:
                   [@"Documents/iCloud" stringByAppendingPathComponent:
                    [ident ?: @"default" stringByReplacingOccurrencesOfString:@"." withString:@"_"]]];
    [[NSFileManager defaultManager] createDirectoryAtPath:p
                              withIntermediateDirectories:YES attributes:nil error:NULL];
    LCVA(@"[i] ubiquity container fallback for %@", ident);
    return [NSURL fileURLWithPath:p isDirectory:YES];
}

#pragma mark - 4. keychain shim

static const OSStatus LCErrMissingEntitlement = (OSStatus)-34018;

static CFDictionaryRef LCRewriteKeychainQuery(CFDictionaryRef query) {
    if (!query) return NULL;
    CFTypeRef group = CFDictionaryGetValue(query, kSecAttrAccessGroup);
    if (!group) return NULL;
    NSString *requested = (__bridge NSString *)group;
    if ([requested isEqualToString:LCFirstKeychainGroup()]) return NULL;

    CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, query);
    CFDictionaryRemoveValue(copy, kSecAttrAccessGroup);
    LCVA(@"[i] keychain group '%@' -> default", requested);
    return copy;
}

static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);

static OSStatus lc_SecItemAdd(CFDictionaryRef q, CFTypeRef *out) {
    if (!LCOpt(@"LCEnableKeychainShim", YES)) return orig_SecItemAdd(q, out);
    CFDictionaryRef r = LCRewriteKeychainQuery(q);
    if (!r) return orig_SecItemAdd(q, out);
    OSStatus s = orig_SecItemAdd(r, out);
    if (s == LCErrMissingEntitlement) s = orig_SecItemAdd(q, out);
    CFRelease(r);
    return s;
}

static OSStatus lc_SecItemCopyMatching(CFDictionaryRef q, CFTypeRef *out) {
    if (!LCOpt(@"LCEnableKeychainShim", YES)) return orig_SecItemCopyMatching(q, out);
    CFDictionaryRef r = LCRewriteKeychainQuery(q);
    if (!r) return orig_SecItemCopyMatching(q, out);
    OSStatus s = orig_SecItemCopyMatching(r, out);
    if (s == LCErrMissingEntitlement) s = orig_SecItemCopyMatching(q, out);
    CFRelease(r);
    return s;
}

static OSStatus lc_SecItemUpdate(CFDictionaryRef q, CFDictionaryRef attrs) {
    if (!LCOpt(@"LCEnableKeychainShim", YES)) return orig_SecItemUpdate(q, attrs);
    CFDictionaryRef r = LCRewriteKeychainQuery(q);
    if (!r) return orig_SecItemUpdate(q, attrs);
    OSStatus s = orig_SecItemUpdate(r, attrs);
    if (s == LCErrMissingEntitlement) s = orig_SecItemUpdate(q, attrs);
    CFRelease(r);
    return s;
}

static OSStatus lc_SecItemDelete(CFDictionaryRef q) {
    if (!LCOpt(@"LCEnableKeychainShim", YES)) return orig_SecItemDelete(q);
    CFDictionaryRef r = LCRewriteKeychainQuery(q);
    if (!r) return orig_SecItemDelete(q);
    OSStatus s = orig_SecItemDelete(r);
    if (s == LCErrMissingEntitlement) s = orig_SecItemDelete(q);
    CFRelease(r);
    return s;
}

#pragma mark - 5. framework guards

static void LCSwizzleInstance(Class cls, SEL sel, IMP replacement, IMP *outOld, const char *tag) {
    if (!cls || !sel) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { LCVA(@"[-] %s: selector missing on %@", tag, cls); return; }
    *outOld = method_getImplementation(m);
    method_setImplementation(m, replacement);
    LCVA(@"[+] guarded %s", tag);
}

static IMP LCClassMethodIMP(Class cls, SEL sel) {
    if (!cls) return NULL;
    Method m = class_getInstanceMethod(object_getClass(cls), sel);
    return m ? method_getImplementation(m) : NULL;
}

// +[CKContainer containerWithIdentifier:] / +[CKContainer defaultContainer]
static id (*orig_CKContainer_containerWithIdentifier)(id, SEL, id);
static id lc_CKContainer_containerWithIdentifier(id self, SEL _cmd, id ident) {
    @try {
        return orig_CKContainer_containerWithIdentifier(self, _cmd, ident);
    } @catch (NSException *e) {
        LCLog(@"[!] CKContainer(%@) raised: %@ - %@ -> nil", ident, e.name, e.reason);
        return nil;
    }
}

static id (*orig_CKContainer_defaultContainer)(id, SEL);
static id lc_CKContainer_defaultContainer(id self, SEL _cmd) {
    @try {
        return orig_CKContainer_defaultContainer(self, _cmd);
    } @catch (NSException *e) {
        LCLog(@"[!] CKContainer default raised: %@ - %@ -> nil", e.name, e.reason);
        return nil;
    }
}

// +[WCSession defaultSession]
static id (*orig_WCSession_defaultSession)(id, SEL);
static id lc_WCSession_defaultSession(id self, SEL _cmd) {
    @try {
        return orig_WCSession_defaultSession(self, _cmd);
    } @catch (NSException *e) {
        LCLog(@"[!] WCSession raised: %@ - %@ -> nil", e.name, e.reason);
        return nil;
    }
}

// -[NFCNDEFReaderSession initWithDelegate:queue:invalidateAfterFirstRead:]
static id (*orig_NFCNDEF_init)(id, SEL, id, id, BOOL);
static id lc_NFCNDEF_init(id self, SEL _cmd, id delegate, id queue, BOOL invalidate) {
    @try {
        return orig_NFCNDEF_init(self, _cmd, delegate, queue, invalidate);
    } @catch (NSException *e) {
        LCLog(@"[!] NFCNDEFReaderSession raised: %@ - %@ -> nil", e.name, e.reason);
        return nil;
    }
}

// -[NFCTagReaderSession initWithPollingOption:delegate:queue:]
static id (*orig_NFCTag_init)(id, SEL, NSInteger, id, id);
static id lc_NFCTag_init(id self, SEL _cmd, NSInteger option, id delegate, id queue) {
    @try {
        return orig_NFCTag_init(self, _cmd, option, delegate, queue);
    } @catch (NSException *e) {
        LCLog(@"[!] NFCTagReaderSession raised: %@ - %@ -> nil", e.name, e.reason);
        return nil;
    }
}

// -[HMHomeManager init] / -[HKHealthStore init] / -[CXProvider initWithConfiguration:]
static id (*orig_HMHomeManager_init)(id, SEL);
static id lc_HMHomeManager_init(id self, SEL _cmd) {
    @try {
        return orig_HMHomeManager_init(self, _cmd);
    } @catch (NSException *e) {
        LCLog(@"[!] HMHomeManager raised: %@ - %@ -> nil", e.name, e.reason);
        return nil;
    }
}

static id (*orig_HKHealthStore_init)(id, SEL);
static id lc_HKHealthStore_init(id self, SEL _cmd) {
    @try {
        return orig_HKHealthStore_init(self, _cmd);
    } @catch (NSException *e) {
        LCLog(@"[!] HKHealthStore raised: %@ - %@ -> nil", e.name, e.reason);
        return nil;
    }
}

static id (*orig_CXProvider_init)(id, SEL, id);
static id lc_CXProvider_init(id self, SEL _cmd, id config) {
    @try {
        return orig_CXProvider_init(self, _cmd, config);
    } @catch (NSException *e) {
        LCLog(@"[!] CXProvider raised: %@ - %@ -> nil", e.name, e.reason);
        return nil;
    }
}

#pragma mark - 6. optional fake APNs token

static NSData *LCFakeDeviceToken(void) {
    unsigned char raw[32];
    arc4random_buf(raw, sizeof(raw));
    return [NSData dataWithBytes:raw length:sizeof(raw)];
}

static void (*orig_registerForRemoteNotifications)(id, SEL);

static void lc_registerForRemoteNotifications(id self, SEL _cmd) {
    if (orig_registerForRemoteNotifications) orig_registerForRemoteNotifications(self, _cmd);
    if (!LCOpt(@"LCEnableFakePushToken", NO)) return;

    NSData *token = LCFakeDeviceToken();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        id app = self;
        id delegate = ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("delegate"));
        SEL sel = sel_registerName("application:didRegisterForRemoteNotificationsWithDeviceToken:");
        if (delegate && [delegate respondsToSelector:sel]) {
            ((void (*)(id, SEL, id, id))objc_msgSend)(delegate, sel, app, token);
            LCLog(@"[i] fake APNs token delivered (%lu bytes)", (unsigned long)token.length);
        }
    });
}

static BOOL (*orig_isRegisteredForRemoteNotifications)(id, SEL);
static BOOL lc_isRegisteredForRemoteNotifications(id self, SEL _cmd) {
    if (LCOpt(@"LCEnableFakePushToken", NO)) return YES;
    return orig_isRegisteredForRemoteNotifications
        ? orig_isRegisteredForRemoteNotifications(self, _cmd) : NO;
}

#pragma mark - crash breadcrumbs

static void LCExceptionHandler(NSException *e) {
    LCLog(@"[x] uncaught %@: %@\n%@", e.name, e.reason,
          [[e callStackSymbols] componentsJoinedByString:@"\n"]);
}

#pragma mark - boot

__attribute__((constructor))
static void LCPermissionFixInit(void) {
  @autoreleasepool {
    @try {
        LCVerboseEnabled = LCOpt(@"LCVerbose", NO);

        // 紧急停用开关：Documents/LCShim.disable 存在时只记一行、什么都不 hook。
        // 用来二分"闪退是不是本库引起的"：加上这个文件仍然闪退 → 与本库无关。
        NSString *killSwitch = [LCHomePath() stringByAppendingPathComponent:@"Documents/LCShim.disable"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:killSwitch]) {
            LCLog(@"=== LCPermissionFix %@ disabled by LCShim.disable ===", kLCShimVersion);
            return;
        }

        LCLog(@"=== LCPermissionFix %@ boot (guest=%@, host=%@) ===",
              kLCShimVersion, LCGuestBundleId(), [[NSBundle mainBundle] bundleIdentifier]);

        NSSetUncaughtExceptionHandler(&LCExceptionHandler);

        // Resolve the real implementations before hooking anything.
        orig_SecTaskCreateFromSelf =
            (LCSecTaskRef (*)(CFAllocatorRef))dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
        orig_SecTaskCopyValueForEntitlement =
            (CFTypeRef (*)(LCSecTaskRef, CFStringRef, CFErrorRef *))
                dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        orig_SecTaskCopyValuesForEntitlements =
            (CFDictionaryRef (*)(LCSecTaskRef, CFArrayRef, CFErrorRef *))
                dlsym(RTLD_DEFAULT, "SecTaskCopyValuesForEntitlements");
        orig_CFBundleGetValueForInfoDictionaryKey =
            (CFTypeRef (*)(CFBundleRef, CFStringRef))
                dlsym(RTLD_DEFAULT, "CFBundleGetValueForInfoDictionaryKey");
        orig_SecItemAdd = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))dlsym(RTLD_DEFAULT, "SecItemAdd");
        orig_SecItemCopyMatching = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))dlsym(RTLD_DEFAULT, "SecItemCopyMatching");
        orig_SecItemUpdate = (OSStatus (*)(CFDictionaryRef, CFDictionaryRef))dlsym(RTLD_DEFAULT, "SecItemUpdate");
        orig_SecItemDelete = (OSStatus (*)(CFDictionaryRef))dlsym(RTLD_DEFAULT, "SecItemDelete");

        // --- C level hooks
        LCLog(@"[.] stage: C hooks (MSHookFunction=%s)", LCMSHookFunction() ? "present" : "absent");
        if (LCOpt(@"LCEnableEntitlementShim", YES) && orig_SecTaskCopyValueForEntitlement) {
            LCHookSymbol("SecTaskCopyValueForEntitlement",
                         (void *)lc_SecTaskCopyValueForEntitlement,
                         (void **)&orig_SecTaskCopyValueForEntitlement);
            if (orig_SecTaskCopyValuesForEntitlements) {
                LCHookSymbol("SecTaskCopyValuesForEntitlements",
                             (void *)lc_SecTaskCopyValuesForEntitlements,
                             (void **)&orig_SecTaskCopyValuesForEntitlements);
            }
        }
        if (LCOpt(@"LCEnableUsageDescriptionShim", YES) && orig_CFBundleGetValueForInfoDictionaryKey) {
            LCHookSymbol("CFBundleGetValueForInfoDictionaryKey",
                         (void *)lc_CFBundleGetValueForInfoDictionaryKey,
                         (void **)&orig_CFBundleGetValueForInfoDictionaryKey);
        }
        if (LCOpt(@"LCEnableKeychainShim", YES) && orig_SecItemAdd) {
            LCHookSymbol("SecItemAdd", (void *)lc_SecItemAdd, (void **)&orig_SecItemAdd);
            LCHookSymbol("SecItemCopyMatching", (void *)lc_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching);
            LCHookSymbol("SecItemUpdate", (void *)lc_SecItemUpdate, (void **)&orig_SecItemUpdate);
            LCHookSymbol("SecItemDelete", (void *)lc_SecItemDelete, (void **)&orig_SecItemDelete);
        }

        // --- ObjC level swizzles
        LCLog(@"[.] stage: ObjC swizzles");
        if (LCOpt(@"LCEnableUsageDescriptionShim", YES)) {
            LCSwizzleInstance([NSBundle class], @selector(objectForInfoDictionaryKey:),
                              (IMP)lc_NSBundle_objForInfoDictionaryKey,
                              (IMP *)&orig_NSBundle_objForInfoDictionaryKey,
                              "NSBundle -objectForInfoDictionaryKey:");
            Class mainCls = [[NSBundle mainBundle] class];
            if (mainCls && mainCls != [NSBundle class]) {
                LCSwizzleInstance(mainCls, @selector(objectForInfoDictionaryKey:),
                                  (IMP)lc_NSBundle_objForInfoDictionaryKey,
                                  (IMP *)&orig_NSBundle_objForInfoDictionaryKey,
                                  "main bundle -objectForInfoDictionaryKey:");
            }
        }
        if (LCOpt(@"LCEnableAppGroupShim", YES)) {
            LCSwizzleInstance([NSFileManager class],
                              @selector(containerURLForSecurityApplicationGroupIdentifier:),
                              (IMP)lc_containerURLForGroup,
                              (IMP *)&orig_containerURLForGroup,
                              "NSFileManager -containerURLForSecurityApplicationGroupIdentifier:");
            LCSwizzleInstance([NSFileManager class], @selector(URLForUbiquityContainerIdentifier:),
                              (IMP)lc_URLForUbiquityContainer,
                              (IMP *)&orig_URLForUbiquityContainer,
                              "NSFileManager -URLForUbiquityContainerIdentifier:");
        }
        if (LCOpt(@"LCEnableFrameworkGuards", YES)) {
            LCLog(@"[.] stage: framework guards");
            Class ck = NSClassFromString(@"CKContainer");
            IMP imp = LCClassMethodIMP(ck, @selector(containerWithIdentifier:));
            if (imp) {
                orig_CKContainer_containerWithIdentifier = (id (*)(id, SEL, id))imp;
                class_replaceMethod(object_getClass(ck), @selector(containerWithIdentifier:),
                                    (IMP)lc_CKContainer_containerWithIdentifier, "@@:@");
            }
            imp = LCClassMethodIMP(ck, @selector(defaultContainer));
            if (imp) {
                orig_CKContainer_defaultContainer = (id (*)(id, SEL))imp;
                class_replaceMethod(object_getClass(ck), @selector(defaultContainer),
                                    (IMP)lc_CKContainer_defaultContainer, "@@:");
            }
            Class wc = NSClassFromString(@"WCSession");
            imp = LCClassMethodIMP(wc, @selector(defaultSession));
            if (imp) {
                orig_WCSession_defaultSession = (id (*)(id, SEL))imp;
                class_replaceMethod(object_getClass(wc), @selector(defaultSession),
                                    (IMP)lc_WCSession_defaultSession, "@@:");
            }
            LCSwizzleInstance(NSClassFromString(@"NFCNDEFReaderSession"),
                              @selector(initWithDelegate:queue:invalidateAfterFirstRead:),
                              (IMP)lc_NFCNDEF_init, (IMP *)&orig_NFCNDEF_init,
                              "NFCNDEFReaderSession -init");
            LCSwizzleInstance(NSClassFromString(@"NFCTagReaderSession"),
                              @selector(initWithPollingOption:delegate:queue:),
                              (IMP)lc_NFCTag_init, (IMP *)&orig_NFCTag_init,
                              "NFCTagReaderSession -init");
            LCSwizzleInstance(NSClassFromString(@"HMHomeManager"), @selector(init),
                              (IMP)lc_HMHomeManager_init, (IMP *)&orig_HMHomeManager_init,
                              "HMHomeManager -init");
            LCSwizzleInstance(NSClassFromString(@"HKHealthStore"), @selector(init),
                              (IMP)lc_HKHealthStore_init, (IMP *)&orig_HKHealthStore_init,
                              "HKHealthStore -init");
            LCSwizzleInstance(NSClassFromString(@"CXProvider"), @selector(initWithConfiguration:),
                              (IMP)lc_CXProvider_init, (IMP *)&orig_CXProvider_init,
                              "CXProvider -init");
        }
        if (LCOpt(@"LCEnableFakePushToken", NO)) {
            LCSwizzleInstance([UIApplication class], @selector(registerForRemoteNotifications),
                              (IMP)lc_registerForRemoteNotifications,
                              (IMP *)&orig_registerForRemoteNotifications,
                              "UIApplication -registerForRemoteNotifications");
            LCSwizzleInstance([UIApplication class], @selector(isRegisteredForRemoteNotifications),
                              (IMP)lc_isRegisteredForRemoteNotifications,
                              (IMP *)&orig_isRegisteredForRemoteNotifications,
                              "UIApplication -isRegisteredForRemoteNotifications");
        }

        LCLog(@"=== ready (hook=%s, groups=%lu, keychainGroup=%@) ===",
              LCMSHookFunction() ? "ellekit" : "none",
              (unsigned long)[LCOwnEntitlement(@"keychain-access-groups") count],
              LCFirstKeychainGroup());
    } @catch (NSException *e) {
        LCLog(@"[x] init aborted at %@: %@", e.name, e.reason);
    }
  }
}
