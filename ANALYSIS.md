# LiveContainer 3.8.0：缺失授权权限分析与闪退修复方案

> 样本：`LiveContainer.ipa`（4,707,271 B，174 entries，仅 `Payload/LiveContainer.app`）
> 版本：`LCVersionInfo = Release (main/e370a92)`，`CFBundleShortVersionString 3.8.0`，MinOS 15.0，SDK iphoneos26.2
> 结论文件：`src/LCPermissionFix.m`（注入库）＋ `scripts/build.sh`（CI 构建）

---

## 1. 一句话结论

LiveContainer 走的是**「一个签名跑所有 app」**模型：guest IPA 的可执行文件被重新签名成
LiveContainer 的签名（`AAAAA11111.com.kdt.livecontainer`），**guest 自己 provisioning profile
里的全部 entitlements 被整体丢弃**，只保留宿主 app 的那一份。于是 guest 只要在启动路径上碰到
"先查 entitlement、再决定要不要干"的 framework 入口，就会遇到以下三种结局之一：

| 结局 | 触发条件 | 用户看到的现象 |
| --- | --- | --- |
| `NSException` 未捕获 | framework 显式 `@throw`（`CKContainer`、`WCSession`、`CoreNFC`、`HMHomeManager`） | 启动 1~2 秒内闪退，崩溃日志里是 `NSInvalidArgumentException` / `CKException` |
| TCC privacy violation `SIGABRT` | 调 `AVCaptureDevice` / `PHPhotoLibrary` / `CLLocationManager` 等，但宿主 Info.plist 缺对应 `*UsageDescription` | 崩溃日志里出现 `This app has crashed because it attempted to access privacy-sensitive data without a usage description` |
| 静默失败 → 后续 `nil` 解引用 | entitlement 查询返回 `nil`，业务代码直接强解包 | `EXC_BAD_ACCESS` 或 Swift `Unexpectedly found nil` |

**LiveContainer 3.8.0 自身完全没有权限中间层**：对主二进制与 7 个 framework 做过全量符号检索，
不存在 `TCCAccessRequest`、`AVCaptureDevice`、`PHPhotoLibrary`、`CNContactStore`、
`requestAccessForMediaType` 中的任何一个 —— 它不做"代客申请权限"，只是把 guest 拉起来。
所以修复必须落在**注入到 guest 进程的 dylib** 里，这正是 `LCPermissionFix` 做的事。

---

## 2. 实测：LiveContainer 3.8.0 持有哪些权限

主 bundle 与 `PlugIns/LiveProcess.appex` 的 entitlements 完全一致：

```
application-identifier            AAAAA11111.com.kdt.livecontainer
com.apple.developer.team-identifier   AAAAA11111
get-task-allow                    true
com.apple.developer.healthkit     true
com.apple.developer.healthkit.access  [health-records]
com.apple.developer.healthkit.background-delivery  true
com.apple.developer.kernel.increased-memory-limit  true
com.apple.security.application-groups
    group.com.SideStore.SideStore, group.com.rileytestut.AltStore
keychain-access-groups            128 项：AAAAA11111.com.kdt.livecontainer.shared{,.1 … .127}
```

`PlugIns/ShareExtension.appex`、`PlugIns/LaunchAppExtension.appex` 只有两个 app-group。

**注意 healthkit 与 increased-memory-limit 是"残留"**：这两条来自 SideStore 的签名模板，
说明 LC 的签名流程是把 SideStore 的 profile 当母版。它们对 guest 无意义，也解释了为什么
"有些 app 在 LC 里反而能跑"——恰好命中了残留能力。

Info.plist 侧（主 app 与 LiveProcess.appex 都有）已有 **31 个 `*UsageDescription`**，
`UIBackgroundModes` 覆盖 audio / bluetooth-central / external-accessory / fetch / location /
nearby-interaction / remote-notification / voip，`NSBonjourServices` 一整套，
ATS 允许任意加载。所以 **TCC 用途声明缺口是"局部"而不是"全面"**——缺的是 iOS 17/18/26 新增的键。

---

## 3. 缺失的授权权限清单

### 3.1 会直接 `@throw` 的（最高优先级，必崩）

| Entitlement | 框架入口 | 机理 |
| --- | --- | --- |
| `com.apple.developer.icloud-services` + `icloud-container-identifiers` | `+[CKContainer defaultContainer]`、`+containerWithIdentifier:` | CloudKit 在 init 阶段校验容器 entitlement，缺失即 `CKException`（"the application is missing com.apple.developer.icloud-container-identifiers"） |
| `com.apple.developer.ubiquity-container-identifiers` + `ubiquity-kvstore-identifier` | `-[NSFileManager URLForUbiquityContainerIdentifier:]`、`NSUbiquitousKeyValueStore` | 返回 nil 后 Swift/强解包代码崩 |
| `com.apple.developer.associated-domains` | `WCSession`、Universal Links 校验 | `+[WCSession defaultSession]` 抛 "WatchConnectivity is not supported" |
| `com.apple.developer.nfc.readersession.formats` | `NFCNDEFReaderSession` / `NFCTagReaderSession` init | `NFCReaderErrorUnsupportedFeature`，部分版本直接抛 |
| `com.apple.developer.homekit` | `HMHomeManager -init` | 抛 "HomeKit not available" |
| `com.apple.developer.applesignin` | `ASAuthorizationAppleIDProvider` 请求 | 授权回调 `ASAuthorizationErrorInvalidResponse`，很多 app 当致命错误处理 |
| `com.apple.developer.game-center` | `GKLocalPlayer localPlayer` 认证 | 静默失败 → 登录流程挂在 loading |

### 3.2 entitlement 查空 → `nil` 解引用

`aps-environment`（`registerForRemoteNotifications` 后永远收不到 token，`didRegister…`
不回调 → 强解包 token 崩）、`com.apple.developer.networking.networkextension`（VPN/代理扩展
`NETunnelProviderManager` 枚举为空）、`com.apple.developer.networking.wifi-info`（
`CNCopyCurrentNetworkInfo` 返回 nil）、`com.apple.developer.pass-type-identifiers`
（`PKPassLibrary` 抛/空）、`com.apple.developer.in-app-payments`（`PKPaymentAuthorizationController`
`canMakePayments` 异常）、`com.apple.developer.sensorkit`、`com.apple.developer.family-controls`、
`com.apple.developer.siri`（`INPreferences siriAuthorizationStatus` → 异常状态机）、
`com.apple.developer.usernotifications.time-sensitive`（通知被降级为普通）、
`com.apple.developer.contacts.notes`、`com.apple.developer.avfoundation.multitasking-camera-access`、
`com.apple.developer.location.push`、`com.apple.developer.payment-pass-provisioning`、
`com.apple.developer.coremedia.hls.low-latency`、`com.apple.developer.media-device-identifiers`。

### 3.3 TCC 用途声明缺口

LC 现有 31 个键，缺的主要是：`NSUserTrackingUsageDescription`（ATT，iOS 14+ 大量 app 有）、
`NSLocalNetworkUsageDescription`（iOS 14+ 局域网，配合 Bonjour 必查）、
`NSBluetoothAlwaysUsageDescription`（iOS 13+ 新键，只有旧的 `NSBluetoothPeripheralUsageDescription`
在 iOS 13+ 已被忽略）、`NSNearbyInteractionAllowOnceUsageDescription`、
`NSFocusStatusUsageDescription`、`NSAppleMusicUsageDescription`、
`NSHealthUpdateUsageDescription` / `NSHealthShareUsageDescription`（healthkit entitlement 有、用途声明没有）、
`NSFaceIDUsageDescription`、`NSMotionUsageDescription`、`NSMicrophoneUsageDescription`
（部分版本）、`NSSharingUsageDescription`、`NSCameraUsageDescription`（LC 有，但
`LiveProcess.appex` 在 iOS 26 JITLess 模式下是否被认作"发起进程"存在版本差异）。

TCC 的判定发生在 **daemon 侧**：`tccd` 拿 `SecTaskCopyValueForEntitlement(task, "application-identifier")`
比对，再读**发起进程**的 `Info.plist` 用途串。任一为空 → `__CRASHING_DUE_TO_PRIVACY_VIOLATION__`。
这就是"同一个 IPA，SideStore 直装正常，LC 里一进就闪退"的最常见形态。

### 3.4 app group / keychain

guest 代码里硬编码的 `group.<bundleid>` 在 LC 下**不存在**：
`-[NSFileManager containerURLForSecurityApplicationGroupIdentifier:]` 返回 nil，
`NSUserDefaults initWithSuiteName:` 变成"假成功但不落盘"，
`SecItemAdd` 带 `kSecAttrAccessGroup` 直接 `-34018 errSecMissingEntitlement`。
这类问题不闪退，但表现为"登录态丢失 / 数据每次重置"。

---

## 4. 修复映射：每条缺口 → shim 的 hook 点

| 缺口 | 修复手段（`LCPermissionFix.m`） |
| --- | --- |
| entitlement 全缺 | hook `SecTaskCopyValueForEntitlement` / `SecTaskCopyValuesForEntitlements`，`LCSynthesizeEntitlement()` 按 guest bundle id 合成（booleans 表 + arrays 表 + 三个特例键） |
| 用途声明缺失 | hook `CFBundleGetValueForInfoDictionaryKey`（C 层）＋ swizzle `-[NSBundle objectForInfoDictionaryKey:]`（NSBundle 与实际 mainBundle class 双份），`LCUsageStringFor()` 返回非空串 |
| CKContainer / WCSession / NFC / HomeKit / HealthKit / CallKit 抛异常 | `LCSwizzleInstance` / `class_replaceMethod` 包 `@try/@catch`，异常时返回 nil 并记日志 |
| app group 返回 nil | swizzle `containerURLForSecurityApplicationGroupIdentifier:` → `<home>/Library/Application Support/LCShim/Groups/<gid>`，并建 `Library/Group Containers/<gid>` 符号链接 |
| iCloud 文档容器 | swizzle `URLForUbiquityContainerIdentifier:` → `<home>/Documents/iCloud/<ident>` |
| keychain `-34018` | `LCRewriteKeychainQuery()` 剥掉非本组 `kSecAttrAccessGroup`；hook Add/CopyMatching/Update/Delete，`-34018` 时用原 query 重试 |
| 强制等 APNs token | 可选 `LCEnableFakePushToken`：hook `registerForRemoteNotifications`，0.4 s 后给 delegate 一个 32 字节随机 token |
| 崩溃无痕 | `NSSetUncaughtExceptionHandler` 把异常名/原因/调用栈写进 `Documents/LCShim/shim.log` |

所有开关都在 `Documents/LCShim.plist`，默认全开（`LCEnableFakePushToken` 默认关）。

---

## 5. 为什么这样能"不闪退"而不是"假装有权限"

- entitlement 回填只影响**用户态自查**（`SecTaskCopyValueForEntitlement`、framework 的
  preflight）。真正落到 `amfid` / `tccd` 的强校验（比如 APNs 的 `aps-environment` 由
  `apsd` 校验、iCloud 由 `cloudd` 校验）依旧会失败 —— 结果是**功能不可用但不崩**，
  而不是"功能可用"。这是有意的降级：闪退 → 优雅失败。
- 用途声明回填让 TCC **不再 trap**，用户会看到真正的系统授权弹窗（因为 tccd 读的是
  进程 Info.plist，而我们已经让进程内 `CFBundleGetValueForInfoDictionaryKey` 有值；
  部分 daemon 侧读取路径不受此 hook 影响，此时仍会 deny，但 deny 不崩）。
- app group / keychain 是**纯本地重定向**，语义上等价于"新建一个沙箱组"，不涉及伪造签名。

---

## 6. 安装与排错

```text
LiveContainer/Documents/Tweaks/LCPermissionFix.dylib   ← 全局 tweak，自动注入所有 guest app
LiveContainer/Documents/LCShim.plist                   ← 可选配置
<guest home>/Documents/LCShim/shim.log                 ← 运行日志
```

日志里应当看到：

```
=== LCPermissionFix 1.0.3 boot (guest=<guest.bundle.id>, host=com.kdt.livecontainer) ===
[+] hooked SecTaskCopyValueForEntitlement
[+] hooked CFBundleGetValueForInfoDictionaryKey
[+] guarded CKContainer +containerWithIdentifier:
=== ready (hook=ellekit, groups=128, keychainGroup=AAAAA11111.com.kdt.livecontainer.shared) ===
```

- `hook=none`：说明 `CydiaSubstrate.framework` 没被加载，检查
  `Frameworks/CydiaSubstrate.framework/CydiaSubstrate`（ellekit）是否随 LC 一起装好。
- `[x] uncaught`：日志里会带异常名与调用栈，直接对应第 3 节表格定位。

---

## 7. 局限（明确写出来，免得当成 bug）

1. 不伪造 APNs / iCloud / NFC 的**真实能力**，只消除崩溃。
2. iOS 26 JITLess 模式下 guest 跑在 `LiveProcess.appex` 里，部分 framework 的
   `NSClassFromString` 因 dyld 懒加载返回 nil，guard 会跳过（日志里体现为 "selector missing"）。
3. 若 guest 是 arm64e + PAC 的二进制，MSHookFunction 需要 ellekit 版本匹配；
   LC 自带的那份已支持，但极端情况下 hook 会 no-op 而不是崩（`LCHookSymbol` 返回 NO）。
4. 本库不修改 LiveContainer 自身签名，不触碰 `tccd` 数据库，重启后状态自然恢复。
