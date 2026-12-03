# LCPermissionFix — LiveContainer 权限 / Entitlement 补全注入库

LiveContainer 3.8.0 的宿主 app **不携带绝大多数 developer entitlements**，也不保证每个
TCC 用途声明都存在。被注入的 guest app 一旦在启动期调用
`SecTaskCopyValueForEntitlement`、创建 `CKContainer` / `WCSession` / `CoreNFC` /
`HMHomeManager` 之类的对象，就会拿到 `nil`、抛 `NSException`，或者直接被
`__CRASHING_DUE_TO_PRIVACY_VIOLATION__` 打死 —— 表现就是"同一份 IPA 用 SideStore /
AltStore 直装正常，塞进 LiveContainer 一启动就闪退"。

本库由 LiveContainer 的 `TweakLoader.dylib` 注入到 guest 进程，做五件事：

1. **Entitlement 回填** — hook `SecTaskCopyValueForEntitlement` /
   `SecTaskCopyValuesForEntitlements`，用 guest bundle id + 宿主 team id 合成缺失项。
2. **用途声明回填** — hook `CFBundleGetValueForInfoDictionaryKey` 与
   `-[NSBundle objectForInfoDictionaryKey:]`，为缺失的 `*UsageDescription` 返回非空串，
   绕开 TCC 的 privacy violation trap。
3. **app group / iCloud 路径重定向** — `containerURLForSecurityApplicationGroupIdentifier:`
   与 `URLForUbiquityContainerIdentifier:` 落到 guest home 内的可写目录。
4. **keychain access group 改写** — 丢掉不属于宿主 provisioning 的 `kSecAttrAccessGroup`，
   并对 `-34018`（`errSecMissingEntitlement`）自动重试。
5. **framework 入口兜底** — 给已知会 `@throw` 的 CloudKit / WatchConnectivity / CoreNFC /
   HomeKit / HealthKit / CallKit 构造入口加 `@try/@catch`，异常返回 `nil` 而不是终止进程。

## 构建

仓库自带两条 CI 路径：

```bash
bash scripts/build.sh          # macOS + Xcode，产物 out/LCPermissionFix.dylib (arm64 + arm64e)
bash scripts/build-linux.sh    # Ubuntu + clang + ld64.lld + theos/sdks，产物 thin arm64
```

`.github/workflows/build.yml` 同时跑 `linux-cross`（ubuntu-latest）与 `darwin`（macos-15）。
Linux 路线无法产出 `arm64e` slice —— `ld64.lld` 尚不支持 clang 为 arm64e 生成的
`ARM64_RELOC_AUTHENTICATED_POINTER`（报错 `INVALID relocation has width 8 bytes`）。
用户自签 IPA 基本都是 arm64，thin arm64 足够；需要 arm64e 就用 macOS 那条。

install_name：`@executable_path/Frameworks/LCPermissionFix.dylib`。

## 安装

1. 把 `LCPermissionFix.dylib` 放进 LiveContainer 的**全局 tweak 目录**：
   `LiveContainer/Documents/Tweaks/` —— 对它生效的是所有 guest app；
   或放进单个 guest app 的 tweak 目录，只在那个 app 里加载。
2. 让 LiveContainer 用你的证书重签一次：
   - 走 LC 的 "Tweaks → 添加" 流程时，LC 会用 ZSign 直接签好；
   - 直接拷贝文件的，在该 app 上执行 **Re-sign app（强制重签）**，让 tweaks 一起进签名。
3. 启动 guest app。日志在 **guest home** 下的 `Documents/LCShim/shim.log`
   （LiveContainer 里就是 `.../Containers/.../Documents/LCShim/shim.log`）。
   正常首两行：

   ```
   === LCPermissionFix 1.0.3 boot (guest=<bundle id>, host=com.kdt.livecontainer) ===
   [+] hooked SecTaskCopyValueForEntitlement
   === ready (hook=ellekit, groups=128, keychainGroup=AAAAA11111.com.kdt.livecontainer.shared) ===
   ```

   `hook=none` 表示没找到 `MSHookFunction`，只跑了 ObjC swizzle 分支。
4. 可选配置 `Documents/LCShim.plist`：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `LCEnableEntitlementShim` | `YES` | 合成 entitlement |
| `LCEnableUsageDescriptionShim` | `YES` | 合成 `*UsageDescription` |
| `LCEnableAppGroupShim` | `YES` | app group / iCloud 路径重定向 |
| `LCEnableKeychainShim` | `YES` | keychain access group 改写 + `-34018` 重试 |
| `LCEnableFrameworkGuards` | `YES` | CloudKit / WatchConnectivity / NFC / HomeKit / HealthKit / CallKit 入口兜底 |
| `LCEnableFakePushToken` | `NO` | 伪造 `registerForRemoteNotifications` 回调（假 token） |
| `LCVerbose` | `NO` | 详细日志 |

排错时先把 `LCVerbose` 打开，再逐个关掉上面 5 个开关做二分。

## 注意

- 本库只让 app **跑起来**，不伪造真实能力：iCloud 同步、真实 APNs 推送、NFC 读卡、
  Sign in with Apple 在没有对应签名能力时依旧不可用 —— 只是不再闪退。
- 与 LiveContainer 自带的 `TweakLoader.dylib`、`CydiaSubstrate`(ellekit) 共存，
  不 hook LC 自身任何逻辑。
- 依赖 `MSHookFunction` 的部分（Swift 运行时方法、被 inlined 的静态 C 函数）只在
  ellekit 可用时生效；纯 ObjC / C 入口的改动不依赖 Substrate。
