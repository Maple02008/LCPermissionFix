# LCPermissionFix — LiveContainer 权限/Entitlement 补全注入库

LiveContainer 3.8.0 的宿主 app **不携带绝大多数 developer entitlements**，也不保证
每个 TCC 用途声明都存在。被注入的 guest app 一旦在启动期调用
`SecTaskCopyValueForEntitlement`、创建 `CKContainer` / `WCSession` / `CoreNFC` /
`HMHomeManager` 之类的对象，就会拿到 `nil`、抛 `NSException` 或者直接被
`__CRASHING_DUE_TO_PRIVACY_VIOLATION__` 打死 —— 表现为"一进 LiveContainer 就闪退，
原生侧（SideStore / AltStore 直装）完全正常"。

本库用 TweakLoader 注入到 guest 进程，做三件事：

1. **Entitlement 回填**：hook `SecTaskCopyValueForEntitlement` /
   `SecTaskCopyValuesForEntitlements`，用 guest bundle id 合成缺失的 entitlement。
2. **用途声明回填**：hook `CFBundleGetValueForInfoDictionaryKey` 与
   `-[NSBundle objectForInfoDictionaryKey:]`，为缺失的 `*UsageDescription` 返回非空串，
   绕开 TCC 的 privacy violation trap。
3. **容器类兜底**：app group 路径重定向、keychain access group 改写、`-34018` 重试、
   以及为已知会 `@throw` 的 framework 入口加 `@try/@catch`。

## 构建

GitHub Actions 已内置（`.github/workflows/build.yml`，macos-14）：

```bash
bash scripts/build.sh      # 需要 macOS + Xcode，产物 out/LCPermissionFix.dylib
```

产物为 `arm64 + arm64e` 双架构 fat dylib，install_name
`@executable_path/Frameworks/LCPermissionFix.dylib`。

## 安装

1. 把 `LCPermissionFix.dylib` 放进 LiveContainer 的**全局 Tweak 目录**：
   `LiveContainer/Documents/Tweaks/`（LiveContainer 会自动签名并注入所有 guest app）；
   或放进单个 app 的 tweak 目录并在 LC 里为该 app 指定。
2. 启动 guest app。日志在 `Documents/LCShim/shim.log`（guest 的 home 下）。
3. 可选配置 `Documents/LCShim.plist`：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `LCEnableEntitlementShim` | `YES` | 合成 entitlement |
| `LCEnableUsageDescriptionShim` | `YES` | 合成 `*UsageDescription` |
| `LCEnableAppGroupShim` | `YES` | app group 路径重定向 |
| `LCEnableKeychainShim` | `YES` | keychain access group 改写 + `-34018` 重试 |
| `LCEnableFrameworkGuards` | `YES` | CloudKit/WatchConnectivity/NFC/HomeKit/HealthKit/CallKit 入口兜底 |
| `LCEnableFakePushToken` | `NO` | 伪造 `registerForRemoteNotifications` 回调 |
| `LCVerbose` | `NO` | 详细日志 |

## 注意

- 本库只"让 app 跑起来"，不伪造真实能力：iCloud 同步、真实 APNs、NFC 读卡等在没有
  对应签名能力时依旧不可用，只是不再闪退。
- 与 LiveContainer 自带的 `TweakLoader.dylib` 共存，不 hook 任何 LC 自身逻辑。
