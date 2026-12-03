# OverField Host (iOS)

一个在 **iPhone 本机**跑《开放空间 / OverField》本地服务端的 App，配合改过 `Config.txt` 的客户端 IPA 使用 —— 完全脱离电脑。

## 结构

```
app/                 Swift 源码（SwiftUI + 内嵌 CPython）
payload/
  server.tar.gz      服务端负载（out/game_server + out/config_json + profile）
project.yml          XcodeGen 工程描述
.github/workflows/ios.yml  GitHub Actions（macOS）构建无签名 IPA
```

## 构建（不需要本地 Mac）

1. 在 GitHub 新建一个**私有仓库**，把本目录全部推上去：
   ```bash
   cd overfield-ios-host
   git init
   git add .
   git commit -m "ios host"
   git remote add origin git@github.com:<你的账号>/overfield-ios-host.git
   git push -u origin main
   ```
2. 打开仓库的 **Actions** 页，等 `build-ios-host` 跑完（约 6–10 分钟）
3. 在 run 详情页下载 artifact `OverFieldHost-ipa` → 得到 `OverFieldHost.ipa`

## 安装（iPhone）

用 **Sideloadly** 或 **AltStore**（免费 Apple ID 即可，7 天有效期）：

```
Sideloadly → 选中 OverFieldHost.ipa → Apple ID → Start
```

装好后先打开 **OverField Host**，点 `Start server`，日志里应出现：

```
python 3.1x.x
payload extracted to ...
starting out/game_server/server.py
tcp gateway listening on 127.0.0.1:11001
control panel: http://127.0.0.1:19999
```

## 客户端要做的改动

把游戏 IPA 的 `Payload/ProductName.app/Data/Raw/Config.txt` 改成：

```
UseLocalServer = TRUE
LocalServerIP  = 127.0.0.1
RemoteServerIP = 127.0.0.1
```

（本仓库同级目录已经生成过一份：`OverField_cn_1.1.12_LAN.ipa`，把其中的 IP 换成 `127.0.0.1` 重新打包即可，我可以直接给你）

## 后台保活说明

iOS 只允许一个前台 App，所以服务端 App 必须靠后台音频保活（`UIBackgroundModes: audio` + 静音循环）。
副作用：**耗电明显**、系统在极端内存压力下仍可能杀掉它。切到游戏后回到 Host App 看到日志还在滚动，就说明没被杀。

## 已知限制

- 需要 iOS 15.6+（客户端最低版本）
- 免费签名 7 天到期需重签（AltStore 会自动续）
- 客户端与 Host 都在同一台设备，服务端只监听 `127.0.0.1`，不对外暴露
