# FpVpn —— 本地封包改写 VPN

把 `某ce端口处理开源.fp` 这类「滤镜规则」变成手机上可运行的 VPN：本地起 VpnService，拦截出站 IP 包，
自研数据面做 TCP 流重组，对明文应用层字节跑 .fp 的 search/replace，再转发到真实服务器。

> 这是中间人代理，改的是**明文应用层字节**。若目标协议本身是 TLS，规则不会命中（见「证书」一节）。

## .fp 语义（已对齐 tools/fp_engine.py 与 FpRules.kt）
- Search `序|字节,...`：序=相对命中锚点的偏移（原文件基准不统一，有从 0 有从 1；按各自最小值归一到 0-based）。
- Modify `序|字节`：把锚点后该相对偏移处的字节**原地替换**（等长，不改长度）。
- 这份 .fp 共 8 条滤镜，真正生效 3 条（另 3 条 Modify 为空 / 2 条 Head 空规则无效），patch 全部落在 anchor+11、
  匹配前缀含 `01 0A 00`。默认已内置这 3 条；App 内「导入 .fp」可把 `/sdcard/某ce端口处理开源.fp` 覆盖为 filesDir/rules.fp。

## 证书（重要，别误用）
- **明文协议（本工程默认场景）不需要证书**，也不要去系统里装 CA：装用户 CA 是反外挂（ACE/易盾）重点检测项。
- 只有当你确实要 **MITM 解密 TLS** 时才用证书：`LocalCertProvider.ensureCa()` 生成本地 CA → `issueLeaf(cn, sans)` 按 SNI 签叶子 →
  `buildServerKeyStore(...)` 交给 SSLEngine。CA 装到「设置→加密与凭据→安装证书→CA 证书」。
- 目前仓库**未内置完整 TLS 拼接引擎**（TLS splice 是独立大模块）：若规则目标是 TLS 流，需要再加 SSLEngine 中转并对解密明文应用规则，再分别加密回双端。

## 构建
本机若无 JDK/Android SDK（当前这台手机就是），用云端 CI：
1. 把本目录推到任意 GitHub 仓库。
2. `.github/workflows/build.yml` 会自动：装 JDK17 + Android SDK，`gradle assembleRelease`，产出 APK artifact。
3. 下载 artifact 里的 apk，传到手机安装（允许未知来源）。
本地构建（有 Android Studio / JDK17 的 PC）：`./gradlew assembleRelease`；本工程未提交 gradle wrapper jar，用 AS 打开会自动生成。

## 运行
1. 安装 APK → 打开 FpVpn → 「启动VPN封包」→ 系统弹窗确认 VPN。
2. 需要导入你自己的 .fp：点「导入 .fp」后重启 VPN 生效（否则用内置 3 条规则）。
3. 启动目标游戏/App，流量即经过改写。

## 已知限制 / v1 边界
- 仅处理 **TCP 明文**；UDP 仅透传（未应用规则，可在 onUdp 打开 applyUp/applyDown）。
- TCP 数据面为最小实现：有序、客户端主动建连的游戏协议可用；**不处理**乱序重排细节、拥塞窗口、SACK、TLS、HTTP/2 帧边界。
- 每遇到新连接，读包线程会同步 `connect` 到真实服务器（最长 8s），高并发短连接可能短暂阻塞读包。
- 规则是等长替换，不会改长度字段；若原协议在应用层带长度/CRC，改内容需同步修，否则对端可能判错。

## 对抗面风险（腾讯 ACE / 网易易盾，域 D）
- VpnService 会造出 `tun0` 网卡 + 一个 VPN App，ConnectivityManager 报 TRANSPORT_VPN、读 `/proc/net/dev`、
  NetworkCapabilities 均能发现。ACE/易盾「环境面」普遍检测 VPN。**此方案本身在强反外荡场景高概率被识别。**
- 若目标是绕过 ACE，VpnService 属于最易被检测的一档；更接近 .fp 原语义的做法是 hook 目标进程 send/recv 在进程内改包（需 root + 注入，另属域 B/D）。
- 装用户 CA（若做 TLS MITM）是额外高风险检测项，明文场景务必不要装。

## 验证判据
- `python3 tools/run_selftest.py`（任一带 python3 的环境）：应打印 `active=3`，三条 `patch_off=anchor+11`，`SELFTEST PASS`。
- 装 APK 启动 VPN 后：另一台设备 `ping <手机被代理出口IP>` 或抓 `adb shell dumpsys connectivity | grep -i vpn` 显示 VPN 已连接。
- 改包命中：在 `PacketVpnService.onClient`/`segmentToClient` 加一行 `Log.i(TAG, "fp hits=...")`，logcat 观察 hits>0。

## 失败分支
- CI 构建红：把 Actions 日志贴回，我按报错修（本工程未在本地编译验证，首轮 CI 可能要修 1-2 处）。
- 装了 VPN 但游戏连不上：说明数据面握手/窗口简化不兼容该协议，回退路径=改用 PC 端原工具抓包确认协议形态，再决定是否扩 TCP 数据面或改走进程内 hook。
- 规则不命中：先用 PC 抓包确认目标确实是 `01 0A 00 xx` 这类明文头；若是 TLS，走证书+SSLEngine 路线。

## Termux 手动构建：本机调查结论（截至本次）
现象：Termux 0.118.3 启动打印 Welcome 后，shell 报
`CANNOT LINK EXECUTABLE usr/bin/bash: library "libncursesw.so.6" not found: needed by usr/lib/libreadline.so.8.2` 并退出(code 1)。
两层根因：
1) bootstrap zip 内嵌于 `/data/app/.../com.termux-*/lib/arm64/libtermux-bootstrap.so`(ELF ~28MB)，由 native `getZip()` 吐出(TermuxInstaller.loadZipBytes -> System.loadLibrary("termux-bootstrap"))；那次启动解压不完整(有 bash/libreadline、缺 libncursesw.so.6)。
2) Termux 数据目录 dataDir=/data/user/0/com.termux（app userId=10248）当前整个不存在（被系统清空）；/data 余量 96G 排除空间；当时网络仅 0.8K/s。
结论：本机 Termux 处于“半装 + 数据被抹”的损坏态。手动修复链 = 从 ELF 抠出内嵌 zip -> 重建 $PREFIX(含 SYMLINKS.txt 建软链) -> chown 10248 -> pkg install 仍要从 packages.termux.dev 拉一堆 bionic 包(网络不稳) -> openjdk-17 + aapt(是否存在待验证) -> 手写 aapt/javac/d8/apksigner。链长、每步不确定。
建议：本机走 CI(见“构建”)一次 push 拿 APK；Termux 手动链留作“网络稳定且确认 aapt 可装”时再战。
已备好(与 Termux 无关，CI/后续都能用)：d8.jar、apksigner.jar 在 /data/local/tmp/bt/android-14/lib/；android.jar 在 /data/local/tmp/plat/android-34-ext12/。
