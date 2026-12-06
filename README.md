# FpVpn

[![build-apk](https://github.com/27468846/fpvpn/actions/workflows/build.yml/badge.svg)](https://github.com/27468846/fpvpn/actions/workflows/build.yml)

Android 上的**本地封包改写 VPN**：用系统 `VpnService` 接管出站流量，在用户态把明文应用层字节按 `.fp` 规则做**等长 search/replace**，再转发给真实服务器。

一句话流程：`App → TUN(tun0) → 自研 TCP 数据面 → 明文规则改写 → 真实服务器`。

> 改的是明文应用层字节。若目标协议本身是 TLS，规则不会命中（见「证书」一节，需另加 MITM 拼接引擎）。

## 功能

- **TUN 三层接管**：`VpnService` 建 `10.19.88.1/24` + 默认路由，MTU 1500，继承系统 DNS。
- **用户态 TCP 数据面**：自研握手/序号/ACK/重传/FIN/RST，每流独立线程，读包线程不做阻塞 IO，最多 512 并发流。
- **`.fp` 规则引擎**：`Search` 锚点 + `Modify` 相对偏移等长改写，支持跨 TCP 段匹配（carry 缓冲），支持 `RND` 随机值。
- **TLS 保护**：`looksLikeTls()` 识别 TLS 记录头，密文连接整片跳过，避免明文规则误伤。
- **指定应用**：`addAllowedApplication` 白名单 + 文件持久化，只代理你选中的 App。
- **上下行开关**：「下行改写」按钮控制 `applyDown`（默认关，只改上行；`filesDir/apply_down` 存 `1` 为开）。
- **UDP**：建流并透传（默认不改写）。
- **本地 CA**：需要 TLS MITM 时可一键生成本地 CA 并导出 PKCS12 安装（明文场景不要装）。

## 下载

到 [Releases](https://github.com/27468846/fpvpn/releases) 下载 `FpVpn-x.y.z.apk`，传到手机安装（需允许未知来源）。本工程只编译 `arm64-v8a`。

## 使用

1. 打开 FpVpn → 点「启动VPN封包」→ 系统弹窗里确认 VPN 授权。
2. 需要自定义规则：点「导入 .fp 规则」，选择 `.fp` 文件 → **重启 VPN 生效**；不导入则用内置默认规则。
3. 改网页正文这类**下行**数据：先点「下行改写」把开关打开（默认只改上行），再重启 VPN。
4. 指定应用（可选）：输入包名 → 「保存并添加」；点「恢复全局」清空白名单。
5. 启动目标 App，流量即经过改写。
6. 「停止」结束隧道。

**想验证这套引擎真的在改包**：见 [`test/README.md`](test/README.md)，里面有两个现成 `.fp` 用例和自检脚本。

## .fp 规则格式

```
<FilterList>
<Filter><Name>滤镜4</Name><Mode>Advanced</Mode>
  <Search>1|01,2|0A,3|00,4|23</Search>
  <Modify>12|00</Modify></Filter>
</FilterList>
```

- `Search`：`序|字节` 的锚点序列，序号基准不统一（有 0 起有 1 起），解析时按各自最小值归一到相对锚点的 0 基偏移。
- `Modify`：`序|字节`，把锚点后该相对偏移处的字节**原地替换为给定值**；写成 `序|RND` 则每次写入随机字节。
- 等长替换，不改长度字段。若协议在应用层带长度/CRC，改完要同步修正，否则对端判错。

内置默认 3 条规则（`FpRules.DEFAULT_XML`），与 `tools/fp_engine.py` 语义一致。

### 自测规则

`test/fpvpn-test.fp` 是两条可直接验证的规则，只改**上行请求**（当前版本 `applyUp=true / applyDown=false`）：

| 打开 | 正常 | 规则命中 |
| --- | --- | --- |
| `http://httpbin.org/get?fp=TEST` | JSON 里 `"fp": "TEST"` | `"fp": "XEST"` |
| `http://mirrors.aliyun.com/ubuntu/` | 200 目录页 | 404（路径被改成 `/xbuntu/`） |

前置条件：URL 必须是 `http://`（有锁头就是 HTTPS，规则不会命中，因为密文不可改）；手机若启用了 IPv6，浏览器可能走 IPv6 绕过 TUN（TUN 只建了 IPv4 `0.0.0.0/0`）。

## 构建

CI（推荐，无需本地环境）：`.github/workflows/build.yml` 在 push / 打 tag / 手动触发时自动跑 —— JDK 17 + Android SDK 34 + NDK，`assembleRelease`，用仓库 Secrets 里的 keystore 签名，产物上传 artifact；**推 `v*` tag 时自动创建 Release 并附 APK + SHA256SUMS**。

签名相关 Secrets：`KS_B64`（keystore 的 base64）、`KS_PASS`、`KEY_ALIAS`、`KEY_PASS`。

本地构建：JDK 17 + Android SDK 34，`gradle assembleRelease`（工程未提交 gradle wrapper jar，用 Android Studio 打开会自动生成）。

发布新版本：

```bash
git tag v1.0.1 && git push origin v1.0.1
```

## 目录

```
app/src/main/java/com/fp/vpn/
  MainActivity.kt       界面：启停 / 导入规则 / 指定应用 / 装证书
  PacketVpnService.kt   VpnService + TUN 读写 + TCP/UDP 数据面
  FpRules.kt            .fp 解析与改写（RuleStream 跨段 carry）
  LocalCertProvider.kt  本地 CA / 叶子证书 / PKCS12 导出
  TunNative.kt          JNI 壳（native-lib.c 目前是 tun2socks 的 stub）
tools/fp_engine.py      规则的 Python 参考实现
tools/run_selftest.py   自检：应输出 active=3、patch_off=anchor+11、SELFTEST PASS
docs/                   设计记录与 PLAN
```

## 已知限制

- 只处理 **TCP 明文**；UDP 仅透传，不改写（可在 `onUdp` 打开 `applyUp/applyDown`）。
- TCP 数据面是最小实现：乱序重排细节、拥塞窗口、SACK、TLS、HTTP/2 帧边界都不处理。
- 高并发短连接时，新连接 `connect`（最长 15s）可能短暂阻塞读包。
- `native-lib.c` 只是 JNI 占位，`USE_NATIVE=false`，tun2socks 未接入。
- 界面为单页调试风格，不做美化。

## 风险与免责

- **VpnService 极易被检测**：会产生 `tun0` 网卡、VPN App 记录，`ConnectivityManager` 报 `TRANSPORT_VPN`，`/proc/net/dev`、`NetworkCapabilities` 都能看到。带环境检测的反作弊（ACE / 易盾一类）在强检测场景**高概率识别**。
- 明文场景**不要**装用户 CA：装用户证书本身就是重点检测项。
- 本项目仅供协议分析与网络编程学习研究。用于任何在线游戏/服务可能违反其用户协议并导致封号，由此产生的后果由使用者自行承担。

## 许可

未附带开源许可证，默认保留所有权利。需要转发/二次分发请先联系作者。