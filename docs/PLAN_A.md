# PLAN A：块可靠数据面（tun2socks 级）+ per-app + 规则改写

目标：让"指定 App"能真正通过本代理收发，并在明文流上按 `.fp` 等长改写。**不承诺免测**：VPN 代理对腾讯 ACE/网易易盾仍是可检测特征（见文末）。

## 架构（推荐 hybrid，别在 Kotlin 里重造 TCP）
```
目标App ──(仅它被 addAllowedApplication 放行)──> VpnService tun(fd)
        ──JNI──> 原生 tun2socks（lwIP/badvpn 级，负责 TCP/UDP 重组、窗口、重传）
        ──SOCKS5(127.0.0.1:1080, protect)──> Java 本地 SOCKS5 服务
        ──连真实 dst──> 在**字节流**上跑 FpRules（等长替换）──> 转发
```
要点：
- 数据正确性交给原生栈（解决当前 v1 断网/握手不稳的病根）；**改写只发生在 Java 拿到的有序流上**，逻辑仍复用 `FpRules`。
- per-app 用 `Builder.addAllowedApplication(<目标包名>)`；不填=全局。目标是被 allow 的那个 App。
- UDP 同样交给原生栈→本地 SOCKS5 UDP→`DatagramSocket`；改写按 datagram（可选）。

## 需要的关键输入（缺了会做偏）
1. 目标包名（做 per-app 放行）。
2. 传输形态：裸 TCP？UDP/自研可靠传输（KCP 类）？还是 TLS？
3. 一段**样本报文**（hex/pcap）：我用它来精确导出 `.fp` 的 Search/Modify 偏移，并判断该字段是否带长度/CRC/签名（决定"改了会不会被服务端识破"）。

## 构建拆分（都在 CI，本机无 NDK）
1. NDK r26 编一个 vendor 的 tun2socks（C）。源需自带到仓库（badvpn/lwIP 属 2/3-clause BSD，可 vendor；留意许可证文件）。
2. `app/build.gradle` 加 `externalNativeBuild`/CMake + `abiFilters arm64-v8a`；产物 `libtun2socks.so`。
3. VpnService 里 `System.loadLibrary("tun2socks")`，把 `tun fd + socks 地址端口` 传给 native 起收发循环；Java 侧起本地 SOCKS5（`protect` socket）并接入 `FpRules`。
4. CI `.github/workflows/build.yml` 增加 NDK 安装步骤与 assembleDebug。

## "AI 智能封包"落地为两件事（不要往热 path 塞 LLM）
- **离线（推荐，我现在就能做）**：你给我样本报文，我用 AI 帮你定位字段、推导 `.fp` 规则、判断长度/CRC/签名风险，产出可直接用的规则表（这个才是真正提效的地方）。
- **运行时"智能"**：做成**小型解析器/状态机**（按 opcode/长度决定改哪个 offset），不是 LLM；稳定、低延迟、无外联。
- 若坚持把 LLM 放运行时： latency（每包等模型不可行）、隐私（游戏字节发给第三方 API=泄漏）、**可检测性**（设备对 LLM API 的出站流量=ACE 明显异常）——三项都不过关，别做。

## 验收
1. per-app 生效：开启后仅目标 App 走 `tun0`；`ip route`/`dumpsys connectivity` 可见 VPN 仅对目标 uid；其它 App 直连不受影响。
2. 跑通真实流量：目标 App 能正常上网/进服（在此之前 v1 是断的——这就是换栈的意义）。
3. 规则命中：`FpVpn` 日志 `rules loaded=N` 与命中计数 >0，且报文**长度不变**。
4. 回归：浏览器等非目标 App 全程不受影响。

## 失败分支
- NDK/CMake 构建红：把 Actions 日志贴回，我定点修（vendor 源路径/abi/链接）。
- 目标走 UDP/自研可靠传输：启用原生栈 UDP 路径，改写在 datagram 层做（`.fp` 已是等长，适配即可）。
- 目标走 TLS：明文规则不命中；要改就得 MITM（配套 CA→可检测性进一步升高），或改在应用加密前/解密后的回调点——这已属于进程内方案，不再是纯 VPN。
- ACE 目标：见下。

## 免测实话
VPN/代理对 ACE、易盾是**强特征**（TRANSPORT_VPN/tun/默认路由/VPN 图标）。A 只解决"能跑通 + 只代理目标"，**不解决免测**；若目标就是 ACE 重点保护对象，仍可能被环境检测判负。研究/自建服/非保护目标上用 A 合适。