# 测试用例：证明 FpVpn 真的在改包

## 先说不能做什么

「把百度替换成豆包官网」在这个引擎里做不到，不是规则没写对：

1. **跨站替换 = 换内容 + 换长度 + 换证书**。豆包官网是独立 HTTPS 站点，有自己的证书；`www.baidu.com` 这个域名下不可能拿到豆包的合法证书，浏览器一定报错。
2. **`.fp` 只能等长、单字节原地替换**。一条规则 = 锚点字节序列 + 改锚点后**一个字节**。整页 HTML 换成另一个长度必然破坏 `Content-Length` 和后续流偏移。
3. **默认只改上行**（`applyUp=true` / `applyDown=false`）。网页正文是下行，不开下行改写就一个字节都不会变。

**能做到的上限**：把页面里一段**等长 ASCII 文本**逐字节改成另一段等长文本。本目录的两个 `.fp` 就是干这个的。

## 用例 A：httpforever.com（推荐，纯 HTTP 站点，浏览器不会升级到 HTTPS）

页面里 `A reliably insecure connection` 出现 4 次（`<title>`、`<h1>`、meta 描述等），规则把它们全改成等长的 `Doubao official site is here!!`（都是 30 字节）。

```bash
python3 make_fp.py page-httpforever.html "A reliably insecure connection" "Doubao official site is here!!" demo-httpforever.fp
# rules=30 hits=30 match=PASS   ← 该命令默认只改第一处
```

仓库里的 `demo-httpforever.fp` 是把 4 处全改（120 条规则），比脚本默认行为多覆盖 3 处。

操作步骤：

1. 装 `FpVpn-1.1.0.apk`。
2. App 内「导入 .fp 规则」→ 选 `demo-httpforever.fp`。
3. 点「下行改写: 关」→ 变成「开」。
4. 点「启动VPN封包」→ 系统弹窗确认（改完规则/开关都要**重启 VPN** 才生效）。
5. 浏览器打开 **http://httpforever.com**（一定是 `http://`）。
6. 预期：标签页标题和页面大标题都变成 `Doubao official site is here!!`，其余排版不变。

## 用例 B：百度明文页（能改，但浏览器常把 http 升级成 https）

`http://www.baidu.com` 确实会返回明文 200（2381 字节，没有 HSTS 头），所以规则能命中。`demo-baidu-css.fp` 把页面里 `baidu.min.css` 的首字节改成 `x`，CSS 变 404 —— 页面会掉成完全无样式的裸 HTML，肉眼立刻能看出被改过。

> 注意：Chrome 的 HTTPS-First 会把 `http://www.baidu.com` 升级成 `https://`，一旦升级规则就不命中。用不会强升的浏览器，或在 `chrome://flags/#https-upgrades` 关掉再试。

## 排查

- 看不到变化：先确认「下行改写」是开、规则导入后重启过 VPN；再看 `adb logcat -s FpVpn`，正常应有 `rules loaded=... active=...` 和 `applyUp=true applyDown=true`。
- 页面直接打不开：说明数据面没能 handle 该站点的握手/TLS，换成用例 A 的纯 HTTP 站点复测。