# FastGithub for Android

本目录是 FastGithub 的 Android 实现，与原版（仓库根目录）并行维护，两者共用同一套 `appsettings*.json` 域名规则。

[老九/FastGithub](https://github.com/dotnetcore/FastGithub)（MIT）的安卓重写版。原版依赖 Windows 的 WinDivert 和 .NET，无法在安卓运行，
因此按原理重新实现：**VpnService + 用户态 TCP 栈 + 进程内 TLS 中间人**，不需要 root。

## 与原版的对应关系
| 原版 | 安卓版 |
|---|---|
| WinDivert 劫持 UDP 53，返回 127.0.0.1 | `VpnService` 只把“虚拟 DNS 地址”路由进 TUN，`VpnEngine` 应答 DNS |
| 本机 80/443/22/9418 反代（Kestrel） | 命中域名返回假 IP（198.18.0.0/15），`TcpSession` 在用户态终结 TCP，443 交给 `MitmServer` |
| 动态签发证书 + 去 SNI | `CertService`（零依赖手写 X.509）+ `UpstreamConnector`（按 TlsSni / TlsIgnoreNameMismatch 连上游） |
| TCP-DNS 解析 + 测速 | `DnsUpstream`（FallbackDns 走 TCP）+ `IpPool`（并发连接测速，缓存 5 分钟） |
| appsettings*.json | 原样内置，解析器 `MiniJson` 兼容注释 |

两种模式（界面可切换）：
- **完整模式**（默认，等同原版）：去 SNI、替换证书，需导出并安装 CA；Android 7+ 上只有信任用户证书的应用（Chrome 等浏览器）能用，建议在“生效应用”里只选浏览器。
- **直通模式**：只把 DNS 答成测速选出的真实 IP，不接管 TCP、无需证书、所有应用可用，但无法去 SNI（只能解决 DNS 污染）。

## 使用
1. 安装 APK，点“启动”并允许 VPN。
2. 完整模式：点“导出 CA 证书”，再到 系统设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书，选 `fastgithub.crt`。
3. 在浏览器中访问 github.com。关闭浏览器的“安全 DNS / DoH”，系统“私人 DNS”设为关闭或自动，否则 DNS 不经过本应用。

## 与原版的差异 / 限制
- 不支持 `Destination`（改写目标 URL）的规则，加载时自动忽略（google/bootcss 组里的几条）。
- 仅 IPv4；对命中域名的 AAAA/HTTPS 记录返回空，迫使客户端使用 IPv4+TCP（HTTP/3 因此不可用）。
- 没有 dnscrypt-proxy，解析只用 TCP-DNS（FallbackDns）。
- 同一时刻只能有一个 VPN，不能与其它 VPN/代理软件共存。
- 完整模式的 CA 私钥保存在应用私有目录；请勿分享导出之外的文件。

## 构建
需要 JDK 17、Android SDK（platform 34）、Gradle 8.9+：`./build.sh`，产物在 `app/build/outputs/apk/release/`（debug 密钥签名，可直接安装）。

本目录不含独立的 CI 工作流，如需自动构建可在上游 `.github/workflows/` 中按需添加。
也可推到 GitHub，`.github/workflows/build-apk.yml` 会自动构建并上传 APK。

## 测试（Linux，需 root 与 /dev/net/tun）
- `javac -d /tmp/o app/src/main/java/com/fastgithub/core/*.java test/UnitTests.java && java -cp /tmp/o UnitTests app/src/main/assets`
- `test/run-e2e.sh mitm` 创建真实 TUN，用 curl/openssl 对着模拟的 GitHub 源站做端到端测试；`test/run-e2e.sh mitm 3` 加 3% 丢包。
