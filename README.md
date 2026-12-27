<p align="center">
  <img src="assets/icon.svg" width="84" height="84" alt="ZTEClash" />
</p>

<h1 align="center">ZTEClash</h1>

<p align="center"><strong>面向 ZTEPlus 的纯 Rust 轻量级透明代理与智能分流插件</strong></p>

<p align="center">
  <a href="https://github.com/longwudf/zteplus-plugin-zteclash/releases/latest">下载最新版</a> ·
  <a href="docs/guide.md">安装与使用指南</a> ·
  <a href="https://github.com/longwudf/zteplus-plugin-zteclash/raw/refs/heads/main/docs/media/demo.mp4">演示视频（MP4）</a>
</p>

---

**ZTEClash** 是面向中兴 ARM64 路由器 [ZTEPlus](https://github.com/MiohalationM/zteplus) 生态的纯 Rust 透明代理与智能分流插件，采用静态编译、无垃圾回收架构，在低闪存与低内存占用下提供完整的多协议出站、规则分流、DNS 代理、订阅与策略组管理以及一体化 Web 控制面板。

| 核心特性 | 客观表现 |
|---|---|
| **轻量化架构** | `aarch64-unknown-linux-musl` 纯 Rust 静态单文件（零 C 依赖、零 GC），签名安装包约 **2.0 MiB**，路由器实测常驻内存约 **5–15 MiB** |
| **多协议与传输** | 支持 VLESS（含 REALITY / XTLS-Vision）、VMess、Trojan、Shadowsocks（含 SS-2022）、AnyTLS、Hysteria2、TUIC v5、Snell v1–v4、ShadowTLS v1–v3 及 SOCKS5/HTTP，覆盖主流传输与浏览器 TLS 指纹 |
| **规则与路由体系** | 兼容 Clash YAML / sing-box JSON / Base64 / 分享链接及 `proxy-providers` 外部代理集；支持多订阅切换、策略组调度、内置 `.mrs` 规则集与设备级策略 |
| **DNS 与连接管理** | 支持 Fake-IP / Redir-Host 模式、自定义 DoH/UDP 上游、TLS/HTTP 域名嗅探与流量控制，切换模式或出口时仅重连受影响的连接 |
| **平台原生集成** | 遵循 ZTEPlus RPKG v1.2 规范，支持动态端口分配、健康巡检、热重载与宿主设备联动，停用或异常时自动恢复直连 |

![ZTEClash 运行状态，低延迟优选组已选中香港 01，首页显示订阅用量和实时流量曲线](docs/media/overview.png)

<details>
<summary><strong>▶ 展开观看 25 秒演示</strong> · 启用自动选优，让客厅电视保持直连</summary>

![将指定订阅的自动选优组设为默认，保存客厅电视直连规则，再回到首页确认出口](docs/media/preview.gif)

[下载带中文字幕的 MP4](https://github.com/longwudf/zteplus-plugin-zteclash/raw/refs/heads/main/docs/media/demo.mp4)

</details>

## 功能概览

- **协议与传输层**：内置 Shadowsocks（含 SS-2022 BLAKE3 与插件）、Trojan、VMess（AEAD）、VLESS（含 REALITY / `xtls-rprx-vision`）、AnyTLS（会话复用与证书指纹绑定）、Hysteria2（QUIC / Salamander / 端口跳跃）、TUIC v5、Snell v1–v4、ShadowTLS v1–v3、SOCKS5/HTTP 以及 `dialer-proxy` 链式代理；覆盖 TCP、TLS 1.3/1.2、浏览器 TLS 指纹、WebSocket（含 0-RTT Early Data）、HTTPUpgrade、HTTP/2、gRPC、XHTTP 与 QUIC。
- **订阅、策略组与规则**：支持多订阅管理与快速切换、手动选择（`select`）、自动选优（`url-test`）、故障切换（`fallback`）与负载均衡（`load-balance`）；完整支持常见 Clash 规则语法、内置 MetaCubeX `.mrs` 按需加载、远程 `Rule-Providers` 与局域网设备分流。
- **DNS、嗅探与流量控制**：支持 Fake-IP（黑/白名单过滤）、自定义 UDP/TCP/DoH 上游、`nameserver-policy`、自定义 Hosts、TLS SNI / HTTP Host 透明嗅探、常用端口限制以及目标 IP/端口绕过。
- **Web 控制台与工具**：内置运行状态概览、快捷出口切换、实时流量统计、生效规则检索、活动连接管理、网络连通与归属诊断、PAC 生成与 YAML/JSON 配置导入导出，同时提供局域网混合代理（SOCKS5/HTTP）与标准外部控制 API。

| 策略组与节点 | 设备分流 |
| :---: | :---: |
| [![查看候选节点的延迟和自动选优结果](docs/media/groups.png)](docs/media/groups.png) | [![客厅电视和家庭存储的直连规则](docs/media/devices.png)](docs/media/devices.png) |
| **自动选优设置** | **生效规则** |
| [![选择订阅来源、测速间隔和切换阈值](docs/media/auto.png)](docs/media/auto.png) | [![查看域名、应用和默认规则对应的策略组](docs/media/rules.png)](docs/media/rules.png) |

<sub>截图和视频使用示例数据，节点延迟与流量仅用于展示界面。</sub>

---

## 适用环境与快速安装

- 适用于运行 [ZTEPlus](https://github.com/MiohalationM/zteplus) `2.2.0` 及以上版本的 ARM64 路由器（如 BE3600 / BE5100 / BE6800 / BE7200 等）。
- 安装方式：在 ZTEPlus 后台 **插件中心 → 社区插件市场 → 网络与互联** 搜索 `ZTEClash` 一键安装，或前往 [Releases](https://github.com/longwudf/zteplus-plugin-zteclash/releases/latest) 下载 `.rpkg` 本地导入。

[详细使用指南](docs/guide.md) · [OpenWrt 独立版 RustClash](https://github.com/longwudf/rustclash) · [GNU GPL v3.0 许可证](LICENSE)
