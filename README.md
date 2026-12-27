<p align="center">
  <img src="assets/icon.svg" width="84" height="84" alt="ZTEClash" />
</p>

<h1 align="center">ZTEClash</h1>

<p align="center"><strong>纯 Rust 零 GC 超轻路由器透明代理与智能分流插件（ZTEPlus 专用）</strong></p>

<p align="center">
  <a href="https://github.com/longwudf/zteplus-plugin-zteclash/releases/latest">下载最新版</a> ·
  <a href="docs/guide.md">安装与使用指南</a> ·
  <a href="https://github.com/longwudf/zteplus-plugin-zteclash/raw/refs/heads/main/docs/media/demo.mp4">演示视频（MP4）</a>
</p>

---

**ZTEClash** 专为中兴 ARM64 路由器上的 [ZTEPlus](https://github.com/MiohalationM/zteplus) 生态设计，采用 100% 纯 Rust 静态编译（零 C 依赖、零垃圾回收），在极小闪存与内存开销下提供完整的全屋透明代理、策略组自动选优、多协议出站与单设备精细分流能力。

| 核心优势 | 实测表现 |
|---|---|
| **极致轻量 · 零 GC** | `aarch64-unknown-linux-musl` 纯 Rust 静态单文件，安装包仅 **~1.96 MiB**，路由器实测常驻内存约 **5–15 MiB**，无 GC 抖动 |
| **无感切换 · 精准断连** | 支持 Fake-IP 与短 TTL 策略，直连/规则/全局模式切换或自动换线时仅断开出口变化的连接，国内视频与直连长连接零中断 |
| **智能选优 · 自动容灾** | 支持按「手选节点池 / 指定订阅 / 所有订阅」创建 `url-test` 自动选优与 `fallback` 故障切换组，并发测速、阈值防抖、故障即刻切换 |
| **精细分流 · 设备可控** | 兼容 Clash YAML / sing-box JSON / Base64 订阅；支持按 MAC / IP 单独指定手机、电视或 NAS 走直连、代理或拦截 |
| **原生集成 · 稳定兜底** | 深度接入 ZTEPlus RPKG v1.2：动态零冲突端口、健康巡检、热重载、宿主设备表联动，异常或停用自动恢复原厂直连 |

![ZTEClash 运行状态，展示当前出口、订阅用量和流量曲线](docs/media/overview.png)

<details>
<summary><strong>▶ 展开观看 19 秒演示</strong> · 切换代理节点，为客厅电视设置直连</summary>

![切换代理节点，为客厅电视设置直连](docs/media/preview.gif)

[下载带中文字幕的 MP4](https://github.com/longwudf/zteplus-plugin-zteclash/raw/refs/heads/main/docs/media/demo.mp4)

</details>

## 主要能力

- **全协议与传输支持**：内置 Shadowsocks（含 SS-2022 BLAKE3 与插件）、Trojan、VMess（AEAD）、VLESS、AnyTLS（会话复用与指纹绑定）、Hysteria2（QUIC + 端口跳跃）、TUIC v5、SOCKS5/HTTP 以及 `dialer-proxy` 链式代理；覆盖 TCP、TLS 1.3/1.2、WebSocket、HTTP/2、gRPC、XHTTP 与 QUIC。
- **策略组与规则引擎**：支持手动选择、自动选优（`url-test`）、故障切换（`fallback`）与负载均衡（`load-balance`）；完整支持常见 Clash 规则语法、内置 MetaCubeX `.mrs` 按需懒加载与远程 `Rule-Providers`（支持 GitHub 加速代理）。
- **DNS、嗅探与流量控制**：支持 Fake-IP（黑/白名单过滤模式）、自定义 UDP/TCP/DoH 上游、`nameserver-policy`、自定义 Hosts、TLS SNI / HTTP Host 透明嗅探、仅代理常用端口（防 BT/P2P 走代理）以及 WAN 目标 IP/端口绕过。
- **一站式管理与诊断**：内置实时流量曲线、生效规则检索、活动连接管理、IP 归属双路检测、网站连通性检测、流媒体解锁检测、DNS 诊断、PAC 生成与配置 YAML/JSON 导出，同时提供局域网混合代理（SOCKS5/HTTP）与标准控制 API。

| 策略组与节点 | 设备分流 |
| :---: | :---: |
| [![ZTEClash 策略组与节点](docs/media/groups.png)](docs/media/groups.png) | [![电视与家庭存储的直连规则](docs/media/devices.png)](docs/media/devices.png) |

<sub>截图和视频使用示例数据，节点延迟与流量仅用于展示界面。</sub>

---

## 适用环境与快速安装

- 适用于运行 [ZTEPlus](https://github.com/MiohalationM/zteplus) `2.2.0` 及以上版本的 ARM64 路由器（如 BE3600 / BE5100 / BE6800 / BE7200 等）。
- 安装方式：在 ZTEPlus 后台 **插件中心 → 社区插件市场 → 网络与互联** 搜索 `ZTEClash` 一键安装，或前往 [Releases](https://github.com/longwudf/zteplus-plugin-zteclash/releases/latest) 下载 `.rpkg` 本地导入。

[详细使用指南](docs/guide.md) · [OpenWrt 独立版 RustClash](https://github.com/longwudf/rustclash) · [MIT 许可证](LICENSE)
