<p align="center">
  <img src="assets/icon.svg" width="96" height="96" alt="ZTEClash Logo" />
</p>

<h1 align="center">ZTEClash</h1>

<p align="center">
  <strong>纯 Rust 零 GC 超轻 OpenClash 引擎 — 专为 ZTEPlus 路由器打造</strong><br/>
  <a href="https://github.com/longwudf/zteplus-plugin-zteclash">github.com/longwudf/zteplus-plugin-zteclash</a> · 适配 <a href="https://github.com/MiohalationM/zteplus">MiohalationM/zteplus</a> · <a href="https://github.com/longwudf/rustclash">OpenWrt 通用版 (RustClash)</a>
</p>

---

## v1.0.1 使用说明

暂停分流后，新的 DNS 查询不再分配 Fake-IP，仍有映射的旧地址可走直连。健康检查会分别探测 DNS 的 UDP、TCP 处理循环和透明转发循环。它不检测外网可达性。

透明转发仅覆盖 IPv4 TCP 的 Fake-IP 地址段和指定网段。内置 GEOIP 使用精简网段表，规则与协议兼容范围以实测为准。请先备份配置。

## 项目简介

**ZTEClash** 是面向 [MiohalationM/zteplus](https://github.com/MiohalationM/zteplus)（中兴 BE3600 / BE5100 / BE6800 / BE7200 等 ARM64 路由器）的纯 Rust 第三方 OpenClash 插件。

> 如果你使用的是 **OpenWrt** 路由器，请移步通用版仓库 👉 **[longwudf/rustclash](https://github.com/longwudf/rustclash)**。

| 特性 | 表现 |
|---|---|
| **实现语言** | 100% Pure Rust (`aarch64-unknown-linux-musl` 静态编译，零 C 依赖、零 GC) |
| **安装包体积** | 约 **1.92 MiB** |
| **运行时内存** | 单线程 Tokio，实际占用随订阅、规则和连接数变化 |
| **Web 管理界面** | 采用 OpenClash 风格的 LuCI 现代界面与官方中文术语，严格遵循 ZTEPlus CSP 与亮/暗主题联动 |
| **深度宿主集成** | 动态零冲突端口、`healthcheck`、`reload: sighup`、`host_api` 实时摘要与设备列表直连联动、`mcp.expose_status` |

## 核心功能

- **多协议出站**：`DIRECT`、`REJECT`、`REJECT-DROP`、`Shadowsocks` (AEAD & **SS-2022 BLAKE3** + `obfs`/`v2ray-plugin`)、`Trojan`、`VMess` (AEAD)、`VLESS`、`AnyTLS`（连接池 + 指纹绑定 + PEM 试连）、`Hysteria2`（QUIC + **端口跳跃**）、`TUIC v5`、`SOCKS5`、`HTTP`、`dialer-proxy` 链式代理。
- **传输层**：TCP、TLS 1.3/1.2、WebSocket、HTTP/2、gRPC、XHTTP、QUIC。
- **策略组与规则**：`select`、`url-test`、`fallback`、`load-balance`；常用 Clash 规则 + 内置 MetaCubeX `.mrs` 懒加载 + 远程 `Rule-Providers`（支持 GitHub CDN 加速）。
- **DNS / 嗅探 / 流量控制**：Fake-IP（黑名单/白名单模式）、DoH、`nameserver-policy`、自定义 Hosts、TLS SNI / HTTP Host 嗅探、局域网黑白名单与单设备 MAC/IP 直连分流、仅代理常用端口与 WAN 目标绕过。
- **诊断与导出**：IP 归属双路检测、网站连通性检测、流媒体解锁检测、DNS 诊断、规则模拟、PAC 配置生成（`/proxy.pac`）、Clash YAML 导出、Clash External Controller API。

## 从源码构建 `.rpkg`

前置依赖：Rust (`aarch64-unknown-linux-musl` + `rust-lld`)、Node.js、`xz`、以及 ZTEPlus 官方 `rpkg` 工具（放到 `scripts/rpkg.exe`）。

```powershell
.\scripts\pack.ps1
```

产物位于 `dist/zteclash-1.0.1-arm64.rpkg`、`dist/zteclash.pub` 与 `dist/SHA256SUMS.txt`。

## 安装

1. 登录 ZTEPlus Web 管理后台 → **插件中心**；
2. 上传 `zteclash-1.0.1-arm64.rpkg` 并启用；
3. 进入菜单栏 **ZTEClash** 导入订阅即可使用。

## 开源协议

[MIT License](LICENSE) © [longwudf](https://github.com/longwudf)
