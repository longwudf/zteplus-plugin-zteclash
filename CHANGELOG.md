# 更新日志

本项目的所有显著变更均记录于此文件。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本（SemVer 2.0.0）](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [1.1.1] - 2027-01-01

### 修复
- 修复含 REALITY 节点的混合订阅开启「允许跳过证书校验」后无法导入的问题（#7）。预览、保存和重载时忽略这些节点的跳过校验请求，保留公钥认证和手动指纹冲突检查。其他节点继续遵循原有设置。
- 升级至 rillroute-core v0.7.2，插件修订号为 15，内存配额保持 64 MiB。

## [1.1.0] - 2026-12-31

### 架构与核心升级
- **统一接入独立纯 Rust 核心 `rillroute-core v0.7.1`**（revision 14）：将代理转发、DNS、策略组测速、精准断连与连接遥测迁入共享核心，净精简 14,100+ 行重复内核代码，完整保留 ZTEPlus 宿主 API、设备识别、Web 控制台与 `geoip-cn.mrs` 精确国内 IP 分流。
- **全面强化现代协议与传输支持**：支持 VLESS REALITY（含 X25519MLKEM768 混合密钥交换与 TLS 1.3 HRR 重试，兼容最新服务端）、`xtls-rprx-vision` 双向直通与 XUDP、Hysteria2 Salamander 混淆、DoT（`tls://`）、WebSocket Early Data 与 HTTPUpgrade。

### 新增
- **订阅来源级 `dns.nameserver-policy` 节点解析**（修复 #6）：解析并按订阅来源独立保存 `dns.nameserver-policy`（支持 UDP/TCP/DoH/DoT 及上游列表），仅用于该来源节点（含 `proxy-providers` 展开节点）的入口域名解析与测速，DNS 上游域名由宿主 DNS 自举解析防环路，不污染全局局域网 DNS 设置。
- **规则集离线持久化缓存与面板实时健康**：HTTP 规则集支持后台自动刷新与本地原子缓存（支持离线冷启动与 `SIGHUP` 重载）；面板概览页展示各监听器独立健康状态与真实 DNS / Fake-IP 实时计数。

### 修复与优化
- **彻底优化高流量与多组测速内存峰值，提升清单配额至 64 MiB**（修复 #5）：AnyTLS 出站全面改为有界队列、背压控制与同步流回收；全部策略组自动测速共用全局 4 并发槽位，避免多组并发测速引发内存尖刺；插件清单 `memory_mb` 配额由 `24 MiB` 提升至 `64 MiB`（仅提高 cgroup 上限，不增加平时内存占用）。
- **修复 Hysteria2 认证响应解码与 SS-2022 兼容性**：修正 Hysteria2 HTTP/3 QPACK RFC 7541 Huffman `:status: 233` 状态码解码错误，修复 Shadowsocks-2022 TCP 首包填充与 16 位大帧接收问题，以及 Linux `REDIRECT` 原始目标地址长度校验问题。
- **旧小众协议兼容提示**：不再支持已弃用的 Snell、ShadowTLS、明文 Shadowsocks 及 SS obfs TLS 模式，启用含此类节点的来源时将明确报错提示（停用来源可继续保留在配置中）。

## [1.0.5] - 2026-12-27

### 新增
- **纯 Rust QUIC 加密套件实现（RFC 9001）**：内置 `AES-128-GCM`、`AES-256-GCM` 与 `ChaCha20-Poly1305` 的 QUIC 数据包加密与头部保护（零新增外部 C 依赖），全面打通 Hysteria2 与 TUIC v5 握手与数据转发。
- **DNS 上游与备用解析增强**：支持显式 `tcp://` 上游 DNS 与备用 DNS 上游配置，并在 DNS 诊断中按真实策略与备用链路一致呈现结果。
- **全流程自动化测试与发布流水线**：新增覆盖静态一致性检查、GNU/musl 串并发单测、原生 ARM64 构建、官方 `rpkg` 打包校验与 Playwright 浏览器端到端回归的 GitHub Actions CI，以及基于 SemVer 标签的自动化 Release 工作流。

### 变更
- **自动选优与故障切换策略优化**：结合平滑延迟与近期拨号成功率综合选优，连续拨号失败时自动触发限频复测并快速切换至可用节点，提升复杂网络环境下的切换稳定性。
- 优化默认代理规则。
- **项目文档与演示素材更新**：更新 README 及指南中的界面截图、中文字幕演示视频与动图。

### 修复
- **修复 Hysteria2 / TUIC v5 无法建连问题**：解决在 `v1.0.4` 中发起 QUIC 拨号前本地报错 `TLS13_AES_128_GCM_SHA256 QUIC suite unavailable` 导致所有 QUIC 节点测速超时、无 UDP 出包的问题，同时补齐无 ALPN 场景的握手就绪判定。
- **修复分流、策略组与状态一致性问题**：
  - 策略组重命名时同步更新设备规则与其他策略组中的全部引用；
  - 切换出口或模式时按实际解析出口复核活动连接，避免同节点名不同端口误判；
  - 修正停用局域网访问控制时仍读取已保存设备规则、仅代理 80 端口未映射域名以及轮询均衡状态重置等问题；
  - 统一手动、定时与批量订阅刷新的 `proxy-providers` 展开及生效计数逻辑，并修复混合代理监听端口绑定失败后的重试恢复。

## [1.0.4] - 2026-12-27

### 新增
- 新增纯 Rust VLESS REALITY、`xtls-rprx-vision` 流控、浏览器 TLS 指纹（`client-fingerprint`）、ShadowTLS v1–v3、Snell v1–v4、Shadowsocks CFB、WebSocket 0-RTT Early Data、HTTPUpgrade 与 `proxy-providers` 外部代理集支持。
- 主页新增「当前出口」下拉选择器与快捷测速按钮；增强多订阅卡片管理、单订阅一键切换、全部合并模式与节点按订阅筛选。
- 项目正式采用 GNU GPL v3.0 协议开源。

### 修复
- 修复切换当前订阅或导入新订阅时覆盖用户自定义优选策略组的问题，改为独立维护「⚡ 当前订阅优选」托管组。
- 修复 Hysteria2 认证帧与响应解码、WebSocket 传输与异常 SNI 回退，以及分块订阅拉取超时问题，并新增直连与代理自动互备重试。

## [1.0.3] - 2026-12-27

### 新增
- 增强 `url-test` 自动选优与 `fallback` 故障切换（支持按手选节点池 / 指定订阅 / 全部订阅测速与 4 并发队列）。
- 控制面板新增「生效规则」实时检索标签页；支持订阅在线编辑。

### 修复
- 优化 DNS 切换与缓存一致性、实现按出口精准断连，修复暂停代理后的运行时长计时与概览页响应式排版。

## [1.0.2] - 2026-12-26

### 修复
- 概览页一键分流预设自动联动规则模式并保持多端实时控件状态同步。

## [1.0.1] - 2026-12-26

### 修复
- 强化核心监听进程守护并在暂停分流时保持全屋直连可用。

## [1.0.0] - 2026-12-26

### 新增
- 首个正式版本发布：面向 ZTEPlus ARM64 路由器的纯 Rust 静态编译透明代理与智能分流插件。

[Unreleased]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.5...v1.1.0
[1.0.5]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/longwudf/zteplus-plugin-zteclash/releases/tag/v1.0.0
