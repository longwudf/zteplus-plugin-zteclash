# 更新日志

本项目的所有显著变更均记录于此文件。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本（SemVer 2.0.0）](https://semver.org/lang/zh-CN/)。

## 1.1.0 开发分支（revision 14）

- 将转发、DNS、测速与连接管理迁入 rillroute-core v0.7.1，保留宿主 API、设备识别和精确国内 IP 规则。
- 限制 AnyTLS 队列积压，策略组共享四个测速槽位，支持 Hysteria2 Huffman 编码的 233 认证响应。内存配额调为 48 MiB。
- 订阅独立保存节点解析策略。面板展示监听器健康与 DNS 统计，规则集缓存支持离线启动。

## [Unreleased]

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

[Unreleased]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.5...HEAD
[1.0.5]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/longwudf/zteplus-plugin-zteclash/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/longwudf/zteplus-plugin-zteclash/releases/tag/v1.0.0
