# ZTEClash 安装与使用

[返回项目首页](../README.md) · [下载发布包](https://github.com/longwudf/zteplus-plugin-zteclash/releases/latest)

## 安装插件

1. 确认路由器使用 ARM64 架构，已安装 ZTEPlus 2.2.0 或更高版本。安装前请备份原有配置。
2. 下载同一版本的 `.rpkg`、`zteclash.pub` 和 `SHA256SUMS.txt`，核对安装包校验值。首次使用公钥时，请先确认来源。
3. 登录 ZTEPlus，在 **插件中心** 上传 `.rpkg` 并启用。进入 **ZTEClash → 配置订阅**，导入自己的订阅或配置。
4. 打开 **控制面板** 选择出口，再从 **运行状态** 启用分流。

## 给电视设置直连

在 **插件设置 → 黑白名单** 中选择黑名单模式。在在线设备列表找到电视，点击 **直连**，确认草稿后点击 **保存配置**。其他设备继续按原有规则分流。

![示例中的两条设备直连规则](media/devices.png)

## 协议与规则

- **多协议出站**：`DIRECT`、`REJECT`、`REJECT-DROP`、`Shadowsocks` (AEAD & **SS-2022 BLAKE3** + `obfs`/`v2ray-plugin`)、`Trojan`、`VMess` (AEAD)、`VLESS`、`AnyTLS`（连接池 + 指纹绑定 + PEM 试连）、`Hysteria2`（QUIC + **端口跳跃**）、`TUIC v5`、`SOCKS5`、`HTTP`、`dialer-proxy` 链式代理。
- **传输层**：TCP、TLS 1.3/1.2、WebSocket、HTTP/2、gRPC、XHTTP、QUIC。
- **策略组与规则**：`select`、`url-test`、`fallback`、`load-balance`；常用 Clash 规则 + 内置 MetaCubeX `.mrs` 懒加载 + 远程 `Rule-Providers`（支持 GitHub CDN 加速）。
- **DNS / 嗅探 / 流量控制**：Fake-IP（黑名单/白名单模式）、DoH、`nameserver-policy`、自定义 Hosts、TLS SNI / HTTP Host 嗅探、局域网黑白名单与单设备 MAC/IP 直连分流、仅代理常用端口与 WAN 目标绕过。
- **诊断与导出**：IP 归属双路检测、网站连通性检测、流媒体解锁检测、DNS 诊断、规则模拟、PAC 配置生成（`/proxy.pac`）、Clash YAML 导出、Clash External Controller API。

## 运行范围

透明转发只覆盖 Fake-IP 和指定网段的 IPv4 TCP 流量。内置 GEOIP 使用精简网段表。暂停分流后，新的 DNS 查询不再分配 Fake-IP，仍有映射的旧地址可走直连。

健康检查会分别探测 DNS 的 UDP、TCP 处理循环和透明转发循环。外网和节点是否可达，需要另外检查。

## 从源码构建 `.rpkg`

前置依赖：Rust (`aarch64-unknown-linux-musl` + `rust-lld`)、Node.js、`xz`、以及 ZTEPlus 官方 `rpkg` 工具（放到 `scripts/rpkg.exe`）。

```powershell
.\scripts\pack.ps1
```

产物位于 `dist/zteclash-1.0.2-arm64.rpkg`、`dist/zteclash.pub` 与 `dist/SHA256SUMS.txt`。

## 首页分流选择

在首页选择分流预设会同时切换到规则模式。设备策略和自定义规则优先匹配，导入的 MATCH 规则可能覆盖预设。

| 分流预设 | 默认行为 |
| --- | --- |
| 绕过大陆 | 大陆域名直连，其余域名走代理。 |
| 仅代理列表 | 只代理内置列表中的域名，其余直连。可在「规则设置」中启用内置代理列表。 |
| 关闭绕过 | 关闭区域绕过，域名默认走代理，保留内网直连。 |
| 自定义 | 仅按自定义规则分流，未命中时直连。 |

直连和全局模式下不选中任何预设。切回规则模式可恢复上次选择。核心暂停时只保存选择，不自动启动。切换影响新的 DNS 查询和连接，现有长连接保持原路径。混合代理选用固定出口时独立于首页分流。可在「插件设置」的「内核测试」中检查规则命中。

## 暂停与恢复

「本次运行」从启用分流开始计时。暂停后停止计时，重新启用从零开始。刷新页面、切换预设和重新加载配置不会重置计时。后台管理进程在暂停期间仍然运行。

使用 Fake-IP 时，暂停期间仍返回真实地址。对恢复后应走代理的域名，插件将暂停期间发给客户端的地址记录 TTL 限制在 1 秒以内。恢复后继续使用已有的 Fake-IP 映射。客户端自有缓存、私人 DNS 和已有长连接可能延后实际切换。
