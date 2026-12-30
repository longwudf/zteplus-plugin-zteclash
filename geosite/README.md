# 内置域名与 IP 规则快照（GeoSite / GeoIP MRS）

本目录只保留国内 IP 快照 geoip-cn.mrs 和历史校验清单 [lock.json](lock.json)。其余 13 个域名集由固定版本的 rillroute-core 内嵌，以该版本的清单为准。

## 上游来源与致谢

- 规则数据来自 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat/tree/8b7549438a0fcd7d7c925b1d7fc0351402774eb6)（快照时间 `2026-12-24 10:59:54 UTC`），其原始路径、条目数与 SHA-256 校验值记录在 [lock.json](lock.json) 中。
- 上游域名数据汇总自 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)、[dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 等开源社区项目，具体许可请遵循对应上游仓库声明。

## 文件映射

| 快照文件 | 上游路径 | 用途 |
| --- | --- | --- |
| `cn.mrs` | `geo/geosite/cn.mrs` | 国内直连 |
| `private.mrs` | `geo/geosite/private.mrs` | 本地与保留域名 |
| `proxy.mrs` | `geo-lite/geosite/proxy.mrs` | 精简代理列表 |
| `ai.mrs` | `geo/geosite/category-ai-!cn.mrs` | AI 服务 |
| `copilot.mrs` | `geo/geosite/github-copilot.mrs` | GitHub Copilot |
| `gemini.mrs` | `geo/geosite/google-gemini.mrs` | Google Gemini |
| `google.mrs` | `geo/geosite/google.mrs` | Google 服务 |
| `media.mrs` | `geo/geosite/category-entertainment.mrs` | 影音娱乐 |
| `youtube.mrs` | `geo/geosite/youtube.mrs` | YouTube |
| `games.mrs` | `geo/geosite/category-games-!cn.mrs` | 游戏平台 |
| `dev.mrs` | `geo/geosite/category-dev.mrs` | 开发工具 |
| `social.mrs` | `geo/geosite/category-social-media-!cn.mrs` | 社交媒体 |
| `chat.mrs` | `geo/geosite/category-communication.mrs` | 即时通讯 |
| `geoip-cn.mrs` | `geo/geoip/cn.mrs` | 国内 IPv4/IPv6 段直连（`GEOIP,CN`） |

## 加载说明

国内 IP 表在启动时加载一次，由宿主注入规则引擎。域名集合由核心按需加载。
