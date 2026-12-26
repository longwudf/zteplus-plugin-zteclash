# 岚路内置域名规则

规则来自 [MetaCubeX/meta-rules-dat 的固定版本](https://github.com/MetaCubeX/meta-rules-dat/tree/8b7549438a0fcd7d7c925b1d7fc0351402774eb6)，提交时间为 2026-12-24 10:59:54 UTC。[lock.json](lock.json) 记录提交、源路径和每份原始 MRS 文件的 SHA-256。文件仅更改本地名称。上游仓库的 GPL v3 许可文本见 [LICENSE](../LICENSE)。各数据源的作者和许可请同时参阅上游项目。

按照 [MetaCubeX 的来源说明](https://github.com/MetaCubeX/meta-rules-dat#readme)，完整 GeoSite 以 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 为基础，国内库还合入 [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 数据并应用上游排除项。精简版 proxy 来源包括 [GFWList](https://github.com/gfwlist/gfwlist)、Google、GitHub 和 Netflix 的域名，排除了上游标记的部分国内条目。

## 文件映射

| 本地文件 | 上游路径 | 用途 |
| --- | --- | --- |
| cn.mrs | geo/geosite/cn.mrs | 国内直连 |
| private.mrs | geo/geosite/private.mrs | 本地网络保护 |
| proxy.mrs | geo-lite/geosite/proxy.mrs | 社区代理列表 |
| ai.mrs | geo/geosite/category-ai-!cn.mrs | AI 服务 |
| google.mrs | geo/geosite/google.mrs | Google |
| media.mrs | geo/geosite/category-entertainment.mrs | 影音娱乐 |
| games.mrs | geo/geosite/category-games-!cn.mrs | 游戏平台 |
| dev.mrs | geo/geosite/category-dev.mrs | 开发工具 |
| social.mrs | geo/geosite/category-social-media-!cn.mrs | 社交消息 |
| chat.mrs | geo/geosite/category-communication.mrs | 社交消息 |
| youtube.mrs | geo/geosite/youtube.mrs | 影音娱乐 |
| copilot.mrs | geo/geosite/github-copilot.mrs | AI 服务 |
| gemini.mrs | geo/geosite/google-gemini.mrs | AI 服务 |

## 选择依据

- 参考 [OpenClash 的 oc-cn-domain 配置](https://github.com/vernesong/OpenClash/blob/e553e82e01c697aefbe1555261a503f425e00ccd/luci-app-openclash/root/usr/share/openclash/yml_change.sh#L773)，选取完整的 cn.mrs。参考 [ShellCrash 分组示例](https://github.com/juewuy/ShellCrash/blob/34b768b5a5df6b6ed7fe8793ed0e545a499f5a5d/rules/clash_providers/DustinWin_RS_Full.yaml) 按服务拆分规则的做法，仅保留六组策略所需的十份分类文件。代理列表取 geo-lite。具体优先级见[主说明](../README.md#策略与优先级)。
- 采用 [Mihomo v1.19.35 的 DomainSet](https://github.com/MetaCubeX/mihomo/tree/v1.19.35/component/trie) 直接查询二进制索引。13 份文件共 618,881 字节。刷新时将 MRS 头部计数、文件大小、解码大小写入 lock.json，面板只读取元数据，各集合可能重叠，不能相加作为独立域名总数。
- DNS 决策发生在分配合成 IPv4 地址之前，插件按域名匹配。合成地址不代表目标所在地。未接入 GeoIP，也不会为地理判断预先请求目标真实 IP。
- 旧配置继续使用原来的指定域名模式。国内直连模式额外保留旧表中本次未覆盖的 11 个后缀。更新快照后应复查 geosite.go 的 compatibilityDirect 和 review_test.go 中的历史样本。

## 按需加载

| 场景 | 首次解码范围 |
| --- | --- |
| 旧版、查看状态、暂停时载入配置 | 无 |
| 全域名代理 | private |
| 国内域名直连 | private、cn |
| 社区代理列表 | private、cn，启用内置列表时另加载 proxy |
| 开启游戏平台域名直连 | 额外加载 games |
| 指定独立应用节点 | 额外加载该应用对应文件，影音还会加载 games 用于排除 |

上表按冷启动统计。预览使用与正式分流相同的规则。每个文件的索引由 sync.OnceValues 共享，切换模式不会立即回收之前用过的索引。社区代理列表复用旧版后缀作为最后补充，不额外解码 AI、开发等分类。域名库匹配与游戏直连优先级见主说明。

## 维护与复现

路由器离线使用随包发布的快照。订阅更新只更新节点。规则更新由维护者在构建机上执行，普通构建只进行本地校验。维护者执行 --refresh 时使用 Python 3.14 或更高版本的 compression.zstd。离线校验和常规构建仍支持 Python 3.10 及以上。保留旧快照及清单可复现原版本。

```sh
# 离线检查当前快照
python -I sync_rules.py
# 在构建机上重取固定版本
python -I sync_rules.py --refresh 8b7549438a0fcd7d7c925b1d7fc0351402774eb6
# 或跟踪 meta 分支，解析并锁定新的提交
python -I sync_rules.py --refresh
go test -mod=readonly -tags integration ./...
go test -mod=readonly -cpu 1 -run TestSnapshotInspect -bench BenchmarkCommunityMatch -benchmem
```

刷新会比对 GitHub 树中的文件大小和 blob ID，再生成 SHA-256 和计数清单。构建时 Python 检查路径、大小、摘要和数值范围，Go 测试逐一解码并比对实际长度、计数及格式。审查上游变更、来源、许可、规则分类、回归样本和构建体积后，一起提交清单和 13 份文件。当前压缩快照总上限 1 MiB，单文件解码输出上限 1.5 MiB，解码窗口上限 8 MiB。超限时应先复测目标设备资源。运行时只解析编译时嵌入的文件，面板不接受外部二进制规则。
