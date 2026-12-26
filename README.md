<p align="center">
  <img src="assets/icon.svg" width="76" height="76" alt="ZTEClash" />
</p>

<h1 align="center">ZTEClash</h1>

<p align="center"><strong>为 ZTEPlus 路由器设计的轻量级 Rust 分流插件</strong></p>

<p align="center">
  <a href="https://github.com/longwudf/zteplus-plugin-zteclash/releases/latest">下载插件</a> ·
  <a href="docs/guide.md">安装与使用</a> ·
  <a href="https://github.com/longwudf/zteplus-plugin-zteclash/raw/refs/heads/main/docs/media/demo.mp4">演示视频（MP4）</a>
</p>

ZTEClash 把代理设置接入中兴路由器的 ZTEPlus 管理后台。你可以让客厅电视和家庭存储保持直连，同时让书房电脑按域名规则选择出口。

![ZTEClash 运行状态，展示当前出口、订阅用量和流量曲线](docs/media/overview.png)

<details>
<summary><strong>▶ 展开观看 19 秒演示</strong> · 切换代理节点，为客厅电视设置直连</summary>

![切换代理节点，为客厅电视设置直连](docs/media/preview.gif)

[下载带中文字幕的 MP4](https://github.com/longwudf/zteplus-plugin-zteclash/raw/refs/heads/main/docs/media/demo.mp4)

</details>

## 分流与节点管理

- **按设备分流**　从在线设备列表选择手机、电脑或电视，按 MAC 或 IP 指定直连、代理或拦截。
- **管理节点**　导入 Clash 配置或订阅，按地区和协议查找节点，手动切换或让策略组自动选择。
- **查看运行状态**　在 ZTEPlus 中查看流量曲线、当前出口和 DNS 统计，也可以从设备列表进入分流设置。

| 策略组与节点 | 设备分流 |
| :---: | :---: |
| [![ZTEClash 策略组与节点](docs/media/groups.png)](docs/media/groups.png) | [![电视与家庭存储的直连规则](docs/media/devices.png)](docs/media/devices.png) |

<sub>截图和视频使用示例数据，节点延迟与流量仅用于展示界面。</sub>

适用于运行 [ZTEPlus](https://github.com/MiohalationM/zteplus) 2.2.0 及以上版本的兼容 ARM64 路由器。透明转发范围为指定 IPv4 网段的 TCP 流量。

[使用指南](docs/guide.md) · [OpenWrt 版 RustClash](https://github.com/longwudf/rustclash) · [MIT 许可证](LICENSE)
