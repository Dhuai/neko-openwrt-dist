# Neko for OpenWrt

> 面向 OpenWrt 路由器的轻量级全屋分流管理面板与网络运维中心

[English](README.en.md) · [更新日志](CHANGELOG.md) · [安全策略](SECURITY.md) · [合规与第三方声明](THIRD_PARTY_NOTICES.md)

---

## 核心能力

- **轻量高效运行**：面向嵌入式路由器场景深度优化，低内存占用、快速响应，无需额外重型运行时依赖，适配官方 `sing-box`（推荐 `v1.14.8`）。
- **全屋流量可视化**：支持在保持路由器硬件加速开启的同时查看实时速率趋势、代理与直连分布及月度统计。
- **精细化服务分流与规则治理**：支持多级服务分流与自定义规则管理，内置规则健康整理能力与自动化规则更新体验。
- **一站式系统体检与自愈**：集成常用网络、内核、解析与连通状态诊断，提供便捷的问题定位与一键修复入口。
- **默认局域网安全防护**：默认隔离公网管理访问并内置基础登录保护、请求校验与凭证保护能力。
- **多端便捷管理**：原生集成 OpenWrt LuCI 菜单，配套提供 Windows 桌面轻量监控小组件。

> 界面截图将在视觉主题最终定版后补充。

---

## 快速安装（OpenWrt）

1. 前往公开发布页 **[Releases](https://github.com/Dhuai/neko-openwrt-dist/releases)** 下载匹配路由器架构的 `.ipk` 安装包、`SHA256SUMS` 与 `install-openwrt.sh`：
   - **已实机验证（推荐）**：`neko_<version>_aarch64_cortex-a53.ipk`（已在 **CMCC XR30 64G** 实机验证，同架构亦适用于 **JDC BE6500** 等主流 ARM64 路由器）
   - **实验性构建（仅交叉编译通过，暂未真机验证，欢迎社区反馈）**：
     - `neko_<version>_aarch64_generic.ipk`（通用 ARM64）
     - `neko_<version>_x86_64.ipk`（x86_64 软路由）
     - `neko_<version>_arm_cortex-a7_neon-vfpv4.ipk`（ARMv7；32 位 `mipsel` 暂未包含，待后续多平台阶段适配）
2. 校验完整性并安装：

- **OpenWrt 21.02–24.10（`opkg` 固件）**：

```sh
sha256sum -c SHA256SUMS --ignore-missing
opkg install --force-reinstall ./neko_*.ipk
/etc/init.d/neko enable
/etc/init.d/neko restart
```

- **OpenWrt 25.12+（`apk` 固件，无 `opkg`）或通用一键脚本**：

```sh
sha256sum -c SHA256SUMS --ignore-missing
sh ./install-openwrt.sh ./neko_*.ipk
```

3. 在局域网浏览器访问 `http://<路由器LAN_IP>:8765/` 或通过 OpenWrt LuCI 菜单「服务 → Neko」打开面板。

> **说明**：面板安装包默认保持轻量化，不含 `sing-box` 二进制文件；请确保设备 `/usr/share/neko/bin/sing-box` 或系统 `PATH` 中已放置官方 `sing-box`（推荐 `v1.14.8`）。

---

## Neko 自有清洗规则集与域名过滤源

所有预设服务分流规则集、地理数据及域名过滤名单均经 Neko 统一清洗、去重、防误杀保护与规范排序后，定期自动发布至 **[rules-latest](https://github.com/Dhuai/neko-openwrt-dist/releases/tag/rules-latest)** 与 `rules-data` 分支，按设备内存提供 `lite` / `standard` / `full` 分档与精简广告过滤名单。

---

## 版权与合规说明

本项目严格遵守开源与商业合规边界，不捆绑第三方商业字体文件；详细第三方许可声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
