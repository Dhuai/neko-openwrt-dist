# Neko for OpenWrt

> Lightweight household traffic routing panel and network diagnostics center for OpenWrt routers.

[简体中文](README.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md)

---

## Highlights

- **Lightweight & Router-Friendly**: Designed for embedded OpenWrt routers with a small memory footprint, responsive web UI, and clean orchestration of an external official `sing-box` (`v1.14.8`) core.
- **Hardware-Offload Friendly Traffic Visibility**: View live throughput trends, traffic split, and monthly usage without disabling router hardware acceleration.
- **Multi-Level Service Routing & Rule Management**: Flexible category/service routing presets, custom rules, and built-in rule hygiene assistance.
- **One-Stop Health Check & Self-Heal**: Built-in network, core, DNS, and connectivity diagnostics with guided remediation.
- **LAN-First Security**: Blocks external management access by default with login protection and request validation.
- **LuCI & Desktop Integration**: Ships with OpenWrt LuCI menu integration and an optional Windows desktop status widget.

> UI screenshots will be added once the visual theme pack is finalized.

---

## Quick Install on OpenWrt

Download the `.ipk` matching your router CPU architecture (plus `SHA256SUMS` and `install-openwrt.sh`) from **[Releases](https://github.com/Dhuai/neko-openwrt-dist/releases)**:

- **Hardware-Verified (Recommended)**: `aarch64_cortex-a53` (verified on CMCC XR30 64G; also matches JDC BE6500 and other ARM64 Cortex-A53 routers)
- **Experimental Cross-Compiled Builds (not yet hardware-tested; community feedback welcome)**: `aarch64_generic`, `x86_64`, `arm_cortex-a7_neon-vfpv4` (32-bit `mipsel` is deferred to a later multi-platform phase)

Verify checksums and install:

- **OpenWrt 21.02–24.10 (`opkg`)**:

```sh
sha256sum -c SHA256SUMS --ignore-missing
opkg install --force-reinstall ./neko_*.ipk
/etc/init.d/neko enable
/etc/init.d/neko restart
```

- **OpenWrt 25.12+ (`apk` firmware without `opkg`) / Universal script**:

```sh
sha256sum -c SHA256SUMS --ignore-missing
sh ./install-openwrt.sh ./neko_*.ipk
```

Open `http://<ROUTER_LAN_IP>:8765/` or navigate to **Services → Neko** in LuCI.

---

## Curated Rule Sets & DNS Filter Lists

Cleaned, deduplicated, and canonically sorted `.srs` rule sets (`lite` / `standard` / `full`) and DNS filtering lists are updated automatically on **[rules-latest](https://github.com/Dhuai/neko-openwrt-dist/releases/tag/rules-latest)**.

---

## Compliance & Notices

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for font, icon, and open-source license compliance details.
