# Third-Party Notices & Compliance

Neko adheres to strict open-source license and commercial-use compliance standards.

## 1. Fonts
- Neko does **not** bundle, embed, or redistribute any proprietary or third-party font files (`.ttf`, `.otf`, `.woff`, `.woff2`).
- All user interfaces exclusively rely on standard CSS system font keywords (`system-ui`, `-apple-system`, `sans-serif`, `ui-monospace`, `monospace`) rendered natively by the user's operating system.

## 2. Icons & UI Graphics
- **Neko Brand Mark**: Original artwork created for Neko.
- **Lucide Icons** (used for UI activity/navigation glyphs): Licensed under the ISC License (portions derived from Feather Icons, Copyright (c) 2013-2022 Cole Bemis, MIT License).
- **Online Icon Picker**: Restricted strictly to permissive, non-copyleft icon collections (`lucide`, `tabler`, `mdi`, `ph`, `ri`, `bi`, `ic`, `heroicons`, `feather`, `uil`, `carbon`, `flat-color-icons`, `devicon`, `noto` — ISC / MIT / Apache-2.0).
- Any third-party service names referenced in routing presets are used strictly for nominative identification of network destinations and remain the property of their respective trademark owners.

## 3. Core Engine Boundary (`sing-box`)
- Neko orchestrates the official `sing-box` binary as an **independent external process** and does **not** statically link `sing-box` code into Neko binaries nor bundle GPLv3 source code into closed packages.
- Users obtain and deploy the official `sing-box` binary independently under its own license (GNU GPL v3.0).

## 4. Curated Rule-Set Upstream Attributions
Neko's curated routing and DNS filtering rule sets are cleaned, deduplicated, canonicalized, and recompiled from permissive open-source community datasets:
- **v2fly/domain-list-community**: MIT License
- **StevenBlack/hosts**: MIT License

## 5. Runtime Libraries
- Go backend dependencies: `go.yaml.in/yaml/v3` (MIT/Apache-2.0), `golang.org/x/*` (BSD-3-Clause), `modernc.org/sqlite` (BSD-3-Clause).
- Windows Desktop Widget dependencies: `tauri` (MIT/Apache-2.0), `serde` / `serde_json` (MIT/Apache-2.0), `ureq` (MIT/Apache-2.0).
