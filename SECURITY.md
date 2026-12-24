# 安全策略 (Security Policy)

## 内置安全防线

Neko 默认遵循「局域网最小暴露 + 凭据静态加密 + 变更防伪造」原则：

1. **WAN 侧管理面硬拦截**：本地面板模式默认拒绝非 RFC1918 / 非回环来源的管理请求（返回 `403 WAN_ACCESS_DENIED`），防止误映射端口导致路由器面板暴露至公网。
2. **防暴力破解锁定**：同一来源 IP 在 15 分钟内连续 5 次密码错误自动触发锁定（返回 `429 Too Many Requests` 与 `Retry-After`）。
3. **写操作 CSRF 防护**：所有变更类请求强制校验 `Origin` 同源性与 `Sec-Fetch-Site: cross-site`，全站注入 `Content-Security-Policy`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。
4. **敏感凭证加密落盘**：规则云同步 GitHub Token 等敏感配置使用本机随机密钥派生的 `AES-256-GCM`（`enc:v1:`）加密保存，不以明文存储于磁盘。
5. **可复现发布构建**：官方 `.ipk` 二进制使用 `-trimpath -buildvcs=false -ldflags="-s -w"` 编译，并随 Release 提供 `SHA256SUMS` 完整性校验清单（支持可选 Ed25519 签名验证）。

---

## 报告安全漏洞

如果您发现 Neko 存在安全隐患（例如鉴权绕过、命令注入、路径遍历、规则投毒或泄露问题）：

- **请勿**在公开 Issue 中直接披露未修复的漏洞利用细节。
- 请通过 GitHub 仓库的 **Security → Advisories → Report a vulnerability** 私密通道提交报告。
- 请尽可能附上：受影响版本、OpenWrt 架构/环境、复现步骤与预期影响范围。

我们将在确认漏洞后尽快发布修复版本并在 `CHANGELOG.md` 中致谢。
