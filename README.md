# misslsf — 个人自建 VPN 服务器流量额度与成员管理系统 (V1.0)

`misslsf` 是一套**完全去中心化、用户独立自托管**的云服务器流量监控、额度自动停机保护与 WireGuard 成员管理方案。通用 Android APK、部署脚本与仓库中**绝不包含任何开发者真实项目、账单编号、账号、服务器 IP 或密钥**；任何个人用户下载同一份 APK，在自己登录的 Google Cloud Shell 中部署控制服务后即可独立使用。

## 仓库结构

| 目录 | 说明 |
|---|---|
| `pkg/` | Go 共享核心域：`units`（精确 `int64` 字节算术）、`period`（IANA 时区自然月与跨月守恒分摊）、`wireguard`（X25519、短指纹、`/32` IP 池分配、`.conf`/Mihomo 模板）、`api/v1` |
| `control-plane/` | 部署在用户自己 **Google Cloud Run** 的控制服务（Go + Firestore + 1 个每分钟 Cloud Scheduler OIDC 任务 + Gmail SMTP 通知 + GCE/Monitoring 适配） |
| `node-agent/` | 部署在既有 Debian VPN 主机的最小管理程序（低权限守护进程 `misslsf-agent` + 受限助手 `misslsf-wg-helper`，剥离服务端私钥、15s 本地 SQLite 采样、10s ETag 拉取、开机访客 fail-closed 机主保活） |
| `android/` | 通用 Android 客户端（Kotlin + Jetpack Compose Material 3，minSdk 26，支持多账户完全隔离、本地演示模式、Gmail 邮件告警配置、访客本地密钥生成与二维码组装） |
| `tools/offline-keygen/` | Windows/macOS/Linux 电脑端零依赖离线密钥生成与 WireGuard/Mihomo 配置组装工具 |
| `deploy/` | 可审查 Google Cloud Shell 部署、更新、签发配对码、逐台 VM 授权/撤权、健康检查与安全卸载脚本 |
| `docs/` | 权限清单与月度费用估算表、中文图解使用手册与安全真机验收流程 |

## 快速开发与验证

- **共享核心库单测**：`cd pkg && go test -v ./...`
- **控制服务全量 A01–A22 自动化验收**：`cd control-plane && go test -v ./...`
- **节点管理程序单测**：`cd node-agent && go test -v ./...`
- **Android 单元测试与 APK 构建**：`cd android && gradle testDebugUnitTest assembleDebug assembleRelease`

详细使用指南请参阅 [docs/USER_GUIDE_ZH.md](docs/USER_GUIDE_ZH.md)，权限与 GCP 免费层成本估算请参阅 [docs/PERMISSIONS_AND_COSTS.md](docs/PERMISSIONS_AND_COSTS.md)。
