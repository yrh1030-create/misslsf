# misslsf — 个人自建 VPN 服务器流量额度与成员管理系统 (V1.3.4)

> 作者：**misslsf** · 版本：**1.3.4** · 本版由 **Gemini** 施工，**GPT** 与 **Claude** 审查，Claude 精简定稿，详见 [1.3.4 精简版说明](docs/V1.3.4_LITE.md)

## V1.3 浏览器领取

机主在 Android 上选好成员和节点，分享固定的 `/join` 网址与一次性码。目标设备用系统浏览器输入一次，等待节点回读后保存 YAML。新版控制服务先升级，管理端再覆盖安装。原 `/invite`、离线工具和旧设备保留。

- [升级、回退与两端使用图解](docs/V1.3_UPGRADE.md)
- [施工日志、验证范围与 D01–D20 结果](docs/V1.3_CHANGELOG.md)

### 历史版本 · 从 1.1.0 更新到 1.1.1

先在原项目的 Cloud Shell 中进入新版源码目录，核对项目和区域，运行 `bash deploy/gcp-deploy.sh update`，成功后用 `bash deploy/gcp-deploy.sh doctor` 检查。再覆盖安装同签名的 Android 1.1.1。仅安装 APK 无法启用云端清理和删除。

- 在「成员」中展开访客卡片，点「删除成员」并确认。该操作移除列表记录、作废邀请与绑定码、取消待审批申请并撤销设备授权，保留用量和审计历史。机主受保护。只读节点须先切换到托管模式，离线节点恢复同步后才会断开旧连接。
- 新建访客 10 分钟内未提交注册申请，云端每分钟巡检和读取成员列表时会自动清理。已提交的申请保留至审批期限，已注册设备不受影响。更新后也会清理旧的过期空记录。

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
