# misslsf V1.0 中文图解使用与真机验收手册

## 一、整体接入流程图

```mermaid
flowchart TD
    A["1. 手机安装通用 APK (可先试用本地演示模式)"] --> B["2. 在自己的 Google Cloud Shell 运行 deploy/gcp-deploy.sh deploy"]
    B --> C["3. 运行 gcp-deploy.sh pair 获取 5 分钟一次性二维码"]
    C --> D["4. 手机扫码核对服务域名与项目 ID 完成绑定"]
    D --> E["5. 勾选需要监控的节点 (默认全不选) 并回填本月可用历史"]
    E --> F["6. 在设置页配置自己的 Gmail 应用专用密码并发送测试邮件"]
    F --> G["7. 建立单机/共享池额度策略 (先用仅提醒，验证后再按需 grant-vm 开启自动停机)"]
    G --> H["8. 可选：在 VPN 主机安装 misslsf-agent，认领既有设备后开启成员白/黑名单"]
```

---

## 二、Gmail 谷歌邮箱告警配置步骤（零作者服务器）

1. 打开 Google 账号安全页：确认已开启 **两步验证（2-Step Verification）**。
2. 访问 Google **应用专用密码（App Passwords）**：`https://myaccount.google.com/apppasswords`。
3. 新建应用名称（例如 `misslsf`），复制生成的 **16 位应用专用密码**（不含空格）。
4. 在 misslsf Android App 底部进入 **「记录与设置」→「Gmail 谷歌邮箱通知配置」**：
   - 开启「邮箱告警」，保持 **Gmail 快捷预设（`smtp.gmail.com:587`）**
   - 填入您的 Gmail 邮箱地址和 16 位应用专用密码
   - 点击 **「保存并发送测试邮件」**，若收件箱收到 `[misslsf] 通知通道测试成功` 即配置完成。
   - **隐私保护**：所有告警邮件默认隐藏服务器公网 IP，且您的应用专用密码仅保存在您自己的 Cloud Run / Firestore 中，绝不经过开发者服务器。

---

## 三、部署、逐台授权与安全卸载（Cloud Shell 命令）

```bash
# 1. 首次部署（先展示项目、资源、权限与费用说明，确认 y 后才创建）
export MISSLSF_PROJECT_ID="你的GCP项目ID"
./deploy/gcp-deploy.sh deploy

# 2. 签发一次性 5 分钟手机配对码 / 二维码
./deploy/gcp-deploy.sh pair

# 3. 仅对特定一台 VPN 服务器授予启停权限（可随时撤销）
./deploy/gcp-deploy.sh grant-vm --zone asia-northeast1-a --instance your-tokyo-vm
./deploy/gcp-deploy.sh revoke-vm --zone asia-northeast1-a --instance your-tokyo-vm

# 4. 健康检查 / 更新升级 / 安全卸载（卸载绝不触碰业务 VM、磁盘、静态 IP 和防火墙）
./deploy/gcp-deploy.sh doctor
./deploy/gcp-deploy.sh update
./deploy/gcp-deploy.sh uninstall
```

---

## 四、成员管理与防泄密操作指南

1. **先认领，再托管（不清空既有配置）**：在 App「成员」页生成一次性安装命令，于 Debian 主机执行 `agent-install.sh`。首次接入默认为 **只读认领模式 (`observe_only`)**，扫描既有 WireGuard 对端并在 App 中手动标记「本人手机」「本人电脑」后，再点击「启用严格白名单」。
2. **一人一档、一设备一密钥**：
   - 机主点「邀请成员」，设置允许节点、设备上限和个人额度（例如 20 GB，超额仅暂停该成员，**绝不停止整台服务器**）。
   - 手机成员用 APK 的「访客模式」、电脑成员用 `misslsf-keygen` 在本机生成 X25519 密钥对（私钥绝不上传），上传公钥后由机主核对 `XXXX-XXXX` 短指纹批准，本地组装 WireGuard `.conf` 或 Mihomo YAML。
3. **遇到旧配置被转发泄露怎么办**：
   - WireGuard 以公钥区分对端，共享同一份配置的两个人无法只踢其中一个。
   - 请先为「本人」新建一对新密钥并验证连通，再通过 **「挂失此本人设备」** 吊销已泄露的旧公钥，并为同学签发独立邀请。

---

## 五、安全真机验收规范（严禁耗 200 GB 或停业务机）

- **自动化验收**：所有 **A01–A22** 场景已在 `control-plane/internal/httpapi/acceptance_test.go` 使用高保真模拟适配器跑通。
- **真实 GCP 冒烟验收**：
  1. 仅使用一台**专用测试 `e2-micro` 实例**（严禁对正在承载日常 VPN 的生产主机做停机测试）。
  2. 为测试策略设置**极小测试阈值**（例如 `0.005 GB = 5 MB`，提前量 `0.001 GB`），产生数 MB 正常出站流量即可在 1–5 分钟内观察到 Cloud Monitoring 延迟、Gmail 邮件到达及自动停机闭环。
  3. 验收完毕后删除该测试策略并销毁专用测试实例。
