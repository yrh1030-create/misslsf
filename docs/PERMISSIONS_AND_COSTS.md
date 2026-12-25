# misslsf V1.0 最小权限清单与 GCP 月度费用估算

## 1. 三类权限隔离清单（严禁请求 Owner / Editor / 项目级 Compute Admin）

### 1.1 统计与提醒（项目级只读角色 `misslsf.viewer`）
文件位置：`deploy/iam/role-viewer.yaml`
- `compute.instances.list` — 发现项目内 GCE 实例（默认全不选，由用户在手机勾选）
- `compute.instances.get` — 读取绑定实例状态、网络层、公网 IP 与 MIG 标记
- `compute.zones.list` — 列出可用区
- `compute.zoneOperations.get` — 轮询开停机操作状态
- `monitoring.timeSeries.list` — 读取 `gce_instance` 的 `sent_bytes_count` 与 `received_bytes_count`

> 控制服务账号 `misslsf-control-sa` 另需 `roles/datastore.user`（读写本工具 Firestore 状态集合）及对应 Secret 的 `roles/secretmanager.secretAccessor`。

### 1.2 电源管理（**逐台实例级**角色 `misslsf.instancePower`）
文件位置：`deploy/iam/role-instance-power.yaml`
- `compute.instances.get`
- `compute.instances.start`
- `compute.instances.stop`

**绑定方式**：仅对用户明确选定的单个实例执行 `gcloud compute instances add-iam-policy-binding`，绝不授予项目范围。可随时使用 `./deploy/gcp-deploy.sh revoke-vm` 逐台撤销；删除并同名重建实例时旧权限不会自动继承，且控制服务会核对 64 位不可变数字 `instanceId`。

### 1.3 成员管理（Debian VPN 主机最小助手）
- 低权限系统用户：`misslsf-agent`（无登录 shell，不以 root 运行网络与 SQLite 逻辑）
- 受限特权助手：`/usr/local/bin/misslsf-wg-helper`，sudoers 仅放行该二进制，仅允许 4 个子命令：
  1. `dump` — 调用 `wg show <iface> dump` 并**立即剥离服务端私钥**后再输出 JSON
  2. `set-peer` — 严格校验 32 字节 Base64 公钥与单主机 `/32` IP，不经过 shell
  3. `remove-peer` — 移除单个对端并复核已从接口消失
  4. `sync-config` — 原样保留 `[Interface]`，原子替换 `[Peer]` 区块并保存 `0600` 权限与迁移前备份
- 节点仅出站 HTTPS（Ed25519 请求签名），**无需开放任何入站管理端口**，兼容未挂载 GCP 服务账号的 Debian 主机。

---

## 2. GCP 月度成本估算（2 台 VPN 节点 · 30 天常规运行）

| 云资源 | 30 天预估用量 | GCP 免费层额度 | 预估月费 | 备注与可能额外收费条件 |
|---|---|---|---|---|
| **Cloud Scheduler** | 1 个任务（每分钟 1 次，共 43,200 次/月） | 每个结算账户 3 个任务免费 | **\$0** | 本工具严格只创建 1 个调度任务 |
| **Cloud Monitoring API** | ~43,200 次 `timeSeries.list` 读取 | 每月前 100 万次读取免费 | **\$0** | 按项目批量查询 + 15 分钟滑动窗口 |
| **Cloud Run** | ~4.3 万次巡检 + ~52 万次节点轻量 ETag 轮询（Go 256MiB / ~15ms） | 200 万请求 + 18 万 vCPU-秒 + 36 万 GiB-秒/月 | **\$0** | 切勿改成长连接 SSE/WS（常驻会超出 vCPU-秒免费层） |
| **Firestore Native** | 日写 ~5,000–7,000 次（分钟数据按小时文档合并分桶），日读 ~1.5 万次 | 20,000 写/天、50,000 读/天、1 GiB 存储（需选支持免费层区域如 `nam5` / `us-west1` / `us-central1`） | **\$0** | 若选非免费层区域或绑定 > 6 台高频节点，超出部分按官方阶梯计费 |
| **Artifact Registry** | ~20 MB（Go Distroless 镜像） | 0.5 GB/月免费 | **\$0** | 更新多次后可清理旧镜像层避免超过 0.5 GB |
| **Secret Manager** | 1–2 个活跃密钥版本（JWT 密钥 + 可选 Gmail 应用专用密码） | 6 个活跃密钥版本 + 1 万次访问/月免费 | **\$0** | 超出 6 个活跃版本按 \$0.06/版本/月 |
| **Cloud Build / Logging** | 首次部署构建 ~2 分钟；常规错误日志 | 120 构建分钟/天；50 GiB 日志/月免费 | **\$0** | — |
| **被管 VPN 服务器本身** | 磁盘、静态保留 IP（停机后仍可能计费） | 以 GCP 实际账单为准 | 依实例规格 | 停机仅停止计算 vCPU/RAM 与后续外网流量，不删除磁盘与保留 IP |
