# misslsf 最小权限清单、v1.3.1 负载实测与成本控制说明

> **版本**：`v1.3.1`（基线 `53c28b9`）  
> **诚实声明**：本文档严格区分**本地模拟器 / 故障注入实测值**与**生产账单待核验项**。工程目标不等于“保证免费”；云端、节点与手机三端在完成真实上线与 24h / 72h 结算窗口核验前，不宣称线上账单已下降。

---

## 1. 三类权限隔离清单（严禁请求 Owner / Editor / 项目级 Compute Admin）

### 1.1 统计与提醒（项目级只读角色 `misslsf.viewer`）
文件位置：`deploy/iam/role-viewer.yaml`
- `compute.instances.list` — 发现项目内 GCE 实例（默认全不选，由用户在手机勾选）
- `compute.instances.get` — 读取绑定实例状态、网络层、公网 IP 与 MIG 标记
- `compute.zones.list` — 列出可用区
- `compute.zoneOperations.get` — 轮询开停机操作状态
- `monitoring.timeSeries.list` — 读取 `gce_instance` 的 `sent_bytes_count` 与 `received_bytes_count`

> 控制服务账号 `misslsf-control-sa` 另需 `roles/datastore.user`（读写本工具 Firestore 状态集合）及对应 Secret 的 `roles/secretmanager.secretAccessor`。v1.3.1 不扩大任何 VM 级或项目级部署权限。

### 1.2 电源管理（**逐台实例级**角色 `misslsf.instancePower`）
文件位置：`deploy/iam/role-instance-power.yaml`
- `compute.instances.get`
- `compute.instances.start`
- `compute.instances.stop`

**绑定方式**：仅对用户明确选定的单个实例执行 `gcloud compute instances add-iam-policy-binding`，绝不授予项目范围。可随时使用 `./deploy/gcp-deploy.sh revoke-vm` 逐台撤销；删除并同名重建实例时旧权限不会自动继承，且控制服务会核对 64 位不可变数字 `instanceId`。

### 1.3 成员管理（Debian VPN 主机最小助手）
- 低权限系统用户：`misslsf-agent`（无登录 shell，不以 root 运行网络与 SQLite 逻辑）
- 受限特权助手：`/usr/local/bin/misslsf-wg-helper`，配置与备份目录写死在程序内（1.3.3 起），sudoers 按安装时选定的网卡逐条放行 4 个子命令：
  1. `dump` — 调用 `wg show <iface> dump` 并**立即剥离服务端私钥**后再输出 JSON
  2. `set-peer` — 严格校验 32 字节 Base64 公钥与单主机 `/32` IP，不经过 shell
  3. `remove-peer` — 移除单个对端并复核已从接口消失
  4. `sync-config` — 原样保留 `[Interface]`，原子替换 `[Peer]` 区块并保存 `0600` 权限与迁移前备份
- 节点仅出站 HTTPS（Ed25519 请求签名），**无需开放任何入站管理端口**，兼容未挂载 GCP 服务账号的 Debian 主机。

---

## 2. v1.3.1 空闲 / 活跃 / 故障三种负载实测（本地模拟器 + 故障注入）

> 以下统计分别报告**事务次数（`tx`）**、**仓储读取调用（`read calls`）**与**实际文档写入次数（`puts` / `grant writes`）**，未用单次批量 API 调用掩盖底层文档操作。测试环境：Go 1.27.5 + Firestore Emulator `1.19.8`（`TestUsage131/memory`、`TestUsage131/firestore`）与 `node-agent` 故障注入（`TestTwoHourQueueRecovery`、`TestSlowSingleWorker`、`TestOnly413Splits`）。

| 负载场景 | 测试条件 | 事务数 (`tx`) | 仓储读调用 (`read calls`) | 实际文档写 (`puts`) | 授权文档写 (`grant`) | 关键结论 |
|---|---|---:|---:|---:|---:|---|
| **空闲负载（Idle）** | 同一观察设备连续 2 次无增量上报（`idle x2`） | 2 | 4 | **1**（仅首次建档） | 0 | 空闲设备第 2 次上报 **0 次业务写入**，消除每分钟整份重写观察设备与无意义 `UpdatedAt` 刷新。 |
| **活跃负载（Active）** | 单设备单批 200 条有效增量写入新小时分片（`active 200`） | 1 | 8 | **5**（分片桶 + 索引/汇总 + 1 次授权更新） | **1** | 200 条有效增量合并在单事务内完成，授权文档**最多更新 1 次**（旧版逐条写最多 200 次）。 |
| **故障重放（Replay Fault）** | 相同 200 条批次连续重发 **100 次**（`replay x100`） | 100 | 100（批次摘要快速命中） | **0** | **0** | 重复批次新增字节为 **0**、重复业务写入为 **0**；跨实例并发重叠 50% 与中途分片失败重发后结果逐字节一致。 |
| **断网 2 小时故障（Agent 队列）** | 模拟断网 120 虚拟分钟 + HTTP 429 / 500 / 超时 / SQLite 删除失败 | — | — | — | — | 120 分钟仅触发 **11 次**退避重传（60s 指数退避至 15m + 抖动 + 尊重 `Retry-After`），恢复后 480 条唯一采样限速有序排空至 `pending=0`，控制同步与撤销不被阻塞。 |

### 2.1 双节点单机主 24 小时工程目标（非免费承诺）

| 指标 | v1.3.1 工程目标（双节点混合空闲/活跃） | 主要节流机制 | 线上状态 |
|---|---|---|---|
| **Firestore 日写入** | ≤ 15,000 次/日 | 304 路径心跳按节点 60s 合并（双节点上限 ~2,880 次/日）+ 空闲观察设备不重写 + 200 条批合并 1 次授权写 + 失败重放 0 写 | **待上线 24h / 72h 核验** |
| **Firestore 日读取** | ≤ 40,000 次/日 | `sampling.go` / `policy.go` 改为按明确起止时间范围查询相交小时桶并共享单次巡检读结果，不再全扫历史小时桶 | **待上线 24h / 72h 核验** |
| **Cloud Run 计算** | ≤ 3,000 vCPU 秒/日 | 保留每分钟巡检（不降频、不绕过超额停机），消除重试风暴与全表扫描 CPU 消耗 | **待上线 24h / 72h 核验** |
| **单文档容量安全** | 远低于 Firestore 1 MiB 上限 | 新集合按 `账户 + 节点 + UTC 小时 + 分片号` 切分（每片 ≤ 250 条且估算 ≤ 512 KiB），`records` 映射禁用无用索引 | **模拟器已验证，待线上观察** |

---

## 3. 匿名账单对比与 300 美元赠金保护边界

### 3.1 升级前匿名基线（2026-12 导出截至 2026-12-26，按展示值，单位：日元）

| 费用项目 | 升级前导出用量 | 升级前使用费（日元） | 升级后 24h / 72h 实测 |
|---|---:|---:|---|
| Firestore 写入（归在 App Engine 下） | 571,529 | 155 | **待部署后核费** |
| Firestore 读取 | 679,568 | 58 | **待部署后核费** |
| Cloud Run CPU / 内存 | 59,319.89 vCPU 秒 / 14,749.23 GiB 秒 | 233（另有同表节省项约 233） | **待部署后核费** |
| 两地计算、磁盘与网络（正费用行） | 44.72 外部 IP 小时等 | 74（另有免费层减项约 29） | **待部署后核费** |
| 合计（18,559 次 Cloud Run 请求） | — | 正费用行约 520（抵扣后应付 0） | **待部署后核费** |

> 注意：应付金额为 0 不代表赠金未消耗；核算时必须在 GCP Billing 报表按项目、日期、SKU、抵扣类型（免费层 vs 促销赠金 vs 应付金额）分开核对。

### 3.2 赠金保护核算口径
- 统一使用同一结算账户、同一币种、同一时点的实际余额。
- **每日可用额度** = `当前剩余赠金 × 0.8 ÷ 剩余天数`（预留 20% 缓冲；若尚余 300 美元、90 天，目标约 **\$2.67/天**，实际余额变化后重算）。
- 用连续 3 个完整结算日的赠金消耗均值估算可用天数；数据不足 3 日时显示「待核算」。
- 建议在 GCP Billing 设置 **50% / 75% / 90% / 100%** 预算告警与预测超支提醒；连续两天超标时优先排查重复写入与错误重试，**绝不为省钱擅自关停两地 VM 或删除历史数据**。

---

## 4. 三端发布清单、分步升级与回退演练

完整的三端校验值（SHA-256）、APK 签名指纹、兼容矩阵、只读预检 / 灰度升级命令与回退演练记录见：
- [V1.3.1_RELEASE_MANIFEST_AND_REPORT.md](V1.3.1_RELEASE_MANIFEST_AND_REPORT.md)
- 云端分步发布脚本：`deploy/upgrade.py`（默认 `preview` 只读预检，分阶段 `compat` → `hourly`，支持 `rollback`）
- 单机节点升级脚本：`node-agent/packaging/upgrade.py`（默认 `preview` 只读预检，分阶段 `backup` → `apply`，失败自动回滚旧二进制，保留 SQLite 队列）
