package dev.misslsf.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.misslsf.app.core.ByteUnits
import dev.misslsf.app.ui.AppUiState
import dev.misslsf.app.ui.design.*

@Composable
fun NodeDetailScreen(
    state: AppUiState,
    onBack: () -> Unit,
    onChangeGranularity: (String) -> Unit,
    onRefresh: () -> Unit,
    onUpdateAlias: (String) -> Unit,
    onPowerAction: (String) -> Unit,
    onAckIpChange: () -> Unit,
    onRetryAction: (String) -> Unit
) {
    val c = IOS.colors
    val detail = state.nodeDetail
    val node = detail?.node
    val clipboard = LocalClipboardManager.current
    var pendingPowerAction by remember { mutableStateOf<String?>(null) }
    var showAliasDialog by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        IOSLargeHeader(
            title = node?.alias?.ifBlank { node.name } ?: "节点详情",
            subtitle = node?.let { "${it.name} · ${it.zone} · ${it.state}" },
            leading = {
                Row(
                    modifier = Modifier
                        .clip(CircleShape)
                        .clickable(onClick = onBack)
                        .padding(vertical = 4.dp, horizontal = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回", tint = c.blue, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.width(2.dp))
                    Text("总览", style = IOSType.body, color = c.blue)
                }
            },
            trailing = {
                if (node != null) {
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(CircleShape)
                            .background(c.card)
                            .clickable { showAliasDialog = true },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(Icons.Rounded.Edit, contentDescription = "修改别名", tint = c.indigo, modifier = Modifier.size(18.dp))
                    }
                }
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(c.card)
                        .clickable(enabled = !state.nodeDetailLoading, onClick = onRefresh),
                    contentAlignment = Alignment.Center
                ) {
                    if (state.nodeDetailLoading) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = c.blue)
                    } else {
                        Icon(Icons.Rounded.Refresh, contentDescription = "刷新", tint = c.blue, modifier = Modifier.size(18.dp))
                    }
                }
            }
        )

        // Explicit loading vs error + retry state (NEVER spin forever on query failure!)
        if (node == null) {
            if (state.nodeDetailLoading) {
                IOSCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp, color = c.blue)
                        Text("正在加载节点详情...", style = IOSType.subheadline, color = c.secondaryLabel)
                    }
                }
            } else {
                IOSCard {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            IOSIconBadge(icon = Icons.Rounded.ErrorOutline, tintColor = c.red, size = 32.dp)
                            Text("节点详情加载失败", style = IOSType.headline, color = c.label)
                        }
                        Text(
                            state.nodeDetailError ?: "暂时无法获取节点详情，请检查网络或云端服务状态后重试。",
                            style = IOSType.footnote,
                            color = c.secondaryLabel
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            IOSPrimaryButton(text = "重新加载", icon = Icons.Rounded.Refresh, onClick = onRefresh, modifier = Modifier.weight(1f))
                            IOSTintedButton(text = "返回总览", onClick = onBack, modifier = Modifier.weight(1f))
                        }
                    }
                }
            }
            return
        }

        // IP Change Alert Card
        if (node.ipChanged) {
            IOSCard(containerColor = c.orange.copy(alpha = 0.14f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.SwapHoriz, contentDescription = null, tint = c.orange)
                    Text("公网 IP 已变化，请手动更新客户端端点", style = IOSType.headline, color = c.orange)
                }
                Spacer(Modifier.height(8.dp))
                Text("旧地址：${node.previousPublicIp.ifBlank { "未知" }}", fontFamily = FontFamily.Monospace, style = IOSType.subheadline, color = c.secondaryLabel)
                Text("新地址：${node.publicIp}", fontFamily = FontFamily.Monospace, style = IOSType.headline, color = c.label)
                Spacer(Modifier.height(6.dp))
                Text("本应用不会自动修改您的 Clash Meta / Clash Verge / WireGuard 订阅或本地配置，请手动更新端点地址。", style = IOSType.caption, color = c.secondaryLabel)
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IOSPrimaryButton(text = "复制新 IP", color = c.orange, onClick = { clipboard.setText(AnnotatedString(node.publicIp)) }, modifier = Modifier.weight(1f))
                    IOSTintedButton(text = "我已更新", tint = c.orange, onClick = onAckIpChange, modifier = Modifier.weight(1f))
                }
            }
        }

        // Separate Rate (Mbps) vs Cumulative (GB/GiB/TB) Metric Tiles
        val periodEgBytes = ByteUnits.parseWireBytes(node.periodEgressBytes)
        val periodIgBytes = ByteUnits.parseWireBytes(node.periodIngressBytes)
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(color = c.card, shape = RoundedCornerShape(16.dp), modifier = Modifier.weight(1f)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        IOSIconBadge(icon = Icons.Rounded.Speed, tintColor = c.teal, size = 24.dp)
                        Text(if (node.healthStatus == "delayed") "上次记录速率" else "区间速率 (Mbps)", style = IOSType.caption, color = c.secondaryLabel)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text("${String.format("%.2f", node.currentEgressMbps)} Mbps", style = IOSType.title3, color = c.label)
                    Text("入站 ${String.format("%.2f", node.currentIngressMbps)} Mbps", style = IOSType.caption, color = c.secondaryLabel)
                }
            }
            Surface(color = c.card, shape = RoundedCornerShape(16.dp), modifier = Modifier.weight(1f)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        IOSIconBadge(icon = Icons.Rounded.DataUsage, tintColor = c.blue, size = 24.dp)
                        Text("本月累计 (${state.displayUnit.label})", style = IOSType.caption, color = c.secondaryLabel)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(ByteUnits.formatDisplayHonest(periodEgBytes, state.displayUnit), style = IOSType.title3, color = c.label)
                    Text("入站 ${ByteUnits.formatDisplayHonest(periodIgBytes, state.displayUnit)}", style = IOSType.caption, color = c.secondaryLabel)
                }
            }
        }

        // Trend Card with isolated error & retry state
        IOSCard {
            IOSSegmentedControl(
                options = listOf("hour" to "按小时", "day" to "按天", "month" to "按月"),
                selected = state.trendGranularity,
                onSelect = onChangeGranularity
            )
            Spacer(Modifier.height(14.dp))
            val pts = state.nodeTrends?.points.orEmpty()
            when {
                state.nodeDetailLoading && pts.isEmpty() -> {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = c.blue)
                        Text("正在查询趋势数据...", style = IOSType.footnote, color = c.secondaryLabel)
                    }
                }
                state.nodeTrendsError != null -> {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("趋势数据查询失败", style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold), color = c.red)
                        Text(state.nodeTrendsError, style = IOSType.footnote, color = c.secondaryLabel)
                        IOSTintedButton(text = "重试查询趋势", icon = Icons.Rounded.Refresh, tint = c.blue, onClick = onRefresh)
                    }
                }
                pts.isEmpty() -> {
                    Text("暂无趋势采样数据", style = IOSType.footnote, color = c.secondaryLabel)
                }
                else -> {
                    IOSBarChart(points = pts.takeLast(24), unit = state.displayUnit)
                }
            }
        }

        // Power Actions
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            IOSPrimaryButton(
                text = "启动服务器",
                icon = Icons.Rounded.PlayArrow,
                color = c.green,
                enabled = !node.isManagedInstanceGroup && !node.rebuiltMismatch && node.activeLocks.isEmpty() && !state.isLoading,
                onClick = { pendingPowerAction = "start" },
                modifier = Modifier.weight(1f)
            )
            IOSPrimaryButton(
                text = "停止服务器",
                icon = Icons.Rounded.Stop,
                color = c.red,
                enabled = !node.isManagedInstanceGroup && !node.rebuiltMismatch && !state.isLoading,
                onClick = { pendingPowerAction = "stop" },
                modifier = Modifier.weight(1f)
            )
        }

        if (node.activeLocks.isNotEmpty()) {
            IOSCalloutBanner(
                text = "当前有 ${node.activeLocks.size} 个有效额度锁，普通启动已拦截。请先在策略页「临时扩额」或「本周期暂停策略」。",
                accent = c.red,
                icon = Icons.Rounded.Lock
            )
        }
        if (node.isManagedInstanceGroup) {
            IOSCalloutBanner(text = "托管实例组 (MIG) 实例默认只读，禁止远程电源控制。", accent = c.orange, icon = Icons.Rounded.Warning)
        }
        if (node.rebuiltMismatch) {
            IOSCalloutBanner(text = "同名实例数字 ID 已变更（已重建），控制已暂停，请重新核对绑定。", accent = c.red, icon = Icons.Rounded.Security)
        }

        // Instance Metadata Grouped Card (exact technical info & editable alias)
        val agentStatusText = mapOf(
            "online" to "在线（白名单托管）",
            "observe_only" to "只读认领模式",
            "offline" to "离线",
            "not_installed" to "未安装"
        )[node.agentStatus] ?: node.agentStatus

        IOSGroupedSection(
            header = "实例参数与公网端点",
            footer = if (!node.powerAuthorized) "未授予此实例启停权限（当前仅统计与提醒），可在 Cloud Shell 运行 grant-vm 逐台授权。" else "停机仅停止实例计算与网络，不删除磁盘、网络和既有配置。"
        ) {
            IOSRow(
                title = "节点显示别名",
                value = node.alias.ifBlank { node.name },
                valueColor = c.blue,
                icon = Icons.Rounded.Label,
                iconBg = c.indigo,
                showChevron = true,
                onClick = { showAliasDialog = true }
            )
            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = "当前公网 IP",
                value = node.publicIp.ifBlank { "无 / 已停机" },
                valueColor = c.blue,
                icon = Icons.Rounded.Public,
                iconBg = c.blue,
                onClick = if (node.publicIp.isNotBlank()) ({ clipboard.setText(AnnotatedString(node.publicIp)) }) else null,
                trailing = if (node.publicIp.isNotBlank()) ({
                    Icon(Icons.Rounded.ContentCopy, contentDescription = "复制 IP", tint = c.blue, modifier = Modifier.size(18.dp))
                }) else null
            )
            IOSDivider(startIndent = 58.dp)
            IOSRow(title = "原始实例名", value = node.name, icon = Icons.Rounded.Dns, iconBg = c.gray)
            IOSDivider(startIndent = 58.dp)
            IOSRow(title = "实例数字 ID", value = node.instanceId, icon = Icons.Rounded.Tag, iconBg = c.indigo)
            IOSDivider(startIndent = 58.dp)
            IOSRow(title = "本月精确出站字节", value = "$periodEgBytes B", icon = Icons.Rounded.Analytics, iconBg = c.teal)
            IOSDivider(startIndent = 58.dp)
            IOSRow(title = "网络层级", value = node.networkTier, icon = Icons.Rounded.Layers, iconBg = c.teal)
            IOSDivider(startIndent = 58.dp)
            IOSRow(title = "节点管理程序", value = agentStatusText, icon = Icons.Rounded.AdminPanelSettings, iconBg = c.purple)
            IOSDivider(startIndent = 58.dp)
            IOSRow(title = "云端最后采样", value = shortUtcIOS(node.lastSampleAtUtc), icon = Icons.Rounded.Schedule, iconBg = c.gray)
        }

        // Recent Power Actions Grouped Section
        IOSGroupedSection(header = "近期电源操作记录") {
            if (detail.recentActions.isEmpty()) {
                IOSRow(title = "暂无电源操作记录", subtitle = "所有手动与自动启停均会记录操作 ID 与核验结果")
            } else {
                detail.recentActions.forEachIndexed { idx, act ->
                    if (idx > 0) IOSDivider()
                    Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text("${act.action.uppercase()} · ${act.trigger}", style = IOSType.headline, color = c.label)
                            IOSStatusPill(
                                text = act.status,
                                color = if (act.status.startsWith("failed")) c.red else c.green
                            )
                        }
                        Text("${shortUtcIOS(act.createdAtUtc)} · 尝试 ${act.attempts} 次", style = IOSType.caption, color = c.secondaryLabel)
                        if (act.errorMessage.isNotBlank()) {
                            Text(act.errorMessage, style = IOSType.footnote, color = c.red)
                        }
                        if (act.status == "failed_permanent" || act.status == "failed_permission") {
                            Spacer(Modifier.height(4.dp))
                            IOSTintedButton(text = "重新尝试", tint = c.red, onClick = { onRetryAction(act.actionKey) })
                        }
                    }
                }
            }
        }
    }

    // Edit Node Alias Dialog
    if (showAliasDialog && node != null) {
        var aliasInput by remember(node.alias) { mutableStateOf(node.alias.ifBlank { node.name }) }
        AlertDialog(
            onDismissRequest = { showAliasDialog = false },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("修改节点显示别名", style = IOSType.headline) },
            text = {
                Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                    IOSTextFieldRow(
                        label = "易读别名（例如 东京、俄勒冈）",
                        value = aliasInput,
                        onValueChange = { aliasInput = it },
                        placeholder = node.name
                    )
                }
            },
            confirmButton = {
                TextButton(enabled = aliasInput.isNotBlank(), onClick = {
                    showAliasDialog = false
                    onUpdateAlias(aliasInput.trim())
                }) { Text("保存", color = c.blue, fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { showAliasDialog = false }) { Text("取消", color = c.secondaryLabel) }
            }
        )
    }

    // Apple-style Confirmation Alert before Power Action
    val activeNode = node
    if (pendingPowerAction != null && activeNode != null) {
        val act = pendingPowerAction!!
        val isStop = act == "stop"
        AlertDialog(
            onDismissRequest = { pendingPowerAction = null },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text(if (isStop) "确认停止服务器？" else "确认启动服务器？", style = IOSType.headline) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("目标账户：${state.activeAccount?.label}", style = IOSType.footnote)
                    Text("目标实例：${activeNode.alias.ifBlank { activeNode.name }} (${activeNode.name} / ${activeNode.zone})", style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold))
                    if (isStop) {
                        Text("将断开该节点全部 VPN 连接并影响同机其他服务；不删除磁盘、网络或配置。", style = IOSType.footnote, color = c.secondaryLabel)
                        Text("费用提示：停机后磁盘与静态保留公网 IP 仍可能按 GCP 标准计费。", style = IOSType.caption, color = c.orange)
                    } else {
                        Text("开机后临时公网 IP 可能变化；启动完成后将展示新旧地址对照，需手动更新 Clash / WireGuard 端点。", style = IOSType.footnote, color = c.secondaryLabel)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingPowerAction = null
                    onPowerAction(act)
                }) {
                    Text(if (isStop) "确认停止" else "确认启动", color = if (isStop) c.red else c.green, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPowerAction = null }) { Text("取消", color = c.blue) }
            }
        )
    }
}
