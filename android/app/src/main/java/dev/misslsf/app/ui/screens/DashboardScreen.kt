package dev.misslsf.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.misslsf.app.core.*
import dev.misslsf.app.ui.AppUiState
import dev.misslsf.app.ui.design.*

@Composable
fun DashboardScreen(
    state: AppUiState,
    onSwitchAccount: (AccountProfile) -> Unit,
    onAddAccount: () -> Unit,
    onRefresh: () -> Unit,
    onDiscoverNodes: () -> Unit,
    onUnitChange: (DisplayUnit) -> Unit,
    onEditPolicy: (PolicyDto) -> Unit,
    onCreatePolicy: () -> Unit,
    onOverridePolicy: (policyId: String, action: String, addBytes: String) -> Unit,
    onOpenNodeDetail: (String) -> Unit,
    onOpenReconcile: () -> Unit
) {
    val c = IOS.colors
    val dash = state.dashboard
    var accountMenuExpanded by remember { mutableStateOf(false) }

    val effectiveProt = state.unifiedHealth?.protectionStatus?.takeIf { it.isNotBlank() } ?: dash?.protectionStatus
    val protText = when (effectiveProt) {
        "healthy" -> "云端正常"
        "partial" -> "部分受限"
        "delayed" -> "数据延迟"
        "failed" -> "保护失效"
        else -> "状态未知"
    }
    val protColor = when (effectiveProt) {
        "healthy" -> c.green
        "partial" -> c.orange
        "delayed" -> c.orange
        "failed" -> c.red
        else -> c.gray
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Apple Large Title Header + Account Pill + Sync Icon
        IOSLargeHeader(
            title = "流量总览",
            leading = {
                Box {
                    Row(
                        modifier = Modifier
                            .clip(CircleShape)
                            .background(c.card)
                            .clickable { accountMenuExpanded = true }
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Icon(Icons.Rounded.Cloud, contentDescription = null, tint = c.blue, modifier = Modifier.size(16.dp))
                        Text(
                            text = state.activeAccount?.label ?: "选择账户",
                            style = IOSType.footnote.copy(fontWeight = FontWeight.SemiBold),
                            color = c.label
                        )
                        Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = null, tint = c.secondaryLabel, modifier = Modifier.size(16.dp))
                    }
                    DropdownMenu(
                        expanded = accountMenuExpanded,
                        onDismissRequest = { accountMenuExpanded = false }
                    ) {
                        state.accounts.forEach { acc ->
                            DropdownMenuItem(
                                text = { Text(if (acc.isDemo) "${acc.label}（本地演示）" else "${acc.label} (${acc.projectId})") },
                                onClick = {
                                    accountMenuExpanded = false
                                    onSwitchAccount(acc)
                                }
                            )
                        }
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text("添加云账户 / 扫码绑定", color = c.blue, fontWeight = FontWeight.SemiBold) },
                            onClick = {
                                accountMenuExpanded = false
                                onAddAccount()
                            }
                        )
                    }
                }
            },
            trailing = {
                IOSStatusPill(text = protText, color = protColor)
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(c.card)
                        .clickable(enabled = !state.isLoading, onClick = onRefresh),
                    contentAlignment = Alignment.Center
                ) {
                    if (state.isLoading) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = c.blue)
                    } else {
                        Icon(Icons.Rounded.Refresh, contentDescription = "同步已有数据", tint = c.blue, modifier = Modifier.size(18.dp))
                    }
                }
            }
        )

        // Demo mode soft banner
        if (state.activeAccount?.isDemo == true) {
            IOSCalloutBanner(
                text = "当前为本地演示模式，已禁止所有云端操作。点击左上角账户胶囊可绑定您自己的 Google Cloud 服务。",
                accent = c.orange,
                icon = Icons.Rounded.Science
            )
        }

        if (state.isOffline) {
            IOSCalloutBanner(
                text = "当前处于离线状态，保留上次同步数值与时间（刷新仅同步已有数据，不承诺实时流量）。",
                accent = c.orange,
                icon = Icons.Rounded.CloudOff
            )
        }

        // Apple Segmented Unit Selector (GB / GiB / TB)
        Box(Modifier.padding(horizontal = 16.dp)) {
            IOSSegmentedControl(
                options = listOf(
                    DisplayUnit.GB to "GB (十进制)",
                    DisplayUnit.GiB to "GiB (二进制)",
                    DisplayUnit.TB to "TB"
                ),
                selected = state.displayUnit,
                onSelect = onUnitChange
            )
        }

        // Independent Hero Policy Cards (never merge incompatible scopes!)
        if (dash == null || dash.policies.isEmpty()) {
            IOSCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    IOSIconBadge(icon = Icons.Rounded.Shield, tintColor = c.blue, size = 38.dp)
                    Column(Modifier.weight(1f)) {
                        Text("尚未设置月度额度策略", style = IOSType.headline, color = c.label)
                        Text("未保存策略时仅做流量统计，绝不会自动停机。", style = IOSType.footnote, color = c.secondaryLabel)
                    }
                }
                Spacer(Modifier.height(14.dp))
                IOSPrimaryButton(
                    text = "新建流量额度策略",
                    icon = Icons.Rounded.Add,
                    onClick = onCreatePolicy,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        } else {
            dash.policies.forEach { policy ->
                IOSPolicyHeroCard(
                    policy = policy,
                    displayUnit = state.displayUnit,
                    onClickProgress = { onEditPolicy(policy) },
                    onOverride = { act, bytes -> onOverridePolicy(policy.policyId, act, bytes) }
                )
            }
        }

        // Unique-Instance Summary + Screen-Time Style Daily Chart
        if (dash != null) {
            IOSCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("本月唯一实例汇总", style = IOSType.headline, color = c.label)
                    Text(
                        "为什么数字不同？ ›",
                        style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold),
                        color = c.blue,
                        modifier = Modifier.clickable(onClick = onOpenReconcile)
                    )
                }
                Spacer(Modifier.height(14.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(12.dp))
                            .background(c.background)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text("本月出站", style = IOSType.caption, color = c.secondaryLabel)
                        Text(
                            ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(dash.uniqueEgressBytes), state.displayUnit),
                            style = IOSType.title3.copy(fontWeight = FontWeight.Bold),
                            color = c.blue
                        )
                        Text(
                            "今日 ${ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(dash.todayUniqueEgress), state.displayUnit)}",
                            style = IOSType.caption,
                            color = c.secondaryLabel
                        )
                    }
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(12.dp))
                            .background(c.background)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text("本月入站", style = IOSType.caption, color = c.secondaryLabel)
                        Text(
                            ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(dash.uniqueIngressBytes), state.displayUnit),
                            style = IOSType.title3.copy(fontWeight = FontWeight.Bold),
                            color = c.indigo
                        )
                        Text(
                            "今日 ${ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(dash.todayUniqueIngress), state.displayUnit)}",
                            style = IOSType.caption,
                            color = c.secondaryLabel
                        )
                    }
                }

                if (dash.dailySeries.isNotEmpty()) {
                    Spacer(Modifier.height(16.dp))
                    IOSBarChart(
                        points = dash.dailySeries.takeLast(14),
                        unit = state.displayUnit
                    )
                }

                Spacer(Modifier.height(12.dp))
                HorizontalDivider(thickness = 0.5.dp, color = c.separator.copy(alpha = 0.4f))
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("手机同步：${shortUtcIOS(state.lastLocalSyncUtc)}", style = IOSType.caption2, color = c.secondaryLabel)
                    Text("云端采样：${shortUtcIOS(dash.lastCloudSampleAtUtc)}", style = IOSType.caption2, color = c.secondaryLabel)
                }
                Spacer(Modifier.height(6.dp))
                Text(dash.billingDisclaimer, style = IOSType.caption2, color = c.secondaryLabel)
                if (dash.showFreeTierWarning && dash.freeTierWarningText.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(dash.freeTierWarningText, style = IOSType.caption, color = c.orange)
                }
            }
        }

        // Bound Nodes Grouped Section
        IOSGroupedSection(
            header = "纳管服务器（${dash?.nodes?.size ?: 0}）",
            footer = "点击任意节点查看小时/天/月趋势、独立速率与电源控制。"
        ) {
            if (dash == null || dash.nodes.isEmpty()) {
                IOSRow(
                    title = "暂未绑定服务器",
                    subtitle = "点击发现并勾选您授权项目内的 GCE 实例",
                    icon = Icons.Rounded.Dns,
                    iconBg = c.gray,
                    showChevron = true,
                    onClick = onDiscoverNodes
                )
            } else {
                dash.nodes.forEachIndexed { idx, nd ->
                    if (idx > 0) IOSDivider(startIndent = 58.dp)
                    IOSNodeListItem(
                        node = nd,
                        unit = state.displayUnit,
                        onClick = { onOpenNodeDetail(nd.nodeKey) }
                    )
                }
                IOSDivider(startIndent = 58.dp)
                IOSRow(
                    title = "发现或添加更多服务器",
                    icon = Icons.Rounded.Add,
                    iconBg = c.blue,
                    showChevron = true,
                    onClick = onDiscoverNodes
                )
            }
        }
    }
}

@Composable
private fun IOSPolicyHeroCard(
    policy: PolicyDto,
    displayUnit: DisplayUnit,
    onClickProgress: () -> Unit,
    onOverride: (action: String, addBytes: String) -> Unit
) {
    val c = IOS.colors
    val period = policy.period
    val used = ByteUnits.parseWireBytes(period?.usedBytes)
    val effLimit = ByteUnits.parseWireBytes(
        period?.effectiveLimitBytes.takeIf { !it.isNullOrBlank() && it != "0" } ?: policy.limitBytes
    )
    val trigger = ByteUnits.parseWireBytes(policy.triggerLineBytes)
    val reserve = ByteUnits.parseWireBytes(policy.reserveBytes)
    val progress = if (effLimit > 0) (used.toDouble() / effLimit.toDouble()).toFloat().coerceIn(0f, 1f) else 0f
    val triggerRatio = if (policy.mode == "auto_stop" && reserve > 0 && effLimit > 0) {
        (trigger.toDouble() / effLimit.toDouble()).toFloat()
    } else null

    val barColor = when {
        policy.unlimited -> c.teal
        used >= effLimit -> c.red
        progress >= 0.85f -> c.orange
        else -> c.blue
    }
    val dirText = mapOf("egress" to "出站", "ingress" to "入站", "both" to "双向合计")[policy.direction] ?: "出站"

    IOSCard(onClick = onClickProgress) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(policy.name, style = IOSType.headline, color = c.label)
                Text("$dirText · 每月 ${policy.resetDay} 日重置 (${policy.timezone})", style = IOSType.caption, color = c.secondaryLabel)
            }
            IOSStatusPill(
                text = if (policy.mode == "auto_stop") "自动关停" else "仅提醒",
                color = if (policy.mode == "auto_stop") c.red else c.blue
            )
        }

        Spacer(Modifier.height(14.dp))

        if (policy.unlimited) {
            Text(
                ByteUnits.formatDisplay(used, displayUnit),
                style = IOSType.title1,
                color = c.label
            )
            Text("不限量 · 仅统计用量", style = IOSType.footnote, color = c.secondaryLabel)
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Bottom
            ) {
                Column {
                    Text(
                        ByteUnits.formatDisplay(used, displayUnit),
                        style = IOSType.title1.copy(fontSize = 26.sp),
                        color = c.label
                    )
                    Text(
                        "额度 ${ByteUnits.formatDisplay(effLimit, displayUnit)}",
                        style = IOSType.footnote,
                        color = c.secondaryLabel
                    )
                }
                Text(
                    "${String.format("%.1f", period?.progressPercent ?: (progress * 100))}%",
                    style = IOSType.title2,
                    color = barColor
                )
            }

            Spacer(Modifier.height(10.dp))
            IOSQuotaBar(progress = progress, triggerRatio = triggerRatio, barColor = barColor)
            Spacer(Modifier.height(10.dp))

            // V1.1 B12: Always compute remaining/exceeded strictly from raw Long bytes using ONE unified displayUnit!
            val exactRem = ByteUnits.formatExactRemaining(effLimit, used, displayUnit)
            val exceeded = (used - effLimit).coerceAtLeast(0L)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                if (exceeded > 0) {
                    Text("已超额 ${ByteUnits.formatDisplay(exceeded, displayUnit)}", style = IOSType.footnote.copy(fontWeight = FontWeight.SemiBold), color = c.red)
                } else {
                    Text("剩余 $exactRem", style = IOSType.footnote, color = c.secondaryLabel)
                }
                Text("点按编辑 ›", style = IOSType.footnote.copy(fontWeight = FontWeight.Medium), color = c.blue)
            }

            if (policy.mode == "auto_stop" && reserve > 0) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "实际停机线 ${ByteUnits.formatDisplay(trigger, displayUnit)}（安全余量 ${ByteUnits.formatDisplay(reserve, displayUnit)}）",
                    style = IOSType.caption,
                    color = c.orange
                )
            }

            if (policy.mode == "auto_stop" && used >= trigger && trigger > 0) {
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IOSTintedButton(
                        text = "+20 GB 临时扩额",
                        tint = c.blue,
                        onClick = { onOverride("add_quota", "20000000000") },
                        modifier = Modifier.weight(1f)
                    )
                    IOSTintedButton(
                        text = "本周期暂停",
                        tint = c.orange,
                        onClick = { onOverride("pause_period", "") },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }
}

@Composable
private fun IOSNodeListItem(
    node: NodeSummaryDto,
    unit: DisplayUnit,
    onClick: () -> Unit
) {
    val c = IOS.colors
    val iconColor = when (node.healthStatus) {
        "healthy" -> c.green
        "delayed" -> c.orange
        "failed" -> c.red
        else -> c.gray
    }
    val statusLabel = when (node.healthStatus) {
        "healthy" -> "运行中"
        "delayed" -> "数据延迟"
        "failed" -> "保护失效"
        "stopped" -> "已停机"
        else -> node.state
    }
    val eg = ByteUnits.formatDisplay(ByteUnits.parseWireBytes(node.periodEgressBytes), unit)
    val ig = ByteUnits.formatDisplay(ByteUnits.parseWireBytes(node.periodIngressBytes), unit)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            IOSIconBadge(icon = Icons.Rounded.Dns, tintColor = iconColor)
            Column(Modifier.weight(1f)) {
                Text(node.alias.ifBlank { node.name }, style = IOSType.headline, color = c.label)
                Text("${node.zone} · ${node.networkTier}", style = IOSType.caption, color = c.secondaryLabel)
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(eg, style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold), color = c.label)
                Text(statusLabel, style = IOSType.caption, color = iconColor)
            }
            Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = c.tertiaryLabel, modifier = Modifier.size(20.dp))
        }
        Row(
            modifier = Modifier.padding(start = 42.dp).fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text("入站 $ig · 采样 ${shortUtcIOS(node.lastSampleAtUtc)}", style = IOSType.caption2, color = c.secondaryLabel)
            if (node.activeLocks.isNotEmpty()) {
                Text("已加锁 (${node.activeLocks.size})", style = IOSType.caption2.copy(fontWeight = FontWeight.SemiBold), color = c.red)
            }
        }
        if (node.ipChanged) {
            Text(
                "⚠ 公网 IP 已变化，点入核对并更新客户端端点",
                style = IOSType.caption,
                color = c.orange,
                modifier = Modifier.padding(start = 42.dp)
            )
        }
    }
}
