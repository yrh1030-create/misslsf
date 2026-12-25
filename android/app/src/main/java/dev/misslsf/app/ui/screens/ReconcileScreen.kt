package dev.misslsf.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.misslsf.app.core.ByteUnits
import dev.misslsf.app.ui.AppUiState
import dev.misslsf.app.ui.design.*
import java.util.TimeZone

/**
 * V1.1 §4.2 (B13): "Why numbers differ" Traffic Reconciliation Screen.
 * Explicitly separates GCE NIC monitoring, WireGuard peer net payload, and Cloud Billing,
 * and allows toggling Today timezone (Phone Local TZ vs Policy TZ).
 */
@Composable
fun ReconcileScreen(
    state: AppUiState,
    onBack: () -> Unit,
    onReload: (todayTz: String, periodTz: String) -> Unit
) {
    val c = IOS.colors
    val localTz = remember { TimeZone.getDefault().id }
    val policyTz = remember(state.dashboard) {
        state.dashboard?.policies?.firstOrNull()?.timezone?.ifBlank { "America/Los_Angeles" } ?: "America/Los_Angeles"
    }
    var todayTzMode by remember { mutableStateOf("local") }
    val activeTodayTz = if (todayTzMode == "local") localTz else policyTz

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        IOSLargeHeader(
            title = "流量口径对账",
            subtitle = "为什么网卡流量、成员隧道流量与云账单数字不同？",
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
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(c.card)
                        .clickable(enabled = !state.reconcileLoading) { onReload(activeTodayTz, policyTz) },
                    contentAlignment = Alignment.Center
                ) {
                    if (state.reconcileLoading) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = c.blue)
                    } else {
                        Icon(Icons.Rounded.Refresh, contentDescription = "刷新", tint = c.blue, modifier = Modifier.size(18.dp))
                    }
                }
            }
        )

        // Timezone toggle for "Today"
        Box(Modifier.padding(horizontal = 16.dp)) {
            IOSSegmentedControl(
                options = listOf("local" to "今日按手机时区 ($localTz)", "policy" to "今日按策略时区"),
                selected = todayTzMode,
                onSelect = {
                    todayTzMode = it
                    val tz = if (it == "local") localTz else policyTz
                    onReload(tz, policyTz)
                }
            )
        }

        val rec = state.reconcile
        if (rec == null) {
            if (state.reconcileLoading) {
                IOSCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = c.blue)
                        Text("正在加载三方口径对账数据...", style = IOSType.subheadline, color = c.secondaryLabel)
                    }
                }
            } else {
                IOSCard {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("对账数据加载失败", style = IOSType.headline, color = c.red)
                        Text(state.reconcileError ?: "暂时无法获取流量对账数据，请重试。", style = IOSType.footnote, color = c.secondaryLabel)
                        IOSPrimaryButton(text = "重新加载", icon = Icons.Rounded.Refresh, onClick = { onReload(activeTodayTz, policyTz) }, modifier = Modifier.fillMaxWidth())
                    }
                }
            }
            return
        }

        // Source 1: GCE VM NIC
        val nic = rec.nic
        val todayEgLabel = when (nic.todayStatus) {
            "no_samples" -> "今日暂无采样"
            "verified_zero" -> "0.00 ${state.displayUnit.label}（已核实无流量）"
            else -> ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(nic.todayEgressBytes), state.displayUnit)
        }
        IOSGroupedSection(
            header = "口径一：云主机网卡监控（整机与共享池策略依据）",
            footer = nic.note
        ) {
            IOSRow(
                title = "本月周期出站",
                subtitle = "时区 ${nic.periodTimezone} · 起点 ${shortUtcIOS(nic.monitoringStartAtUtc)}",
                value = ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(nic.periodEgressBytes), state.displayUnit),
                valueColor = c.blue,
                icon = Icons.Rounded.CloudQueue,
                iconBg = c.blue
            )
            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = "今日出站",
                subtitle = "按 ${nic.todayTimezone} 自然日 · 最后采样 ${shortUtcIOS(nic.lastSampleAtUtc)}",
                value = todayEgLabel,
                icon = Icons.Rounded.Today,
                iconBg = c.teal
            )
            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = "本月周期入站",
                value = ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(nic.periodIngressBytes), state.displayUnit),
                icon = Icons.Rounded.ArrowDownward,
                iconBg = c.indigo
            )
        }

        // Source 2: WireGuard Peer Tunnel
        val wg = rec.wireguard
        IOSGroupedSection(
            header = "口径二：WireGuard 隧道成员统计（服务端视角）",
            footer = wg.comparableWindowNotice.ifBlank { wg.note }
        ) {
            IOSRow(
                title = "成员合计下载（服务端发送 Tx）",
                subtitle = "采集起点 ${shortUtcIOS(wg.collectionStartAtUtc)}",
                value = ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(wg.periodTxBytes), state.displayUnit),
                valueColor = c.green,
                icon = Icons.Rounded.VpnKey,
                iconBg = c.green
            )
            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = "成员合计上传（服务端接收 Rx）",
                subtitle = "最后上报 ${shortUtcIOS(wg.lastReportAtUtc)}",
                value = ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(wg.periodRxBytes), state.displayUnit),
                icon = Icons.Rounded.Upload,
                iconBg = c.purple
            )
            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = "未归属对端流量",
                value = ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(wg.unassignedBytes), state.displayUnit),
                icon = Icons.Rounded.HelpOutline,
                iconBg = c.orange
            )
        }

        // Source 3: Cloud Billing
        IOSGroupedSection(
            header = "口径三：Google Cloud 官方账单",
            footer = rec.billing.disclaimer
        ) {
            IOSRow(
                title = "实时账单金额",
                value = rec.billing.displayValue.ifBlank { "未接入" },
                valueColor = c.secondaryLabel,
                icon = Icons.Rounded.ReceiptLong,
                iconBg = c.gray
            )
        }

        // Plain-language differences explanation
        if (rec.differences.isNotEmpty()) {
            IOSCard {
                Text("为什么这三个数字不会完全相等？", style = IOSType.headline, color = c.label)
                Spacer(Modifier.height(8.dp))
                rec.differences.forEach { line ->
                    Text(line, style = IOSType.footnote, color = c.secondaryLabel)
                    Spacer(Modifier.height(6.dp))
                }
            }
        }
    }
}
