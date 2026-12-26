package dev.misslsf.app.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.misslsf.app.core.CreditReminderDto
import dev.misslsf.app.core.UpdateNotificationSettingsRequestDto
import dev.misslsf.app.core.WireGuardLocal
import dev.misslsf.app.ui.AppUiState
import dev.misslsf.app.ui.design.*

@Composable
fun AuditSettingsScreen(
    state: AppUiState,
    onRefresh: () -> Unit,
    onSaveNotifications: (UpdateNotificationSettingsRequestDto, Boolean) -> Unit,
    onTestNotification: () -> Unit,
    onSaveCreditReminder: (CreditReminderDto) -> Unit,
    onExportCsv: ((String) -> Unit) -> Unit,
    onCreatePairingCode: () -> Unit,
    onRevokeDevice: (String) -> Unit,
    onUnbindAccount: (disableCloudPolicies: Boolean) -> Unit
) {
    val c = IOS.colors
    val context = LocalContext.current
    val cfg = state.notificationSettings
    val cred = state.creditReminder

    var emailEnabled by remember(cfg) { mutableStateOf(cfg.emailEnabled) }
    var emailProvider by remember(cfg) { mutableStateOf(cfg.emailProvider.ifBlank { "gmail" }) }
    var smtpHost by remember(cfg) { mutableStateOf(cfg.smtpHost.ifBlank { "smtp.gmail.com" }) }
    var smtpPort by remember(cfg) { mutableStateOf((if (cfg.smtpPort > 0) cfg.smtpPort else 587).toString()) }
    var smtpUser by remember(cfg) { mutableStateOf(cfg.smtpUsername) }
    var smtpPass by remember { mutableStateOf("") }
    var recipientEmail by remember(cfg) { mutableStateOf(cfg.recipientEmail) }
    var showGmailHelp by remember { mutableStateOf(false) }

    var webhookEnabled by remember(cfg) { mutableStateOf(cfg.webhookEnabled) }
    var webhookType by remember(cfg) { mutableStateOf(cfg.webhookType.ifBlank { "ntfy" }) }
    var webhookUrl by remember(cfg) { mutableStateOf(cfg.webhookUrl) }

    var creditEnabled by remember(cred) { mutableStateOf(cred.enabled) }
    var creditLabel by remember(cred) { mutableStateOf(cred.label.ifBlank { "GCP 免费试用赠金" }) }
    var creditAmount by remember(cred) { mutableStateOf(cred.amountText) }
    var creditExpires by remember(cred) { mutableStateOf(cred.expiresDate) }

    var showUnbindDialog by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        IOSLargeHeader(
            title = "记录与设置",
            subtitle = "服务健康 · Gmail 告警 · 赠金提醒 · 设备安全",
            trailing = {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(c.card)
                        .clickable(onClick = onRefresh),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "刷新", tint = c.blue, modifier = Modifier.size(18.dp))
                }
            }
        )

        // V1.1 §4.3 (B10, B16): Unified Granular Service Health (identical source of truth as Home!)
        val uh = state.unifiedHealth
        IOSGroupedSection(
            header = "版本与上报",
            footer = "显示最近一次同步结果。积压为节点本地待传条数，旧版未提供的数据标为未知。"
        ) {
            IOSRow(title = "Android", value = dev.misslsf.app.BuildConfig.VERSION_NAME,
                subtitle = "作者 misslsf · Gemini · GPT · Claude 协作",
                icon = Icons.Rounded.PhoneAndroid, iconBg = c.blue)
            IOSDivider(startIndent = 58.dp)
            IOSRow(title = "云端服务", value = uh?.apiVersion.orEmpty().ifBlank { "未知" },
                icon = Icons.Rounded.Cloud, iconBg = c.blue)
            uh?.nodes?.sortedBy { it.zone }?.forEach { n ->
                val region = when (n.zone.substringBeforeLast("-")) {
                    "us-west1" -> "俄勒冈"
                    "asia-northeast1" -> "东京"
                    else -> n.zone.ifBlank { n.alias.ifBlank { "未知区域" } }
                }
                IOSDivider(startIndent = 58.dp)
                IOSRow(title = "$region · ${n.alias.ifBlank { n.zone }}",
                    value = n.agentVersion.ifBlank { "未知" },
                    subtitle = "上报 " + (n.lastUsageAtUtc.takeIf { it.isNotBlank() }?.let { shortUtcIOS(it) } ?: "未知"),
                    icon = Icons.Rounded.Dns, iconBg = if (n.agentStatus == "offline") c.red else c.blue)
                val issue = when {
                    n.agentStatus == "offline" -> "节点离线"
                    n.uploadError.isNotBlank() -> n.uploadError
                    n.pendingDeltas == null -> "未知"
                    else -> "未报告异常"
                }
                IOSRow(title = "待传 " + (n.pendingDeltas?.let { "$it 条" } ?: "未知"),
                    subtitle = n.oldestPendingUtc.takeIf { it.isNotBlank() }?.let { "最早 ${shortUtcIOS(it)}" } ?: n.reason,
                    value = issue, valueColor = if (n.uploadError.isNotBlank()) c.red else c.secondaryLabel)
            }
        }
        IOSGroupedSection(
            header = "云端服务分项健康度（与首页统一口径）",
            footer = uh?.protectionSummary?.ifBlank { "点击右上角刷新同步最新健康状态" } ?: "点击右上角刷新同步分项健康度"
        ) {
            if (uh == null) {
                IOSRow(
                    title = "正在同步统一健康检查",
                    subtitle = "点击右上角刷新检查控制服务、巡检与节点能力",
                    value = "未知",
                    icon = Icons.Rounded.HealthAndSafety,
                    iconBg = c.gray
                )
            } else {
                val overallColor = when (uh.protectionStatus) {
                    "healthy" -> c.green
                    "partial", "delayed" -> c.orange
                    "failed" -> c.red
                    else -> c.gray
                }
                val overallText = when (uh.protectionStatus) {
                    "healthy" -> "全部正常"
                    "partial" -> "部分受限"
                    "delayed" -> "存在延迟"
                    "failed" -> "异常"
                    else -> "未知"
                }
                IOSRow(
                    title = "总体状态 (API v${uh.apiVersion})",
                    subtitle = "控制面：${uh.controlService.label}",
                    value = overallText,
                    valueColor = overallColor,
                    icon = Icons.Rounded.HealthAndSafety,
                    iconBg = overallColor
                )
                IOSDivider(startIndent = 58.dp)
                IOSRow(
                    title = "每分钟云端巡检",
                    subtitle = uh.cloudScheduler.reason.ifBlank { "上次心跳 ${shortUtcIOS(uh.cloudScheduler.lastSuccessAtUtc)}" },
                    value = uh.cloudScheduler.label,
                    valueColor = if (uh.cloudScheduler.status == "healthy") c.green else c.orange,
                    icon = Icons.Rounded.Schedule,
                    iconBg = if (uh.cloudScheduler.status == "healthy") c.green else c.orange
                )
                IOSDivider(startIndent = 58.dp)
                IOSRow(
                    title = "告警通知通道",
                    subtitle = uh.notificationChannel.reason.ifBlank { uh.notificationChannel.label },
                    value = if (uh.notificationChannel.status == "healthy") "SMTP 已受理" else uh.notificationChannel.status,
                    valueColor = if (uh.notificationChannel.status == "healthy") c.green else c.secondaryLabel,
                    icon = Icons.Rounded.MarkEmailRead,
                    iconBg = c.blue
                )
                uh.nodes.forEach { nh ->
                    IOSDivider(startIndent = 58.dp)
                    val capSummary = buildString {
                        append("管理程序:${nh.agentStatus}")
                        append(" · 踢人:${if (nh.canKickMember) "可用" else "不可用"}")
                        append(" · 启停:${if (nh.canPowerControl) "已授权" else "仅统计"}")
                    }
                    IOSRow(
                        title = nh.alias.ifBlank { nh.nodeKey.substringAfterLast('/') },
                        subtitle = nh.reason.ifBlank { capSummary },
                        value = if (nh.canKickMember && nh.canPowerControl) "完整" else "受限",
                        valueColor = if (nh.canKickMember && nh.canPowerControl) c.green else c.orange,
                        icon = Icons.Rounded.Dns,
                        iconBg = if (nh.canKickMember) c.green else c.orange
                    )
                }
            }
        }

        // Gmail First-Class Notification Section (collapsible help + honest SMTP test status B16)
        IOSGroupedSection(
            header = "GMAIL 谷歌邮箱告警通知",
            footer = "测试发送成功仅代表 Gmail SMTP 服务器已受理该邮件，最终送达请以收件箱为准。"
        ) {
            IOSRow(
                title = "开启邮箱实时告警",
                subtitle = if (emailEnabled) "已启用 $smtpHost:$smtpPort" else "未启用（仅保留站内记录与定时同步）",
                icon = Icons.Rounded.Email,
                iconBg = c.blue,
                trailing = { IOSSwitch(checked = emailEnabled, onCheckedChange = { emailEnabled = it }) }
            )
            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = if (showGmailHelp) "收起配置说明" else "如何获取 16 位 Google 应用专用密码？",
                icon = Icons.Rounded.HelpOutline,
                iconBg = c.gray,
                onClick = { showGmailHelp = !showGmailHelp },
                trailing = { Icon(if (showGmailHelp) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown, null, tint = c.secondaryLabel) }
            )
            if (showGmailHelp) {
                IOSDivider()
                Text(
                    "通过您自托管的 Cloud Run 直连 Gmail SMTP 发送预警与停机结果，不经由任何作者服务器；邮件默认隐藏服务器公网 IP。请在 Google 账号 → 安全性 → 开启两步验证 → 搜索「应用专用密码」生成 16 位密码填入下方。",
                    style = IOSType.caption,
                    color = c.secondaryLabel,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp)
                )
            }
            if (emailEnabled) {
                IOSDivider(startIndent = 58.dp)
                Box(Modifier.padding(12.dp)) {
                    IOSSegmentedControl(
                        options = listOf("gmail" to "Gmail 预设 (587)", "custom_smtp" to "自定义 SMTP"),
                        selected = emailProvider,
                        onSelect = {
                            emailProvider = it
                            if (it == "gmail") {
                                smtpHost = "smtp.gmail.com"
                                smtpPort = "587"
                            }
                        }
                    )
                }
                if (emailProvider == "custom_smtp") {
                    IOSDivider()
                    IOSTextFieldRow(label = "SMTP 主机", value = smtpHost, onValueChange = { smtpHost = it }, placeholder = "smtp.gmail.com")
                    IOSDivider()
                    IOSTextFieldRow(label = "端口 (587 STARTTLS / 465 SSL)", value = smtpPort, onValueChange = { smtpPort = it }, placeholder = "587")
                }
                IOSDivider()
                IOSTextFieldRow(
                    label = "发件 Gmail 账号",
                    value = smtpUser,
                    onValueChange = {
                        smtpUser = it
                        if (recipientEmail.isBlank()) recipientEmail = it
                    },
                    placeholder = "yourname@gmail.com"
                )
                IOSDivider()
                IOSTextFieldRow(
                    label = if (cfg.hasSmtpPassword) "Google 应用专用密码（留空保留已保存密码）" else "Google 16 位应用专用密码",
                    value = smtpPass,
                    onValueChange = { smtpPass = it },
                    placeholder = "xxxx xxxx xxxx xxxx",
                    visualTransformation = PasswordVisualTransformation()
                )
                IOSDivider()
                IOSTextFieldRow(
                    label = "收件邮箱（默认同发件 Gmail）",
                    value = recipientEmail,
                    onValueChange = { recipientEmail = it },
                    placeholder = "yourname@gmail.com"
                )
            }

            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = "可选 Webhook / ntfy 推送",
                icon = Icons.Rounded.NotificationsActive,
                iconBg = c.purple,
                trailing = { IOSSwitch(checked = webhookEnabled, onCheckedChange = { webhookEnabled = it }) }
            )
            if (webhookEnabled) {
                IOSDivider()
                IOSTextFieldRow(label = "Webhook / ntfy URL", value = webhookUrl, onValueChange = { webhookUrl = it }, placeholder = "https://ntfy.sh/your-topic")
            }

            IOSDivider()
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    IOSPrimaryButton(
                        text = "保存并测试发送",
                        enabled = !state.isLoading,
                        onClick = {
                            onSaveNotifications(
                                UpdateNotificationSettingsRequestDto(
                                    emailEnabled = emailEnabled,
                                    emailProvider = emailProvider,
                                    smtpHost = smtpHost,
                                    smtpPort = smtpPort.toIntOrNull() ?: 587,
                                    smtpUsername = smtpUser.trim(),
                                    smtpPassword = smtpPass.trim(),
                                    recipientEmail = recipientEmail.trim().ifBlank { smtpUser.trim() },
                                    webhookEnabled = webhookEnabled,
                                    webhookType = webhookType,
                                    webhookUrl = webhookUrl.trim()
                                ),
                                true
                            )
                        },
                        modifier = Modifier.weight(1.4f)
                    )
                    IOSTintedButton(
                        text = "测通知",
                        enabled = !state.isLoading,
                        onClick = onTestNotification,
                        modifier = Modifier.weight(0.8f)
                    )
                }
                state.lastTestDelivery?.let { d ->
                    Text(
                        text = if (d.emailSent) "✓ SMTP 服务器已受理测试邮件（请以收件箱实际送达为准）"
                        else if (d.emailError.isNotBlank()) "✗ 邮件发送失败：${d.emailError}"
                        else "✓ 站内测试事件已记录",
                        style = IOSType.footnote,
                        color = if (d.emailError.isNotBlank()) c.red else c.green
                    )
                }
            }
        }

        // P1: Manual GCP Credit Expiry Reminder
        IOSGroupedSection(
            header = "GCP 赠金到期提醒（手动记录）",
            footer = cred.sourceNotice
        ) {
            IOSRow(
                title = "开启赠金到期提醒",
                subtitle = if (creditEnabled && creditExpires.isNotBlank()) "到期日：$creditExpires" else "未设置",
                icon = Icons.Rounded.EventAvailable,
                iconBg = c.teal,
                trailing = { IOSSwitch(checked = creditEnabled, onCheckedChange = { creditEnabled = it }) }
            )
            if (creditEnabled) {
                IOSDivider()
                IOSTextFieldRow(label = "赠金备注", value = creditLabel, onValueChange = { creditLabel = it }, placeholder = "例如 300 美元新户赠金")
                IOSDivider()
                IOSTextFieldRow(label = "手动登记金额（如 300 USD）", value = creditAmount, onValueChange = { creditAmount = it }, placeholder = "300")
                IOSDivider()
                IOSTextFieldRow(label = "到期日期 (YYYY-MM-DD)", value = creditExpires, onValueChange = { creditExpires = it }, placeholder = "2027-03-25")
                IOSDivider()
                Box(Modifier.padding(12.dp)) {
                    IOSTintedButton(
                        text = "保存赠金提醒",
                        tint = c.teal,
                        onClick = {
                            onSaveCreditReminder(
                                CreditReminderDto(
                                    enabled = creditEnabled,
                                    label = creditLabel.trim(),
                                    amountText = creditAmount.trim(),
                                    currency = "USD",
                                    expiresDate = creditExpires.trim()
                                )
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }

        // Billing & Cost Links
        state.billingLinks?.let { bill ->
            IOSGroupedSection(header = "云费用与账单入口", footer = bill.disclaimer) {
                listOf(
                    Triple("GCP 费用报告", bill.costReportUrl, c.green),
                    Triple("预算与告警设置", bill.budgetsUrl, c.orange),
                    Triple("平台赠金余额", bill.creditsUrl, c.teal)
                ).forEachIndexed { idx, (label, url, tint) ->
                    if (idx > 0) IOSDivider(startIndent = 58.dp)
                    IOSRow(
                        title = label,
                        icon = Icons.AutoMirrored.Rounded.OpenInNew,
                        iconBg = tint,
                        showChevron = true,
                        onClick = { runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } }
                    )
                }
            }
        }

        // Paired Devices & Unbind
        IOSGroupedSection(
            header = "已配对管理手机与账户解绑",
            footer = "撤销旧手机后，旧设备将在服务端立即失效且无法读取或执行任何电源操作。"
        ) {
            IOSRow(
                title = "为新手机生成配对码（5 分钟有效）",
                icon = Icons.Rounded.QrCode2,
                iconBg = c.indigo,
                showChevron = true,
                onClick = onCreatePairingCode
            )
            state.latestPairingSession?.let { ps ->
                IOSDivider()
                Column(
                    modifier = Modifier.fillMaxWidth().padding(14.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val bmp = remember(ps.qrPayload) { WireGuardLocal.renderQrBitmap(ps.qrPayload, 360) }
                    bmp?.let {
                        Surface(shape = RoundedCornerShape(12.dp), color = Color.White, shadowElevation = 1.dp) {
                            Image(bitmap = it.asImageBitmap(), contentDescription = "新手机配对码", modifier = Modifier.padding(8.dp).size(156.dp))
                        }
                    }
                    Text("手动配对码：${ps.pairingCode}", fontFamily = FontFamily.Monospace, style = IOSType.footnote, color = c.blue)
                }
            }
            state.devices.forEach { dev ->
                IOSDivider(startIndent = 58.dp)
                IOSRow(
                    title = "${dev.deviceName}${if (dev.isCurrent) "（本机）" else ""}",
                    subtitle = if (dev.revoked) "已撤销" else "配对于 ${shortUtcIOS(dev.pairedAt)}",
                    icon = Icons.Rounded.Smartphone,
                    iconBg = if (dev.revoked) c.gray else c.blue,
                    trailing = if (!dev.revoked && !dev.isCurrent) ({
                        Text(
                            "撤销",
                            style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold),
                            color = c.red,
                            modifier = Modifier.clickable { onRevokeDevice(dev.deviceId) }.padding(6.dp)
                        )
                    }) else null
                )
            }
            IOSDivider(startIndent = 58.dp)
            IOSRow(
                title = "解绑当前账户",
                subtitle = "区分「仅移除此手机」与「停用云端策略」",
                icon = Icons.Rounded.LinkOff,
                iconBg = c.red,
                showChevron = true,
                onClick = { showUnbindDialog = true }
            )
        }

        // Audit Events + Sanitized CSV Export
        IOSGroupedSection(
            header = "审计与预警记录（${state.events.size}）",
            footer = "导出 CSV 自动脱敏，仅含时间、节点别名、周期、方向、字节数、动作与结果，不含令牌或密钥。"
        ) {
            IOSRow(
                title = "导出脱敏 CSV 记录",
                icon = Icons.Rounded.IosShare,
                iconBg = c.blue,
                showChevron = true,
                onClick = {
                    onExportCsv { csv ->
                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/csv"
                            putExtra(Intent.EXTRA_SUBJECT, "misslsf-audit-sanitized.csv")
                            putExtra(Intent.EXTRA_TEXT, csv)
                        }
                        context.startActivity(Intent.createChooser(sendIntent, "导出脱敏 CSV"))
                    }
                }
            )
            if (state.events.isEmpty()) {
                IOSDivider()
                IOSRow(title = "暂无审计事件")
            } else {
                state.events.take(35).forEach { ev ->
                    IOSDivider()
                    Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("${ev.category.uppercase()} · ${ev.action}", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = when (ev.severity) {
                                "critical" -> c.red
                                "warning" -> c.orange
                                else -> c.blue
                            })
                            Text(shortUtcIOS(ev.timestampUtc), style = IOSType.caption2, color = c.secondaryLabel)
                        }
                        Text(ev.message, style = IOSType.footnote, color = c.label)
                    }
                }
            }
        }
    }

    if (showUnbindDialog) {
        AlertDialog(
            onDismissRequest = { showUnbindDialog = false },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("解绑当前账户", style = IOSType.headline) },
            text = {
                Text("卸载或移除本机账户不会悄悄改变云端保护状态。请选择您的意图（卸载云端服务请在 Cloud Shell 运行 uninstall 脚本）：", style = IOSType.footnote, color = c.secondaryLabel)
            },
            confirmButton = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp), horizontalAlignment = Alignment.End) {
                    TextButton(onClick = {
                        showUnbindDialog = false
                        onUnbindAccount(false)
                    }) { Text("仅移除此手机（云端继续保护）", color = c.blue, fontWeight = FontWeight.SemiBold) }
                    TextButton(onClick = {
                        showUnbindDialog = false
                        onUnbindAccount(true)
                    }) { Text("停用云端策略并移除", color = c.red, fontWeight = FontWeight.Bold) }
                }
            },
            dismissButton = { TextButton(onClick = { showUnbindDialog = false }) { Text("取消", color = c.secondaryLabel) } }
        )
    }
}
