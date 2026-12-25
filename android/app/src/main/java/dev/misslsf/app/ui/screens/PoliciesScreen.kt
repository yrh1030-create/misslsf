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
import dev.misslsf.app.core.*
import dev.misslsf.app.ui.AppUiState
import dev.misslsf.app.ui.design.*
import java.util.TimeZone

@Composable
fun PoliciesScreen(
    state: AppUiState,
    initialEditingPolicy: PolicyDto? = null,
    onPreview: (existingPolicyId: String?, PolicyUpsertRequestDto) -> Unit,
    onSave: (existingPolicyId: String?, PolicyUpsertRequestDto) -> Unit
) {
    val c = IOS.colors
    var editingPolicy by remember(initialEditingPolicy) { mutableStateOf(initialEditingPolicy) }
    var showEditor by remember(initialEditingPolicy) { mutableStateOf(initialEditingPolicy != null) }

    val nodes = state.dashboard?.nodes.orEmpty()
    val policies = state.dashboard?.policies.orEmpty()

    if (showEditor) {
        IOSPolicyEditorView(
            existing = editingPolicy,
            nodes = nodes,
            preview = state.policyPreview,
            isLoading = state.isLoading,
            onCancel = {
                showEditor = false
                editingPolicy = null
            },
            onPreview = { req -> onPreview(editingPolicy?.policyId, req) },
            onConfirmSave = { req ->
                onSave(editingPolicy?.policyId, req)
                showEditor = false
                editingPolicy = null
            }
        )
        return
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        IOSLargeHeader(
            title = "额度策略",
            subtitle = "单机策略、多台共享池、预警与自动关停保护",
            trailing = {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(if (nodes.isNotEmpty()) c.blue else c.fill)
                        .clickable(enabled = nodes.isNotEmpty()) {
                            editingPolicy = null
                            showEditor = true
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = "新建策略", tint = if (nodes.isNotEmpty()) androidx.compose.ui.graphics.Color.White else c.tertiaryLabel, modifier = Modifier.size(20.dp))
                }
            }
        )

        if (policies.isEmpty()) {
            IOSCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    IOSIconBadge(icon = Icons.Rounded.Tune, tintColor = c.indigo, size = 38.dp)
                    Column(Modifier.weight(1f)) {
                        Text("暂无已保存策略", style = IOSType.headline, color = c.label)
                        Text("未保存策略时系统仅统计用量，不会执行停机。支持共享池与每台独立批量生成。", style = IOSType.footnote, color = c.secondaryLabel)
                    }
                }
                Spacer(Modifier.height(14.dp))
                IOSPrimaryButton(
                    text = "新建策略",
                    icon = Icons.Rounded.Add,
                    enabled = nodes.isNotEmpty(),
                    onClick = { editingPolicy = null; showEditor = true },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        } else {
            IOSGroupedSection(
                header = "生效中的策略（${policies.size}）",
                footer = "多设备同时修改时会自动提醒刷新，防止互相覆盖；编辑后点击「生成人话核对预览」再保存。"
            ) {
                policies.forEachIndexed { idx, p ->
                    if (idx > 0) IOSDivider(startIndent = 58.dp)
                    val u = DisplayUnit.fromString(p.displayUnit)
                    val limitLabel = if (p.unlimited) "不限量" else ByteUnits.formatDisplay(ByteUnits.parseWireBytes(p.limitBytes), u)
                    val isAuto = p.mode == "auto_stop"
                    IOSRow(
                        title = p.name,
                        subtitle = "$limitLabel · ${p.members.size} 台统计 / ${p.targets.size} 台目标 · 每月 ${p.resetDay} 日 (${p.timezone})",
                        value = if (isAuto) "自动关停" else "仅提醒",
                        valueColor = if (isAuto) c.red else c.blue,
                        icon = if (isAuto) Icons.Rounded.PowerSettingsNew else Icons.Rounded.NotificationsActive,
                        iconBg = if (isAuto) c.red else c.blue,
                        showChevron = true,
                        onClick = { editingPolicy = p; showEditor = true }
                    )
                }
            }
        }
    }
}

@Composable
private fun IOSPolicyEditorView(
    existing: PolicyDto?,
    nodes: List<NodeSummaryDto>,
    preview: PolicyPreviewResponseDto?,
    isLoading: Boolean,
    onCancel: () -> Unit,
    onPreview: (PolicyUpsertRequestDto) -> Unit,
    onConfirmSave: (PolicyUpsertRequestDto) -> Unit
) {
    val c = IOS.colors
    val selectedMembers = remember(existing, nodes) {
        mutableStateMapOf<String, Boolean>().apply {
            val init = existing?.members ?: nodes.map { it.nodeKey }
            nodes.forEach { put(it.nodeKey, init.contains(it.nodeKey)) }
        }
    }
    var scopeMode by remember { mutableStateOf("shared") }
    var unit by remember(existing) { mutableStateOf(DisplayUnit.fromString(existing?.displayUnit)) }
    var unlimited by remember(existing) { mutableStateOf(existing?.unlimited ?: false) }
    var quotaText by remember(existing) {
        mutableStateOf(
            if (existing != null && !existing.unlimited)
                ByteUnits.formatInputEquivalent(ByteUnits.parseWireBytes(existing.limitBytes), DisplayUnit.fromString(existing.displayUnit))
            else ""
        )
    }
    var exactBytesOverride by remember(existing) { mutableStateOf<Long?>(existing?.let { ByteUnits.parseWireBytes(it.limitBytes) }) }
    var unitConvertHint by remember { mutableStateOf("") }

    var mode by remember(existing) { mutableStateOf(existing?.mode ?: "alert_only") }
    var direction by remember(existing) { mutableStateOf(existing?.direction ?: "egress") }
    var policyName by remember(existing) { mutableStateOf(existing?.name ?: "") }

    var showAdvanced by remember { mutableStateOf(false) }
    var reserveText by remember(existing) {
        mutableStateOf(
            if (existing != null && ByteUnits.parseWireBytes(existing.reserveBytes) > 0)
                ByteUnits.formatInputEquivalent(ByteUnits.parseWireBytes(existing.reserveBytes), DisplayUnit.fromString(existing.displayUnit))
            else "0"
        )
    }
    var preAlert80 by remember { mutableStateOf(true) }
    var preAlert90 by remember { mutableStateOf(true) }
    var timezone by remember(existing) { mutableStateOf(existing?.timezone ?: "America/Los_Angeles") }
    var resetDayText by remember(existing) { mutableStateOf((existing?.resetDay ?: 1).toString()) }
    var autoResume by remember(existing) { mutableStateOf(existing?.autoResume ?: false) }
    var missingDataProtect by remember(existing) { mutableStateOf(existing?.missingDataProtectEnabled ?: false) }
    var acceptGap by remember { mutableStateOf(false) }
    var localValidationError by remember { mutableStateOf<String?>(null) }
    var showRiskDialog by remember { mutableStateOf(false) }

    fun buildRequest(confirmed: Boolean): PolicyUpsertRequestDto? {
        val memKeys = nodes.map { it.nodeKey }.filter { selectedMembers[it] == true }
        if (memKeys.isEmpty()) {
            localValidationError = "请至少选择一台服务器"
            return null
        }
        var limBytes = 0L
        var resBytes = 0L
        if (!unlimited) {
            val parsed = exactBytesOverride ?: ByteUnits.parseQuotaBytes(quotaText, unit).getOrElse {
                localValidationError = it.message
                return null
            }
            limBytes = parsed
            if (mode == "auto_stop") {
                resBytes = ByteUnits.parseQuotaBytes(reserveText.ifBlank { "0" }, unit, allowZero = true).getOrElse {
                    localValidationError = it.message
                    return null
                }
                if (resBytes >= limBytes) {
                    localValidationError = "提前停机安全余量必须小于月额度"
                    return null
                }
            }
        }
        val resetDay = resetDayText.toIntOrNull()?.coerceIn(1, 28) ?: 1
        val alerts = mutableListOf<AlertThresholdDto>()
        if (!unlimited) {
            val triggerLine = limBytes - resBytes
            if (preAlert80 && (limBytes * 80 / 100) < triggerLine) alerts.add(AlertThresholdDto("percent", 80))
            if (preAlert90 && (limBytes * 90 / 100) < triggerLine) alerts.add(AlertThresholdDto("percent", 90))
        }
        localValidationError = null
        return PolicyUpsertRequestDto(
            expectedVersion = existing?.version ?: 0L,
            name = policyName.trim(),
            scopeMode = scopeMode,
            members = memKeys,
            targets = memKeys,
            direction = direction,
            unlimited = unlimited,
            limitBytes = limBytes.toString(),
            displayUnit = unit.label,
            mode = if (unlimited) "alert_only" else mode,
            reserveBytes = resBytes.toString(),
            alerts = alerts,
            timezone = timezone,
            resetDay = resetDay,
            autoResume = autoResume,
            missingDataProtectEnabled = missingDataProtect,
            enabled = true,
            acceptHistoryGap = acceptGap,
            confirmedRiskAction = confirmed
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        IOSLargeHeader(
            title = if (existing == null) "新建策略" else "编辑策略",
            subtitle = if (existing == null) "选节点 → 填额度 → 选提醒或关停 → 核对保存" else "修改后请先预览再保存生效",
            leading = {
                Text("取消", style = IOSType.body, color = c.blue, modifier = Modifier.clickable(onClick = onCancel))
            }
        )

        // 1. Node scope selection
        IOSGroupedSection(header = "1. 选择服务器范围") {
            nodes.forEachIndexed { idx, nd ->
                if (idx > 0) IOSDivider()
                val checked = selectedMembers[nd.nodeKey] == true
                IOSRow(
                    title = nd.alias.ifBlank { nd.name },
                    subtitle = "${nd.zone} · ${nd.networkTier}",
                    onClick = { selectedMembers[nd.nodeKey] = !checked },
                    trailing = {
                        Icon(
                            imageVector = if (checked) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                            contentDescription = null,
                            tint = if (checked) c.blue else c.tertiaryLabel
                        )
                    }
                )
            }
            if (existing == null && selectedMembers.values.count { it } > 1) {
                IOSDivider()
                Box(Modifier.padding(12.dp)) {
                    IOSSegmentedControl(
                        options = listOf("shared" to "多台共享一份额度", "per_node" to "每台独立批量生成"),
                        selected = scopeMode,
                        onSelect = { scopeMode = it }
                    )
                }
            }
        }

        // 2. Quota & Unit
        IOSGroupedSection(
            header = "2. 设置月度额度",
            footer = unitConvertHint.ifBlank { "默认单位 GB（1 GB = 1,000,000,000 B）；切换单位保留等值字节不悄悄改变阈值。" }
        ) {
            IOSRow(
                title = "不限量（仅统计流量）",
                trailing = { IOSSwitch(checked = unlimited, onCheckedChange = { unlimited = it }) }
            )
            if (!unlimited) {
                IOSDivider()
                IOSTextFieldRow(
                    label = "月度额度（${unit.label}，最多 3 位小数）",
                    value = quotaText,
                    onValueChange = {
                        quotaText = it
                        exactBytesOverride = null
                        unitConvertHint = ""
                    },
                    placeholder = "例如 200"
                )
                IOSDivider()
                Box(Modifier.padding(12.dp)) {
                    IOSSegmentedControl(
                        options = DisplayUnit.entries.map { it to it.label },
                        selected = unit,
                        onSelect = { newUnit ->
                            if (unit != newUnit) {
                                val currentBytes = exactBytesOverride ?: ByteUnits.parseQuotaBytes(quotaText, unit).getOrNull()
                                unit = newUnit
                                if (currentBytes != null) {
                                    exactBytesOverride = currentBytes
                                    quotaText = ByteUnits.formatInputEquivalent(currentBytes, newUnit)
                                    unitConvertHint = "已按等值字节换算为 ${ByteUnits.formatDisplay(currentBytes, newUnit)}（精确阈值未变）"
                                }
                            }
                        }
                    )
                }
                IOSDivider()
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    IOSTintedButton(
                        text = "100 GB",
                        tint = c.blue,
                        onClick = {
                            unit = DisplayUnit.GB
                            quotaText = "100"
                            exactBytesOverride = ByteUnits.PRESET_100_GB_BYTES
                            unitConvertHint = "已选择快捷预设 100 GB"
                        },
                        modifier = Modifier.weight(1f)
                    )
                    IOSTintedButton(
                        text = "200 GB",
                        tint = c.blue,
                        onClick = {
                            unit = DisplayUnit.GB
                            quotaText = "200"
                            exactBytesOverride = ByteUnits.PRESET_200_GB_BYTES
                            unitConvertHint = "已选择快捷预设 200 GB"
                        },
                        modifier = Modifier.weight(1f)
                    )
                    IOSTintedButton(
                        text = "200 GiB",
                        tint = c.teal,
                        onClick = {
                            unit = DisplayUnit.GiB
                            quotaText = "200"
                            exactBytesOverride = ByteUnits.PRESET_GCP_200_GIB_BYTES
                            unitConvertHint = "已选择 GCP 标准层 200 GiB 预设（约 214.75 GB）"
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 3. Action mode
        if (!unlimited) {
            IOSGroupedSection(
                header = "3. 达到额度时",
                footer = if (mode == "alert_only") "仅提醒模式绝不会调用关停接口，达到后继续累计并显示超额。" else "自动关停将在达到（额度 − 提前余量）时锁定并停止目标实例。"
            ) {
                Box(Modifier.padding(12.dp)) {
                    IOSSegmentedControl(
                        options = listOf("alert_only" to "仅提醒（默认）", "auto_stop" to "自动关停并提醒"),
                        selected = mode,
                        onSelect = { mode = it }
                    )
                }
            }
        }

        // 4. Collapsible Advanced Settings
        IOSGroupedSection(header = "高级设置") {
            IOSRow(
                title = if (showAdvanced) "收起高级设置" else "方向、提前余量、时区与恢复策略",
                icon = Icons.Rounded.SettingsApplications,
                iconBg = c.gray,
                onClick = { showAdvanced = !showAdvanced },
                trailing = {
                    Icon(
                        if (showAdvanced) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown,
                        contentDescription = null,
                        tint = c.secondaryLabel
                    )
                }
            )
            if (showAdvanced) {
                IOSDivider()
                IOSTextFieldRow(label = "策略名称（留空自动生成）", value = policyName, onValueChange = { policyName = it }, placeholder = "例如 东京+俄勒冈共享池")
                IOSDivider()
                Box(Modifier.padding(12.dp)) {
                    IOSSegmentedControl(
                        options = listOf("egress" to "出站(默认)", "ingress" to "入站", "both" to "入站+出站"),
                        selected = direction,
                        onSelect = { direction = it }
                    )
                }
                if (!unlimited && mode == "auto_stop") {
                    IOSDivider()
                    IOSTextFieldRow(label = "提前停机安全余量 (${unit.label}，默认 0)", value = reserveText, onValueChange = { reserveText = it }, placeholder = "0")
                }
                IOSDivider()
                IOSRow(title = "80% 预提醒", trailing = { IOSSwitch(checked = preAlert80, onCheckedChange = { preAlert80 = it }) })
                IOSDivider()
                IOSRow(title = "90% 预提醒", trailing = { IOSSwitch(checked = preAlert90, onCheckedChange = { preAlert90 = it }) })
                IOSDivider()
                IOSTextFieldRow(label = "每月重置日 (1~28)", value = resetDayText, onValueChange = { resetDayText = it }, placeholder = "1")
                IOSDivider()
                IOSTextFieldRow(label = "IANA 时区（手机本地：${TimeZone.getDefault().id}）", value = timezone, onValueChange = { timezone = it }, placeholder = "America/Los_Angeles")
                IOSDivider()
                IOSRow(title = "新周期自动恢复本策略关停节点", subtitle = "默认关闭，仅在无其他锁且非人工停机时生效", trailing = { IOSSwitch(checked = autoResume, onCheckedChange = { autoResume = it }) })
                IOSDivider()
                IOSRow(title = "数据缺失保护（连续 15 分钟缺数停机）", subtitle = "默认关闭，需明确授权", trailing = { IOSSwitch(checked = missingDataProtect, onCheckedChange = { missingDataProtect = it }) })
            }
        }

        localValidationError?.let {
            IOSCalloutBanner(text = it, accent = c.red, icon = Icons.Rounded.ErrorOutline)
        }

        // 5. Human-readable Preview & Save
        if (preview != null) {
            IOSCard(containerColor = c.blue.copy(alpha = 0.10f)) {
                Text("保存前人话核对", style = IOSType.headline, color = c.blue)
                Spacer(Modifier.height(6.dp))
                Text(preview.humanSummary, style = IOSType.subheadline, color = c.label)
                if (preview.hasHistoryGap) {
                    Spacer(Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        IOSSwitch(checked = acceptGap, onCheckedChange = { acceptGap = it })
                        Text("当月存在监控起点缺口，接受从现有起点开始计算", style = IOSType.footnote, color = c.label)
                    }
                }
                if (preview.missingPowerNodeNames.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text("⚠ 尚未授予启停权限：${preview.missingPowerNodeNames.joinToString()}", style = IOSType.footnote, color = c.red)
                }
            }
        }

        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            IOSTintedButton(
                text = "生成人话核对预览",
                enabled = !isLoading,
                onClick = { buildRequest(confirmed = false)?.let(onPreview) },
                modifier = Modifier.fillMaxWidth()
            )
            IOSPrimaryButton(
                text = if (isLoading) "正在保存..." else "核对并保存策略",
                enabled = !isLoading,
                onClick = {
                    val req = buildRequest(confirmed = false) ?: return@IOSPrimaryButton
                    if (req.mode == "auto_stop" || preview?.requiresConfirmation == true) {
                        onPreview(req)
                        showRiskDialog = true
                    } else {
                        onConfirmSave(req)
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )
        }
    }

    if (showRiskDialog) {
        AlertDialog(
            onDismissRequest = { showRiskDialog = false },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("确认启用自动关停？", style = IOSType.headline) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        preview?.confirmationPrompt?.ifBlank { "达到触发线时将自动停止目标服务器，所有连接都会中断。是否启用？" }
                            ?: "确认启用自动关停？",
                        style = IOSType.footnote
                    )
                    if (preview?.willTriggerImmediately == true) {
                        Text("注意：当前累计用量已越过新触发线，确认保存后将立即执行停机！", style = IOSType.footnote.copy(fontWeight = FontWeight.Bold), color = c.red)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    showRiskDialog = false
                    buildRequest(confirmed = true)?.let(onConfirmSave)
                }) { Text("确认启用", color = c.red, fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { showRiskDialog = false }) { Text("取消", color = c.blue) }
            }
        )
    }
}
