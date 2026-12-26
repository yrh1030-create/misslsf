package dev.misslsf.app.ui.screens

import androidx.lifecycle.findViewTreeLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import android.content.Intent
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.misslsf.app.core.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.temporal.ChronoUnit

internal data class CodeFlow(val purpose: String, val member: MemberDto? = null)

private fun statusText(status: String) = when (status) {
    "waiting" -> "等待输入"
    "syncing" -> "正在配置"
    "partial_ready" -> "部分可用"
    "ready" -> "可下载"
    "download_requested" -> "已请求下载"
    "connected" -> "已观察到连接"
    "expired" -> "已失效"
    else -> "状态待更新"
}

@Composable
internal fun DeviceCodeDialog(
    flow: CodeFlow, connection: String, nodes: List<NodeSummaryDto>, members: List<MemberDto>,
    call: suspend (String, IssueCodeDto?, String, Boolean) -> DeviceCodeDto,
    list: suspend (String) -> List<DeviceCodeDto>,
    onRefresh: () -> Unit, dismiss: () -> Unit, advanced: () -> Unit
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val member = flow.member
    val self = flow.purpose == "self"
    val history = flow.purpose == "history"
    var current by remember { mutableStateOf<DeviceCodeDto?>(null) }
    var recent by remember { mutableStateOf<List<DeviceCodeDto>?>(null) }
    var error by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var now by remember { mutableLongStateOf(Instant.now().epochSecond) }
    var name by remember { mutableStateOf("") }
    var quota by remember { mutableStateOf("20") }
    var days by remember { mutableStateOf("") }
    var alertOnly by remember { mutableStateOf(false) }
    var selected by remember { mutableStateOf(setOf<String>()) }
    var details by remember { mutableStateOf(false) }
    val record = current
    fun submit(body: IssueCodeDto? = null, revoke: Boolean = false) {
        if (busy) return
        busy = true
        error = ""
        scope.launch {
            try {
                current = call(connection, body, record?.inviteId.orEmpty(), revoke)
            } catch (e: Exception) {
                error = if (e is ApiException && e.error.code == "ISSUE_FAILED") e.error.message
                    else "操作未确认，请在近期邀请中检查状态，避免重复发码"
            } finally { busy = false }
        }
    }

    LaunchedEffect(connection) {
        if (history) runCatching { list(connection) }.onSuccess { recent = it }
            .onFailure { error = "读取失败，请重新打开" }
    }
    val pageLifecycle = androidx.compose.ui.platform.LocalView.current.findViewTreeLifecycleOwner()
    LaunchedEffect(pageLifecycle, record?.inviteId) {
        pageLifecycle?.repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.STARTED) {
            val id = record?.inviteId ?: return@repeatOnLifecycle
            var tick = 0
            while (current?.inviteId == id && current?.status !in listOf("connected", "expired")) {
                delay(1000)
                now = Instant.now().epochSecond
                val old = current ?: break
                if (old.status == "waiting" && Instant.parse(old.expiresAtUtc).epochSecond <= now) {
                    current = old.copy(code = "", status = "expired")
                }
                if (++tick % 5 != 0 || busy) continue
                val next = runCatching { call(connection, null, id, false) }.getOrNull()
                if (next == null) { error = "连接中断，正在重试"; continue }
                if (current?.inviteId != id || busy) continue
                error = ""
                current = next.copy(code = if (next.status == "waiting" && current?.status == "waiting") current?.code.orEmpty() else "")
                if (next.deviceId.isNotEmpty() && old.deviceId.isEmpty()) onRefresh()
                if (next.status == "expired" || next.status == "connected") break
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) dismiss() },
        title = { Text(when {
            record != null -> "设备邀请"
            history -> "近一小时的邀请"
            self -> "添加本人设备"
            member != null -> "添加设备"
            else -> "邀请新同学"
        }) },
        text = {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
                if (record != null) {
                    val seconds = (Instant.parse(record.expiresAtUtc).epochSecond - now).coerceAtLeast(0)
                    Text(record.displayName + " · " + statusText(record.status))
                    Text(record.scope.orEmpty().joinToString("、") + " · 1 台 · " + record.summary)
                    if (record.reason.isNotBlank()) Text(record.reason)
                    if (record.code.isNotEmpty() && seconds > 0) {
                        Text(record.code, fontSize = 24.sp, fontFamily = FontFamily.Monospace)
                        Text("剩余 $seconds 秒，关闭后只保留尾号。请私下发送。")
                        Button(enabled = !busy, onClick = {
                            val minutes = if (record.purpose == "self") 5 else 10
                            val text = "在准备使用的手机或电脑上打开 ${record.joinUrl}\n邀请码　${record.code}\n${minutes} 分钟内输入，点「生成配置」。仅限一台设备，请勿转发。"
                            val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
                            context.startActivity(Intent.createChooser(send, "分享邀请"))
                        }) { Text("分享邀请") }
                        TextButton(onClick = { clipboard.setText(AnnotatedString(record.code)) }) { Text("仅复制邀请码") }
                        val qr = remember(record.joinUrl) { WireGuardLocal.renderQrBitmap(record.joinUrl, 420) }
                        qr?.let { Image(it.asImageBitmap(), "固定网址", Modifier.size(144.dp).align(Alignment.CenterHorizontally)) }
                    } else Text("邀请码尾号 · " + record.tail)
                    TextButton(onClick = { clipboard.setText(AnnotatedString(record.joinUrl)) }) { Text("复制固定网址") }
                    if (record.deviceId.isNotEmpty()) {
                        TextButton(onClick = { details = true; onRefresh() }) { Text("查看设备") }
                        if (details) {
                            val d = members.find { it.memberId == record.memberId }?.devices?.find { it.deviceId == record.deviceId }
                            Text(d?.let { it.label + " · " + it.activityLabel } ?: "正在刷新，请到成员详情查看")
                            Text("换机请在成员详情单独挂失或踢出此设备。确认各节点撤权后再发新码，其他设备不变。")
                        }
                    } else if (record.status == "waiting") {
                        TextButton(enabled = !busy, onClick = { submit(revoke = true) }) { Text("作废") }
                        TextButton(enabled = !busy, onClick = { submit(IssueCodeDto(replaceId = record.inviteId)) }) { Text("重新发码（旧码立即失效）") }
                    }
                } else if (history) {
                    if (recent == null && error.isBlank()) Text("正在读取…")
                    if (recent?.isEmpty() == true) Text("暂无近期邀请")
                    recent.orEmpty().sortedByDescending { it.expiresAtUtc }.forEach { item ->
                        TextButton(onClick = { current = item }) {
                            Text(item.displayName + " · " + item.tail + " · " + statusText(item.status))
                        }
                    }
                } else {
                    if (self) Text("仅用于本人设备联网，不授予管理权。")
                    if (self && members.count { it.isOwner } != 1) Text("请先在「认领与整理既有设备」确认唯一的本人档案。")
                    if (member == null || self) OutlinedTextField(name, { name = it.take(40) },
                        label = { Text(if (self) "设备备注（可选）" else "同学昵称") }, singleLine = true)
                    if (flow.purpose == "new") {
                        OutlinedTextField(quota, { quota = it.filter(Char::isDigit).take(6) }, label = { Text("每月额度（GB）") }, singleLine = true)
                        OutlinedTextField(days, { days = it.filter(Char::isDigit).take(4) }, label = { Text("使用天数，留空长期有效") }, singleLine = true)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(alertOnly, { alertOnly = it })
                            Text(if (alertOnly) "超额仅提醒" else "超额自动暂停（勾选改为仅提醒）")
                        }
                    } else if (member != null) {
                        val remaining = (ByteUnits.parseWireBytes(member.quotaLimitBytes) - ByteUnits.parseWireBytes(member.periodUsedBytes)).coerceAtLeast(0L)
                        Text(if (member.quotaUnlimited) "不限量" else "本月共用剩余 %.2f GB".format(remaining / 1e9))
                        Text("已有 ${member.deviceCount} 台，上限 ${member.deviceLimit} 台 · " + member.expiresAtUtc.ifBlank { "长期有效" })
                    }
                    Text("选择允许使用的节点")
                    val choices = nodes.filter { self || member == null || it.nodeKey in member.allowedNodes }
                    choices.forEach { node ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(node.nodeKey in selected, {
                                selected = if (it) selected + node.nodeKey else selected - node.nodeKey
                            })
                            Text(node.alias.ifBlank { node.name })
                        }
                    }
                    val target = member?.displayName ?: name
                    val names = choices.filter { it.nodeKey in selected }.joinToString("、") { it.alias.ifBlank { it.name } }
                    Text("给 $target 新增 1 台设备，授权范围：" + names.ifBlank { "尚未选择" } + "。持码者可直接领取，不再单独审批。")
                    val valid = selected.isNotEmpty() && selected.all { k -> choices.any { it.nodeKey == k } } &&
                        if (flow.purpose == "new") name.isNotBlank() && (quota.toLongOrNull() ?: 0) > 0 && (days.isBlank() || (days.toLongOrNull() ?: 0) > 0)
                        else member != null && member.status == "whitelist" &&
                            (member.deviceLimit <= 0 || member.deviceCount < member.deviceLimit) &&
                            (!self || members.count { it.isOwner } == 1)
                    if (member != null && member.deviceLimit > 0 && member.deviceCount >= member.deviceLimit) {
                        Text("设备名额已满。换机请先单独撤销原设备并等待节点确认。")
                    }
                    Button(enabled = valid && !busy, onClick = {
                        submit(IssueCodeDto(purpose = flow.purpose, memberId = if (self) "" else member?.memberId.orEmpty(),
                            allowedNodes = selected.toList(), displayName = if (self) "" else name.trim(),
                            quotaLimitBytes = ((quota.toLongOrNull() ?: 0L) * 1_000_000_000L).toString(),
                            quotaMode = if (alertOnly) "alert_only" else "auto_pause",
                            memberExpiresUtc = days.toLongOrNull()?.let { Instant.now().plus(it, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS).toString() }.orEmpty(),
                            deviceNote = if (self) name else ""))
                    }) { Text("确认并生成邀请码") }
                    TextButton(enabled = !busy, onClick = advanced) { Text("高级 · 改用人工核对") }
                }
            }
        },
        confirmButton = { TextButton(enabled = !busy, onClick = dismiss) { Text("关闭") } }
    )
}
