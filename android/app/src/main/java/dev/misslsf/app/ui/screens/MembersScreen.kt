package dev.misslsf.app.ui.screens

import androidx.lifecycle.findViewTreeLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import android.content.Intent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.misslsf.app.core.*
import dev.misslsf.app.ui.AppUiState
import dev.misslsf.app.ui.design.*
import java.time.Instant
import java.time.temporal.ChronoUnit
import kotlinx.coroutines.delay

@Composable
fun MembersScreen(
    state: AppUiState,
    onRefresh: () -> Unit,
    onCreateInvite: (CreateInviteRequestDto) -> Unit,
    onCode: suspend (String, IssueCodeDto?, String, Boolean) -> DeviceCodeDto,
    onRecentCodes: suspend (String) -> List<DeviceCodeDto>,
    onCancelInvite: (String) -> Unit,
    onCreateDeviceBinding: (CreateDeviceBindingRequestDto) -> Unit,
    onApproveGuest: (String) -> Unit,
    onApproveWebClash: (PendingGuestRequestDto) -> Unit,
    onRejectGuestRequest: (PendingGuestRequestDto, String) -> Unit,
    onRetryDeviceNode: (requestId: String, nodeKey: String) -> Unit,
    onRetryWebNode: (requestId: String, nodeKey: String) -> Unit,
    onMemberAction: (memberId: String, MemberActionRequestDto) -> Unit,
    onGrantAction: (grantId: String, action: String) -> Unit,
    onRenameDevice: (deviceId: String, newLabel: String) -> Unit,
    onLoadMigration: () -> Unit,
    onPreviewMigration: (List<ClaimAssignmentItemDto>) -> Unit,
    onApplyMigration: (previewVersion: Long, List<ClaimAssignmentItemDto>, () -> Unit) -> Unit,
    onRollbackMigration: () -> Unit,
    onClaimObserved: (ClaimObservedPeerRequestDto) -> Unit,
    onBootstrapAgent: (String) -> Unit,
    onEnableWhitelist: (String) -> Unit
) {
    val c = IOS.colors
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val nodes = state.dashboard?.nodes.orEmpty()
    val nodeAgentMap = remember(nodes, state.unifiedHealth) {
        val m = mutableMapOf<String, String>()
        nodes.forEach { m[it.nodeKey] = it.agentStatus }
        state.unifiedHealth?.nodes?.forEach { m[it.nodeKey] = it.agentStatus }
        m
    }
    val supportsWebClash = remember(state.unifiedHealth) {
        state.unifiedHealth?.capabilities?.contains("web_clash_v2") == true
    }

    var statusFilter by remember { mutableStateOf("all") }
    var nodeFilter by remember { mutableStateOf("") }
    var sortByUsage by remember { mutableStateOf(false) }

    var addMenuExpanded by remember { mutableStateOf(false) }
    val connection = state.activeAccount?.connectionId.orEmpty()
    val v3 = state.unifiedHealth?.capabilities?.contains("device_code_v3") == true
    var codeFlow by remember(connection) { mutableStateOf<CodeFlow?>(null) }
    var showInviteDialog by remember { mutableStateOf(false) }
    var showWebClashInviteDialog by remember { mutableStateOf(false) }
    var webClashTargetMember by remember { mutableStateOf<MemberDto?>(null) }
    var showUpgradeRequiredDialog by remember { mutableStateOf(false) }
    var showAddOwnerDeviceDialog by remember { mutableStateOf(false) }
    var showAddMemberDeviceDialog by remember { mutableStateOf(false) }
    var showMigrationDialog by remember { mutableStateOf(false) }
    var showAgentDialog by remember { mutableStateOf(false) }
    var renamingDevice by remember { mutableStateOf<MemberDeviceDto?>(null) }
    var pendingConfirmAction by remember { mutableStateOf<Pair<MemberDto, MemberActionRequestDto>?>(null) }
    var pendingGrantConfirm by remember { mutableStateOf<Pair<PeerGrantDto, String>?>(null) }
    var pendingWebApprove by remember { mutableStateOf<PendingGuestRequestDto?>(null) }
    var pendingWebReject by remember { mutableStateOf<PendingGuestRequestDto?>(null) }
    var pendingCancelInvite by remember { mutableStateOf<InviteDto?>(null) }

    // Only refresh at the next deadline. The server decides whether registration/delivery succeeded.
    val nextDeadline = remember(state.members, state.guestRequests, state.latestInvite) {
        (state.members.map { it.registrationDeadlineUtc } +
            state.guestRequests.filter { it.status == "pending_approval" }.map { it.expiresAtUtc.ifBlank { it.reviewExpiresAtUtc } } +
            state.guestRequests.filter { it.status == "approved" && it.deliveryExpiresAtUtc.isNotBlank() }.map { it.deliveryExpiresAtUtc } +
            state.latestInvite?.expiresAtUtc.orEmpty())
            .mapNotNull { runCatching { Instant.parse(it).toEpochMilli() }.getOrNull() }
            .filter { it > System.currentTimeMillis() - 60_000L }
            .minOrNull()
    }
    val pageLifecycle = androidx.compose.ui.platform.LocalView.current.findViewTreeLifecycleOwner()
    LaunchedEffect(pageLifecycle, state.activeAccount?.connectionId, nextDeadline) {
        pageLifecycle?.repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.STARTED) {
            if (nextDeadline != null) {
                delay((nextDeadline - System.currentTimeMillis()).coerceAtLeast(0L) + 1200L)
                onRefresh()
            }
        }
    }

    val filtered = remember(state.members, statusFilter, nodeFilter, sortByUsage) {
        state.members
            .filter { m ->
                when (statusFilter) {
                    "whitelist" -> m.status == "whitelist"
                    "blacklisted" -> m.status == "blacklisted"
                    "pending" -> m.status == "pending" || m.status == "paused" || m.status == "quota_locked"
                    else -> true
                }
            }
            .filter { m -> nodeFilter.isBlank() || m.allowedNodes.contains(nodeFilter) }
            .let { list ->
                if (sortByUsage) list.sortedByDescending { ByteUnits.parseWireBytes(it.periodUsedBytes) }
                else list
            }
    }

    fun openWebClashInvite(member: MemberDto?) {
        if (v3) {
            codeFlow = CodeFlow(if (member == null) "new" else if (member.isOwner) "self" else "member", member)
        } else if (supportsWebClash) {
            webClashTargetMember = member
            showWebClashInviteDialog = true
        } else {
            showUpgradeRequiredDialog = true
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        IOSLargeHeader(
            title = "成员与设备",
            subtitle = "Clash 核验邀请 · 机主设备 · 单节点吊销",
            trailing = {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(c.card)
                        .clickable { showAgentDialog = true },
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.Rounded.Terminal, contentDescription = "节点管理程序", tint = c.indigo, modifier = Modifier.size(18.dp))
                }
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
                Box {
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(CircleShape)
                            .background(if (nodes.isNotEmpty()) c.blue else c.fill)
                            .clickable(enabled = nodes.isNotEmpty()) { addMenuExpanded = true },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = "新增设备或成员", tint = Color.White, modifier = Modifier.size(20.dp))
                    }
                    DropdownMenu(expanded = addMenuExpanded, onDismissRequest = { addMenuExpanded = false }) {
                        DropdownMenuItem(
                            text = {
                                Column {
                                    Text(if (v3) "邀请新同学" else "发 Clash 邀请（免装 App）", fontWeight = FontWeight.SemiBold, color = c.green)
                                    Text(if (v3) "一个邀请码 · 浏览器生成配置" else "浏览器核验 · 8 位码批准 · 导出 Mihomo 配置", style = IOSType.caption2, color = c.secondaryLabel)
                                }
                            },
                            leadingIcon = { Icon(Icons.Rounded.QrCode2, null, tint = c.green) },
                            onClick = { addMenuExpanded = false; openWebClashInvite(null) }
                        )
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text("添加本人设备（笔记本 / 手机）", fontWeight = FontWeight.SemiBold, color = c.blue) },
                            leadingIcon = { Icon(Icons.Rounded.LaptopMac, null, tint = c.blue) },
                            onClick = {
                                addMenuExpanded = false
                                if (v3) codeFlow = CodeFlow("self", state.members.singleOrNull { it.isOwner })
                                else showAddOwnerDeviceDialog = true
                            }
                        )
                        if (v3) {
                            DropdownMenuItem(text = { Text("近期邀请码与领取状态") },
                                onClick = { addMenuExpanded = false; codeFlow = CodeFlow("history") })
                            DropdownMenuItem(text = { Text("高级 · 本人离线工具与人工核对") },
                                onClick = { addMenuExpanded = false; showAddOwnerDeviceDialog = true })
                        }
                        DropdownMenuItem(
                            text = { Text("认领与整理既有设备（归并向导）") },
                            leadingIcon = { Icon(Icons.Rounded.MergeType, null, tint = c.indigo) },
                            onClick = {
                                addMenuExpanded = false
                                onLoadMigration()
                                showMigrationDialog = true
                            }
                        )
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text("邀请其他成员（旧版 JSON 码）") },
                            leadingIcon = { Icon(Icons.Rounded.PersonAdd, null, tint = c.secondaryLabel) },
                            onClick = { addMenuExpanded = false; showInviteDialog = true }
                        )
                        if (state.members.any { !it.isOwner }) {
                            DropdownMenuItem(
                                text = { Text("为已有成员添加设备（CLI 绑定码）") },
                                leadingIcon = { Icon(Icons.Rounded.DevicesOther, null, tint = c.orange) },
                                onClick = { addMenuExpanded = false; showAddMemberDeviceDialog = true }
                            )
                        }
                    }
                }
            }
        )

        // V1.1 B01: Duplicate Owner Card Migration Prompt
        val dupOwners = state.migrationInventory?.duplicateOwnerCount ?: 0
        if (dupOwners > 1) {
            IOSCard(containerColor = c.indigo.copy(alpha = 0.12f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    IOSIconBadge(icon = Icons.Rounded.MergeType, tintColor = c.indigo, size = 34.dp)
                    Column(Modifier.weight(1f)) {
                        Text("检测到 $dupOwners 张重复的「机主本人」旧卡片", style = IOSType.headline, color = c.label)
                        Text("可一键归并为 1 位机主 → 手机 / 台式机逻辑设备，绝不改动运行中的 WireGuard 配置。", style = IOSType.caption, color = c.secondaryLabel)
                    }
                }
                Spacer(Modifier.height(10.dp))
                IOSPrimaryButton(
                    text = "打开既有设备归并向导",
                    color = c.indigo,
                    onClick = { onLoadMigration(); showMigrationDialog = true },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // Apple Segmented Filter Bar
        Box(Modifier.padding(horizontal = 16.dp)) {
            IOSSegmentedControl(
                options = listOf("all" to "全部", "whitelist" to "白名单", "blacklisted" to "黑名单", "pending" to "待处理"),
                selected = statusFilter,
                onSelect = { statusFilter = it }
            )
        }

        // Node scope & usage sort pills
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .clip(CircleShape)
                    .background(if (sortByUsage) c.blue else c.card)
                    .clickable { sortByUsage = !sortByUsage }
                    .padding(horizontal = 12.dp, vertical = 7.dp)
            ) {
                Text("按用量排序", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = if (sortByUsage) Color.White else c.secondaryLabel, maxLines = 1, softWrap = false)
            }
            if (nodes.size > 1) {
                val allSelected = nodeFilter.isBlank()
                Box(
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(if (allSelected) c.blue.copy(alpha = 0.14f) else c.card)
                        .clickable { nodeFilter = "" }
                        .padding(horizontal = 12.dp, vertical = 7.dp)
                ) {
                    Text("全部节点", style = IOSType.caption.copy(fontWeight = FontWeight.Medium), color = if (allSelected) c.blue else c.secondaryLabel, maxLines = 1, softWrap = false)
                }
                nodes.forEach { nd ->
                    val sel = nodeFilter == nd.nodeKey
                    Box(
                        modifier = Modifier
                            .clip(CircleShape)
                            .background(if (sel) c.blue.copy(alpha = 0.14f) else c.card)
                            .clickable { nodeFilter = nd.nodeKey }
                            .padding(horizontal = 12.dp, vertical = 7.dp)
                    ) {
                        Text(nd.alias.ifBlank { nd.name }, style = IOSType.caption.copy(fontWeight = FontWeight.Medium), color = if (sel) c.blue else c.secondaryLabel, maxLines = 1, softWrap = false)
                    }
                }
            }
        }

        // Honest Node Agent Mode Banner (not_installed vs observe_only)
        val uninstalled = nodes.filter { (nodeAgentMap[it.nodeKey] ?: it.agentStatus) == "not_installed" }
        val readOnlyNodes = nodes.filter { (nodeAgentMap[it.nodeKey] ?: it.agentStatus) == "observe_only" }
        if (uninstalled.isNotEmpty()) {
            IOSCalloutBanner(
                text = "${uninstalled.joinToString { it.alias.ifBlank { it.name } }} 尚未接入节点管理程序，点击右上角终端图标获取安装命令（整机流量统计与停机不受影响）。",
                accent = c.orange,
                icon = Icons.Rounded.Info
            )
        } else if (readOnlyNodes.isNotEmpty()) {
            IOSCalloutBanner(
                text = "${readOnlyNodes.joinToString { it.alias.ifBlank { it.name } }} 当前处于只读认领模式（可看成员用量、暂不可踢人或自动下发 Clash 节点）。归并完毕后请在右上角终端图标中启用白名单。",
                accent = c.blue,
                icon = Icons.Rounded.Visibility
            )
        }

        // Latest V1.1 Device Binding Card (e.g. 雷神笔记本 5-min binding code + CLI command)
        state.latestDeviceBinding?.let { bnd ->
            IOSCard {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    IOSStatusPill(text = "5 分钟单次设备绑定码已生成", color = c.blue)
                    Spacer(Modifier.height(8.dp))
                    Text("${bnd.deviceLabel} (${bnd.platform})", style = IOSType.title3, color = c.label)
                    Text(bnd.bindingCode, fontFamily = FontFamily.Monospace, style = IOSType.subheadline, color = c.blue)
                    Spacer(Modifier.height(10.dp))
                    val qrBmp = remember(bnd.qrPayload) { WireGuardLocal.renderQrBitmap(bnd.qrPayload, 420) }
                    qrBmp?.let {
                        Surface(shape = RoundedCornerShape(14.dp), color = Color.White, shadowElevation = 1.dp) {
                            Image(bitmap = it.asImageBitmap(), contentDescription = "设备绑定二维码", modifier = Modifier.padding(10.dp).size(170.dp))
                        }
                    }
                    if (bnd.cliCommand.isNotBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Surface(color = c.background, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                            Text(bnd.cliCommand, fontFamily = FontFamily.Monospace, style = IOSType.caption2, color = c.label, modifier = Modifier.padding(10.dp))
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IOSTintedButton(text = "复制电脑端命令", icon = Icons.Rounded.ContentCopy, onClick = { clipboard.setText(AnnotatedString(bnd.cliCommand.ifBlank { bnd.bindingCode })) }, modifier = Modifier.weight(1f))
                        IOSTintedButton(text = "仅复制绑定码", onClick = { clipboard.setText(AnnotatedString(bnd.bindingCode)) }, modifier = Modifier.weight(1f))
                    }
                }
            }
        }

        // Latest Invite Card (V1.2 Web Clash vs Legacy)
        state.latestInvite?.let { inv ->
            IOSCard {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    if (inv.mode == "web_clash") {
                        IOSStatusPill(text = "10 分钟单次 Clash 网页邀请已生成", color = c.green)
                        Spacer(Modifier.height(6.dp))
                        Text(inv.displayName, style = IOSType.title3, color = c.label)
                        Text(
                            "仅 10 分钟内单次有效；同学打开后将在浏览器本地生成私钥并展示 8 位验证码。",
                            style = IOSType.caption,
                            color = c.secondaryLabel
                        )
                        if (inv.memberExpiresUtc.isNotBlank()) {
                            Text("成员使用有效期至：${inv.memberExpiresUtc.take(10)}", style = IOSType.caption2, color = c.blue)
                        }
                        Spacer(Modifier.height(10.dp))
                        val qrTarget = inv.qrPayload.ifBlank { inv.shareUrl }
                        val qrBmp = remember(qrTarget) { WireGuardLocal.renderQrBitmap(qrTarget, 420) }
                        qrBmp?.let {
                            Surface(shape = RoundedCornerShape(14.dp), color = Color.White, shadowElevation = 1.dp) {
                                Image(bitmap = it.asImageBitmap(), contentDescription = "Clash 邀请二维码", modifier = Modifier.padding(10.dp).size(176.dp))
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        IOSPrimaryButton(
                            text = "分享邀请给同学",
                            icon = Icons.Rounded.Share,
                            color = c.green,
                            onClick = {
                                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_TEXT, inv.shareText.ifBlank { inv.shareUrl })
                                }
                                context.startActivity(Intent.createChooser(sendIntent, "分享 Clash 邀请链接"))
                            },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            IOSTintedButton(
                                text = "复制链接",
                                icon = Icons.Rounded.ContentCopy,
                                onClick = { clipboard.setText(AnnotatedString(inv.shareUrl.ifBlank { inv.qrPayload })) },
                                modifier = Modifier.weight(1f)
                            )
                            IOSTintedButton(
                                text = "取消邀请",
                                tint = c.red,
                                onClick = { pendingCancelInvite = inv },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    } else {
                        IOSStatusPill(text = "10 分钟单次邀请已生成", color = c.green)
                        Text("10 分钟内未提交注册申请，成员将自动移除。", style = IOSType.footnote, color = c.secondaryLabel)
                        Spacer(Modifier.height(8.dp))
                        Text(inv.displayName, style = IOSType.title3, color = c.label)
                        Text(inv.inviteCode, fontFamily = FontFamily.Monospace, style = IOSType.subheadline, color = c.blue)
                        Spacer(Modifier.height(10.dp))
                        val qrBmp = remember(inv.qrPayload) { WireGuardLocal.renderQrBitmap(inv.qrPayload, 420) }
                        qrBmp?.let {
                            Surface(shape = RoundedCornerShape(14.dp), color = Color.White, shadowElevation = 1.dp) {
                                Image(bitmap = it.asImageBitmap(), contentDescription = "邀请二维码", modifier = Modifier.padding(10.dp).size(170.dp))
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            IOSTintedButton(text = "复制邀请 JSON", icon = Icons.Rounded.ContentCopy, onClick = { clipboard.setText(AnnotatedString(inv.qrPayload)) }, modifier = Modifier.weight(1f))
                            IOSTintedButton(text = "仅复制邀请码", onClick = { clipboard.setText(AnnotatedString(inv.inviteCode)) }, modifier = Modifier.weight(1f))
                        }
                        Spacer(Modifier.height(6.dp))
                        IOSTintedButton(text = "取消邀请", tint = c.red, onClick = { pendingCancelInvite = inv }, modifier = Modifier.fillMaxWidth())
                    }
                }
            }
        }

        // Pending & Active Web Clash / Legacy Device Approvals (Strictly single-request, zero batch approve!)
        val webRequests = state.guestRequests.filter { it.mode == "web_clash" }
        val legacyRequests = state.guestRequests.filter { it.mode != "web_clash" && it.mode != "device_code_v3" }

        if (webRequests.isNotEmpty()) {
            IOSGroupedSection(
                header = "Clash 网页申请与同步进度（${webRequests.size}）",
                footer = "请逐条在微信/QQ 等聊天软件中与同学核对 8 位验证码完全一致后再批准；批准后等待节点实测回读确认即可导出配置。"
            ) {
                webRequests.forEachIndexed { idx, gr ->
                    if (idx > 0) IOSDivider()
                    IOSWebClashRequestItem(
                        req = gr,
                        onApprove = { pendingWebApprove = gr },
                        onReject = { pendingWebReject = gr },
                        onRetryNode = { nk -> onRetryWebNode(gr.requestId, nk) },
                        onRevokeApprovedDevice = {
                            val mem = state.members.firstOrNull { it.memberId == gr.memberId }
                            if (mem != null && gr.approvedDeviceId.isNotBlank()) {
                                pendingConfirmAction = mem to MemberActionRequestDto(
                                    action = "kick_device",
                                    deviceId = gr.approvedDeviceId,
                                    confirmed = true
                                )
                            }
                        }
                    )
                }
            }
        }

        if (legacyRequests.isNotEmpty()) {
            IOSGroupedSection(
                header = "待审批 / 部分重试设备申请（${legacyRequests.size}）",
                footer = "请核对电脑或新手机屏幕上的短指纹一致后再批准签发每节点独立隧道地址。"
            ) {
                legacyRequests.forEachIndexed { idx, gr ->
                    if (idx > 0) IOSDivider()
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(gr.deviceLabel, style = IOSType.headline, color = c.label)
                            IOSStatusPill(
                                text = if (gr.status == "partial_failed") "部分失败可重试" else "待批准",
                                color = if (gr.status == "partial_failed") c.orange else c.blue
                            )
                        }
                        gr.fingerprints.forEach { (nk, fp) ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text("${nk.substringAfterLast('/')} · 指纹 $fp", fontFamily = FontFamily.Monospace, style = IOSType.footnote, color = c.blue)
                                if (gr.status == "partial_failed") {
                                    Text("重试节点", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = c.orange, modifier = Modifier.clickable { onRetryDeviceNode(gr.requestId, nk) }.padding(4.dp))
                                }
                            }
                        }
                        if (gr.status == "pending_approval") {
                            Spacer(Modifier.height(4.dp))
                            IOSPrimaryButton(text = "核对一致并批准", color = c.green, onClick = { onApproveGuest(gr.requestId) }, modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            }
        }

        // Unclaimed Observed Legacy WireGuard Peers
        if (state.observedPeers.isNotEmpty()) {
            IOSGroupedSection(
                header = "待认领既有对端（${state.observedPeers.size}）",
                footer = "只读扫描既有 WireGuard 对端，建议通过右上角「+ → 认领与整理既有设备」统一归并。"
            ) {
                state.observedPeers.forEachIndexed { idx, op ->
                    if (idx > 0) IOSDivider()
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("指纹 ${op.shortFingerprint} · ${op.allowedIps}", fontFamily = FontFamily.Monospace, style = IOSType.subheadline, color = c.label)
                        Text("节点：${op.nodeKey.substringAfterLast('/')}", style = IOSType.caption, color = c.secondaryLabel)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            IOSPrimaryButton(
                                text = "认领为本人",
                                onClick = { onClaimObserved(ClaimObservedPeerRequestDto(op.nodeKey, op.publicKey, "机主本人", "本人设备", isOwner = true)) },
                                modifier = Modifier.weight(1f)
                            )
                            IOSTintedButton(
                                text = "认领为成员",
                                onClick = { onClaimObserved(ClaimObservedPeerRequestDto(op.nodeKey, op.publicKey, "既有成员-${op.shortFingerprint.take(4)}", "旧设备", isOwner = false)) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }

        // Member List (Member -> Device -> Per-Node Grant Tree)
        if (filtered.isEmpty()) {
            IOSCard {
                Text("当前筛选条件下暂无成员记录。", style = IOSType.footnote, color = c.secondaryLabel)
            }
        } else {
            filtered.forEach { mem ->
                key(mem.memberId) {
                    IOSMemberCard(
                        supportsCode = v3,
                        member = mem,
                        awaitingApproval = state.guestRequests.any { it.memberId == mem.memberId && it.status == "pending_approval" },
                        unit = state.displayUnit,
                        nodeAgentMap = nodeAgentMap,
                        onRequestAction = { req -> pendingConfirmAction = mem to req },
                        onRequestGrantAction = { g, act -> pendingGrantConfirm = g to act },
                        onRequestRenameDevice = { dev -> renamingDevice = dev },
                        onRequestWebClashInvite = { openWebClashInvite(mem) }
                    )
                }
            }
        }
    }

    // Dialogs
    if (showUpgradeRequiredDialog) {
        AlertDialog(
            onDismissRequest = { showUpgradeRequiredDialog = false },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("云端控制面需先更新到 V1.2", style = IOSType.headline) },
            text = {
                Text(
                    "当前连接的云端服务尚未启用网页版 Clash 邀请能力（web_clash_v2）。请先在 Cloud Shell 运行升级脚本更新控制面与节点管理程序，之后刷新即可使用免装 App 的 Clash 邀请流程。",
                    style = IOSType.footnote,
                    color = c.secondaryLabel
                )
            },
            confirmButton = {
                TextButton(onClick = { showUpgradeRequiredDialog = false; onRefresh() }) {
                    Text("刷新检查", color = c.blue, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showUpgradeRequiredDialog = false }) { Text("知道了", color = c.secondaryLabel) }
            }
        )
    }

    codeFlow?.let { flow ->
        key(connection, flow) {
            DeviceCodeDialog(flow, connection, nodes, state.members, onCode, onRecentCodes,
                onRefresh = onRefresh, dismiss = { codeFlow = null },
                advanced = {
                    codeFlow = null
                    if (flow.purpose == "self") showAddOwnerDeviceDialog = true
                    else { webClashTargetMember = flow.member; showWebClashInviteDialog = true }
                })
        }
    }

    if (showWebClashInviteDialog) {
        IOSWebClashInviteDialog(
            presetMember = webClashTargetMember,
            nodes = nodes,
            nodeAgentMap = nodeAgentMap,
            onDismiss = {
                showWebClashInviteDialog = false
                webClashTargetMember = null
            },
            onCreate = { req ->
                showWebClashInviteDialog = false
                webClashTargetMember = null
                onCreateInvite(req)
            }
        )
    }

    pendingCancelInvite?.let { inv ->
        AlertDialog(
            onDismissRequest = { pendingCancelInvite = null },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("取消此邀请？", style = IOSType.headline) },
            text = {
                Text(
                    "取消后，发送给「${inv.displayName}」的邀请链接与二维码将立即作废；如需再次邀请可随时重新生成。",
                    style = IOSType.footnote,
                    color = c.secondaryLabel
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val id = inv.inviteId
                    pendingCancelInvite = null
                    onCancelInvite(id)
                }) { Text("确认取消邀请", color = c.red, fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { pendingCancelInvite = null }) { Text("保留", color = c.blue) } }
        )
    }

    pendingWebApprove?.let { req ->
        val nodeNames = req.nodes.map { it.nodeAlias.ifBlank { it.nodeKey.substringAfterLast('/') } }
            .ifEmpty { req.nodeAliases.values.toList() }
            .ifEmpty { req.fingerprints.keys.map { it.substringAfterLast('/') } }
        AlertDialog(
            onDismissRequest = { pendingWebApprove = null },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("核对 8 位验证码后批准", style = IOSType.headline) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Surface(color = c.blue.copy(alpha = 0.10f), shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("请确认同学发来的 8 位验证码与此完全一致", style = IOSType.caption2, color = c.blue)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                req.verifyCodeDisplay.ifBlank { req.verifyCode },
                                fontFamily = FontFamily.Monospace,
                                fontSize = 26.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 2.sp,
                                color = c.blue
                            )
                        }
                    }
                    Text("成员：${req.memberName.ifBlank { req.memberId }}", style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold), color = c.label)
                    Text("设备：${req.deviceLabel}${if (req.platform.isNotBlank()) " (${req.platform})" else ""}", style = IOSType.footnote, color = c.secondaryLabel)
                    Text("节点：${nodeNames.joinToString("、")}", style = IOSType.footnote, color = c.secondaryLabel)
                    if (req.quotaSummary.isNotBlank()) {
                        Text("额度：${req.quotaSummary}", style = IOSType.footnote, color = c.secondaryLabel)
                    }
                    Text("批准后，系统将向托管节点下发公钥并实测回读确认，随后在 15 分钟导出窗口内允许同学导出 Clash 配置。", style = IOSType.caption, color = c.secondaryLabel)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val target = req
                    pendingWebApprove = null
                    onApproveWebClash(target)
                }) { Text("确认一致并批准", color = c.green, fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { pendingWebApprove = null }) { Text("暂不批准", color = c.secondaryLabel) } }
        )
    }

    pendingWebReject?.let { req ->
        var rejectReason by remember(req.requestId) { mutableStateOf("code_mismatch") }
        AlertDialog(
            onDismissRequest = { pendingWebReject = null },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("拒绝并作废此申请？", style = IOSType.headline) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "拒绝后「${req.deviceLabel}」（验证码 ${req.verifyCodeDisplay.ifBlank { req.verifyCode }}）的申请与临时密钥将立即作废。不会将成员拉黑，如需重试可重新发放邀请。",
                        style = IOSType.footnote,
                        color = c.secondaryLabel
                    )
                    Surface(color = c.card, shape = RoundedCornerShape(10.dp)) {
                        Column {
                            listOf(
                                "code_mismatch" to "验证码核对不一致",
                                "wrong_person" to "非本人或误点链接",
                                "scope_changed" to "需重新调整节点或额度"
                            ).forEachIndexed { idx, (code, label) ->
                                if (idx > 0) IOSDivider()
                                IOSRow(
                                    title = label,
                                    onClick = { rejectReason = code },
                                    trailing = {
                                        Icon(
                                            if (rejectReason == code) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                                            null,
                                            tint = if (rejectReason == code) c.red else c.tertiaryLabel
                                        )
                                    }
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val target = req
                    val r = rejectReason
                    pendingWebReject = null
                    onRejectGuestRequest(target, r)
                }) { Text("确认拒绝", color = c.red, fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { pendingWebReject = null }) { Text("取消", color = c.blue) } }
        )
    }

    if (showAddOwnerDeviceDialog) {
        IOSAddDeviceBindingDialog(
            title = "添加本人设备（5 分钟绑定码）",
            forOwner = true,
            members = emptyList(),
            nodes = nodes,
            defaultLabel = "雷神笔记本",
            onDismiss = { showAddOwnerDeviceDialog = false },
            onCreate = { req ->
                showAddOwnerDeviceDialog = false
                onCreateDeviceBinding(req)
            }
        )
    }

    if (showAddMemberDeviceDialog) {
        IOSAddDeviceBindingDialog(
            title = "为已有成员添加设备",
            forOwner = false,
            members = state.members.filter { !it.isOwner },
            nodes = nodes,
            defaultLabel = "新设备",
            onDismiss = { showAddMemberDeviceDialog = false },
            onCreate = { req ->
                showAddMemberDeviceDialog = false
                onCreateDeviceBinding(req)
            }
        )
    }

    if (showMigrationDialog) {
        IOSMigrationWizardDialog(
            inventory = state.migrationInventory,
            preview = state.migrationPreview,
            isLoading = state.isLoading,
            onDismiss = { showMigrationDialog = false },
            onPreview = onPreviewMigration,
            onApply = { ver, list -> onApplyMigration(ver, list) { showMigrationDialog = false } },
            onRollback = {
                onRollbackMigration()
                showMigrationDialog = false
            }
        )
    }

    if (showInviteDialog) {
        IOSInviteMemberDialog(
            nodes = nodes,
            onDismiss = { showInviteDialog = false },
            onCreate = { req ->
                showInviteDialog = false
                onCreateInvite(req)
            }
        )
    }

    renamingDevice?.let { dev ->
        var labelInput by remember(dev.deviceId) { mutableStateOf(dev.label) }
        AlertDialog(
            onDismissRequest = { renamingDevice = null },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("重命名设备", style = IOSType.headline) },
            text = {
                Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                    IOSTextFieldRow(label = "设备名称（如 手机、台式机、雷神笔记本）", value = labelInput, onValueChange = { labelInput = it })
                }
            },
            confirmButton = {
                TextButton(enabled = labelInput.isNotBlank(), onClick = {
                    val id = dev.deviceId
                    renamingDevice = null
                    onRenameDevice(id, labelInput.trim())
                }) { Text("保存", color = c.blue, fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { renamingDevice = null }) { Text("取消", color = c.secondaryLabel) } }
        )
    }

    if (showAgentDialog) {
        AlertDialog(
            onDismissRequest = { showAgentDialog = false },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("云主机最小管理程序", style = IOSType.headline) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("通过出站 HTTPS + Ed25519 通信，无需开放入站端口；受限助手剥离服务端私钥，首次接入默认只读认领模式。", style = IOSType.footnote, color = c.secondaryLabel)
                    nodes.forEach { nd ->
                        val st = nodeAgentMap[nd.nodeKey] ?: nd.agentStatus
                        Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("${nd.alias.ifBlank { nd.name }} · $st", style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    IOSTintedButton(text = "生成安装命令", onClick = { onBootstrapAgent(nd.nodeKey) }, modifier = Modifier.weight(1f))
                                    if (st == "observe_only") {
                                        IOSPrimaryButton(text = "启用白名单", color = c.green, onClick = { onEnableWhitelist(nd.nodeKey) }, modifier = Modifier.weight(1f))
                                    }
                                }
                            }
                        }
                    }
                    state.latestAgentBootstrap?.let { bs ->
                        Surface(color = c.blue.copy(alpha = 0.1f), shape = RoundedCornerShape(12.dp)) {
                            Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("10 分钟一次性安装命令：", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = c.blue)
                                Text(bs.installCommand, fontFamily = FontFamily.Monospace, style = IOSType.caption)
                                TextButton(onClick = { clipboard.setText(AnnotatedString(bs.installCommand)) }) { Text("复制命令", color = c.blue) }
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showAgentDialog = false }) { Text("完成", color = c.blue, fontWeight = FontWeight.SemiBold) } }
        )
    }

    pendingGrantConfirm?.let { (grant, act) ->
        val actName = mapOf("pause" to "暂停此节点授权", "resume" to "恢复此节点授权", "revoke" to "永久吊销此节点密钥")[act] ?: act
        AlertDialog(
            onDismissRequest = { pendingGrantConfirm = null },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("确认$actName？", style = IOSType.headline) },
            text = {
                Text(
                    "目标节点：${grant.nodeAlias.ifBlank { grant.nodeKey.substringAfterLast('/') }}（指纹 ${grant.shortFingerprint}）。仅影响该设备在此单一节点的连接，该设备在其他节点及其他设备完全不受影响。",
                    style = IOSType.footnote,
                    color = c.secondaryLabel
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val gid = grant.grantId
                    pendingGrantConfirm = null
                    onGrantAction(gid, act)
                }) { Text("确认执行", color = if (act == "resume") c.green else c.red, fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { pendingGrantConfirm = null }) { Text("取消", color = c.blue) } }
        )
    }

    pendingConfirmAction?.let { (mem, req) ->
        val actionTitle = mapOf(
            "kick_device" to "踢出单台设备",
            "kick_member" to "踢出整个成员",
            "delete_member" to "删除成员",
            "pause" to "暂停成员访问",
            "unpause" to "恢复成员访问",
            "blacklist" to "全局拉黑此成员",
            "unblacklist" to "解除黑名单",
            "report_lost_owner_device" to "挂失并吊销本人设备"
        )[req.action] ?: req.action
        val scopeDesc = if (req.nodeKeys.isEmpty()) "全部已授权节点" else req.nodeKeys.joinToString { it.substringAfterLast('/') }
        AlertDialog(
            onDismissRequest = { pendingConfirmAction = null },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("确认$actionTitle？", style = IOSType.headline) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("对象：${mem.displayName} · 范围：$scopeDesc", style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold))
                    when (req.action) {
                        "delete_member" -> Text("将从列表移除该成员，作废邀请码、绑定码和待审批申请，并撤销所有设备授权。离线节点联网后生效。历史用量和操作记录保留。", style = IOSType.footnote, color = c.secondaryLabel)
                        "kick_device" -> Text("将立即撤销该设备旧公钥，旧配置永久作废无法自动重连；其他设备与机主不受影响。", style = IOSType.footnote, color = c.secondaryLabel)
                        "blacklist" -> Text("将撤销该成员在所有节点的全部设备与邀请，拒绝再绑定；解除黑名单后旧密钥也不会复活。", style = IOSType.footnote, color = c.secondaryLabel)
                        "report_lost_owner_device" -> Text("请先确认您有另一台本人设备正常在线（或已签发新密钥），避免误锁自己。", style = IOSType.footnote, color = c.orange)
                        else -> Text("确认执行此操作？", style = IOSType.footnote, color = c.secondaryLabel)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val m = mem; val r = req; pendingConfirmAction = null
                    onMemberAction(m.memberId, r)
                }) { Text(if (req.action == "delete_member") "确认删除" else "确认执行", color = c.red, fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { pendingConfirmAction = null }) { Text("取消", color = c.blue) } }
        )
    }
}

@Composable
private fun IOSWebClashRequestItem(
    req: PendingGuestRequestDto,
    onApprove: () -> Unit,
    onReject: () -> Unit,
    onRetryNode: (String) -> Unit,
    onRevokeApprovedDevice: () -> Unit
) {
    val c = IOS.colors
    var showFingerprints by remember(req.requestId) { mutableStateOf(false) }

    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    "${req.memberName.ifBlank { "成员" }} · ${req.deviceLabel}",
                    style = IOSType.headline,
                    color = c.label
                )
                val meta = buildList {
                    if (req.platform.isNotBlank()) add(req.platform)
                    if (req.quotaSummary.isNotBlank()) add(req.quotaSummary)
                    if (req.memberExpiresUtc.isNotBlank()) add("有效至 ${req.memberExpiresUtc.take(10)}")
                }.joinToString(" · ")
                if (meta.isNotBlank()) {
                    Text(meta, style = IOSType.caption, color = c.secondaryLabel)
                }
            }
            val pill = when {
                req.status == "pending_approval" -> "待核验批准" to c.blue
                req.nodes.any { it.status == "offline" || it.status == "failed" || it.status == "agent_upgrade_required" || it.status == "read_only" } -> "部分节点异常" to c.orange
                req.nodes.any { it.status == "preparing" } -> "节点回读中" to c.indigo
                req.nodes.isNotEmpty() && req.nodes.all { it.connectedObserved } -> "已观察到连接" to c.green
                else -> "已生效·待连接" to c.green
            }
            IOSStatusPill(text = pill.first, color = pill.second)
        }

        if (req.status == "pending_approval") {
            Surface(color = c.blue.copy(alpha = 0.09f), shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(vertical = 10.dp, horizontal = 12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("8 位一次性核验码（请与同学口头/聊天核对）", style = IOSType.caption2, color = c.blue)
                    Spacer(Modifier.height(2.dp))
                    Text(
                        req.verifyCodeDisplay.ifBlank { req.verifyCode },
                        fontFamily = FontFamily.Monospace,
                        fontSize = 26.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 2.sp,
                        color = c.blue
                    )
                }
            }

            val nodeNames = req.nodes.map { it.nodeAlias.ifBlank { it.nodeKey.substringAfterLast('/') } }
                .ifEmpty { req.nodeAliases.values.toList() }
            if (nodeNames.isNotEmpty()) {
                Text("申请节点：${nodeNames.joinToString("、")}", style = IOSType.footnote, color = c.label)
            }

            Row(
                modifier = Modifier.clickable { showFingerprints = !showFingerprints }.padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Icon(
                    if (showFingerprints) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = c.secondaryLabel,
                    modifier = Modifier.size(16.dp)
                )
                Text(if (showFingerprints) "收起公钥指纹细节" else "查看每节点公钥短指纹", style = IOSType.caption, color = c.secondaryLabel)
            }
            if (showFingerprints) {
                Surface(color = c.background, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        req.fingerprints.forEach { (nk, fp) ->
                            val alias = req.nodeAliases[nk]?.ifBlank { nk.substringAfterLast('/') } ?: nk.substringAfterLast('/')
                            Text("$alias · 指纹 $fp", fontFamily = FontFamily.Monospace, style = IOSType.caption2, color = c.label)
                        }
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                IOSPrimaryButton(
                    text = "核对一致并批准",
                    color = c.green,
                    onClick = onApprove,
                    modifier = Modifier.weight(1.3f)
                )
                IOSTintedButton(
                    text = "拒绝",
                    tint = c.red,
                    onClick = onReject,
                    modifier = Modifier.weight(0.7f)
                )
            }
        } else {
            // Post-approval per-node live readiness & handshake tracking (C07, C18)
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                req.nodes.forEach { nd ->
                    val (label, tint) = when {
                        nd.status == "ready" && nd.connectedObserved -> "已观察到连接" to c.green
                        nd.status == "ready" -> "已生效·尚未观察到连接" to c.blue
                        nd.status == "preparing" -> "正在同步并回读校验" to c.indigo
                        nd.status == "agent_upgrade_required" -> "需升级节点管理程序 (V1.2)" to c.orange
                        nd.status == "offline" -> "节点离线" to c.orange
                        nd.status == "read_only" -> "只读模式未托管" to c.orange
                        nd.status == "revoked" -> "已撤销" to c.red
                        else -> "下发异常" to c.red
                    }
                    Surface(color = c.background, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    nd.nodeAlias.ifBlank { nd.nodeKey.substringAfterLast('/') },
                                    style = IOSType.footnote.copy(fontWeight = FontWeight.SemiBold),
                                    color = c.label
                                )
                                Text(label, style = IOSType.caption2.copy(fontWeight = FontWeight.SemiBold), color = tint)
                            }
                            if (nd.reason.isNotBlank()) {
                                Text(nd.reason, style = IOSType.caption2, color = c.secondaryLabel)
                            }
                            if (nd.canRetry && nd.nodeKey.isNotBlank()) {
                                Text(
                                    "重试此节点同步",
                                    style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold),
                                    color = c.orange,
                                    modifier = Modifier.clickable { onRetryNode(nd.nodeKey) }.padding(top = 2.dp)
                                )
                            }
                        }
                    }
                }
            }
            if (req.approvedDeviceId.isNotBlank()) {
                IOSTintedButton(
                    text = "撤销本设备（立即作废）",
                    tint = c.red,
                    onClick = onRevokeApprovedDevice,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }
}

@Composable
private fun IOSWebClashInviteDialog(
    presetMember: MemberDto?,
    nodes: List<NodeSummaryDto>,
    nodeAgentMap: Map<String, String>,
    onDismiss: () -> Unit,
    onCreate: (CreateInviteRequestDto) -> Unit
) {
    val c = IOS.colors
    val isExisting = presetMember != null
    var name by remember(presetMember?.memberId) { mutableStateOf(presetMember?.displayName.orEmpty()) }
    var quotaGB by remember(presetMember?.memberId) {
        val existingBytes = ByteUnits.parseWireBytes(presetMember?.quotaLimitBytes.orEmpty())
        mutableStateOf(
            if (isExisting && existingBytes > 0L) (existingBytes / 1_000_000_000L).coerceAtLeast(1L).toString()
            else "20"
        )
    }
    var unlimited by remember(presetMember?.memberId) { mutableStateOf(presetMember?.quotaUnlimited ?: false) }
    var quotaMode by remember(presetMember?.memberId) { mutableStateOf(presetMember?.quotaMode?.ifBlank { "auto_pause" } ?: "auto_pause") }
    var deviceLimit by remember(presetMember?.memberId) { mutableStateOf(presetMember?.deviceLimit?.coerceIn(1, 5) ?: 2) }
    var expireDays by remember(presetMember?.memberId) { mutableStateOf("") }
    var supersedePrevious by remember(presetMember?.memberId) { mutableStateOf(isExisting) }
    var showAdvanced by remember { mutableStateOf(false) }

    // PRD §4.1: New guest nodes MUST start UNCHECKED (strictly forbids default all-nodes!).
    // Existing member inherits their current allowedNodes.
    val selected = remember(presetMember?.memberId, nodes) {
        mutableStateMapOf<String, Boolean>().apply {
            val allowed = presetMember?.allowedNodes?.toSet().orEmpty()
            nodes.forEach { nd ->
                put(nd.nodeKey, if (isExisting) allowed.contains(nd.nodeKey) else false)
            }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = c.alertBackground,
        shape = RoundedCornerShape(16.dp),
        title = {
            Text(
                if (isExisting) "为「${presetMember?.displayName}」发 Clash 邀请" else "发 Clash 邀请（免装 App）",
                style = IOSType.headline
            )
        },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                    Column {
                        if (!isExisting) {
                            IOSTextFieldRow(label = "同学/成员备注名", value = name, onValueChange = { name = it }, placeholder = "例如 同学小周")
                            IOSDivider()
                        }
                        Box(Modifier.padding(horizontal = 14.dp, vertical = 8.dp)) {
                            Text(
                                if (isExisting) "选择本次允许的节点" else "请手动勾选要开放的节点（默认不选）",
                                style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold),
                                color = c.secondaryLabel
                            )
                        }
                        nodes.forEachIndexed { idx, nd ->
                            if (idx > 0) IOSDivider()
                            val chk = selected[nd.nodeKey] == true
                            val agSt = nodeAgentMap[nd.nodeKey] ?: nd.agentStatus
                            val (statusText, statusColor) = when {
                                nd.state.isNotBlank() && !nd.state.equals("RUNNING", ignoreCase = true) ->
                                    "已停机（不会自动开机）" to c.red
                                agSt == "online" -> "托管在线 · 可立即生效" to c.green
                                agSt == "observe_only" -> "只读模式（需先开启托管）" to c.orange
                                agSt == "not_installed" -> "未安装管理程序" to c.orange
                                else -> "管理程序离线 ($agSt)" to c.orange
                            }
                            IOSRow(
                                title = nd.alias.ifBlank { nd.name },
                                subtitle = statusText,
                                onClick = { selected[nd.nodeKey] = !chk },
                                trailing = {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Box(Modifier.size(8.dp).clip(CircleShape).background(statusColor))
                                        Icon(
                                            if (chk) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                                            null,
                                            tint = if (chk) c.green else c.tertiaryLabel
                                        )
                                    }
                                }
                            )
                        }
                        if (!isExisting) {
                            IOSDivider()
                            IOSRow(title = "个人不限量", trailing = { IOSSwitch(checked = unlimited, onCheckedChange = { unlimited = it }) })
                            if (!unlimited) {
                                IOSDivider()
                                IOSTextFieldRow(label = "个人月额度 (GB)", value = quotaGB, onValueChange = { quotaGB = it }, placeholder = "20")
                            }
                        }
                    }
                }

                // Collapsible Advanced Settings
                Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                    Column {
                        IOSRow(
                            title = "高级选项（设备数 / 有效期 / 覆盖旧邀请）",
                            onClick = { showAdvanced = !showAdvanced },
                            trailing = {
                                Icon(
                                    if (showAdvanced) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    null,
                                    tint = c.secondaryLabel
                                )
                            }
                        )
                        if (showAdvanced) {
                            if (!isExisting) {
                                IOSDivider()
                                Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text("允许设备台数上限", style = IOSType.caption, color = c.secondaryLabel)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        listOf(1, 2, 3, 5).forEach { n ->
                                            val sel = deviceLimit == n
                                            Box(
                                                modifier = Modifier
                                                    .clip(CircleShape)
                                                    .background(if (sel) c.blue else c.fill)
                                                    .clickable { deviceLimit = n }
                                                    .padding(horizontal = 12.dp, vertical = 5.dp)
                                            ) {
                                                Text("${n}台", style = IOSType.caption, color = if (sel) Color.White else c.label)
                                            }
                                        }
                                    }
                                }
                                if (!unlimited) {
                                    IOSDivider()
                                    Box(Modifier.padding(10.dp)) {
                                        IOSSegmentedControl(
                                            options = listOf("auto_pause" to "超额暂停此人", "alert_only" to "仅提醒"),
                                            selected = quotaMode,
                                            onSelect = { quotaMode = it }
                                        )
                                    }
                                }
                                IOSDivider()
                                IOSTextFieldRow(
                                    label = "成员使用有效期（天，留空长期有效）",
                                    value = expireDays,
                                    onValueChange = { expireDays = it.filter { ch -> ch.isDigit() } },
                                    placeholder = "例如 30"
                                )
                            }
                            if (isExisting) {
                                IOSDivider()
                                IOSRow(
                                    title = "覆盖该成员未使用的旧邀请",
                                    subtitle = "开启后之前未点开的旧链接立即作废",
                                    trailing = { IOSSwitch(checked = supersedePrevious, onCheckedChange = { supersedePrevious = it }) }
                                )
                            }
                        }
                    }
                }

                Text(
                    "邀请链接仅 10 分钟单次有效（独立于成员使用有效期）。同学在浏览器本地生成私钥，核对 8 位验证码并批准后方可导出 Clash 配置；超额绝不停止整台服务器。",
                    style = IOSType.caption,
                    color = c.secondaryLabel
                )
            }
        },
        confirmButton = {
            val pickedNodes = nodes.map { it.nodeKey }.filter { selected[it] == true }
            TextButton(
                enabled = name.isNotBlank() && pickedNodes.isNotEmpty(),
                onClick = {
                    val bytes = if (unlimited) 0L else ByteUnits.parseQuotaBytes(quotaGB, DisplayUnit.GB).getOrDefault(20_000_000_000L)
                    val expUtc = expireDays.toLongOrNull()?.takeIf { it > 0L }?.let { days ->
                        Instant.now().plus(days, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS).toString()
                    }.orEmpty()
                    onCreate(
                        CreateInviteRequestDto(
                            memberId = presetMember?.memberId.orEmpty(),
                            displayName = name.trim(),
                            allowedNodes = pickedNodes,
                            deviceLimit = deviceLimit,
                            quotaUnlimited = unlimited,
                            quotaLimitBytes = bytes.toString(),
                            quotaDisplayUnit = "GB",
                            quotaDirection = "server_tx",
                            quotaMode = quotaMode,
                            memberExpiresUtc = expUtc,
                            inviteTtlMinutes = 10,
                            mode = "web_clash",
                            supersedePrevious = supersedePrevious
                        )
                    )
                }
            ) { Text("生成 Clash 邀请", color = c.green, fontWeight = FontWeight.Bold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消", color = c.secondaryLabel) } }
    )
}

@Composable
private fun IOSMemberCard(
    supportsCode: Boolean,
    member: MemberDto,
    awaitingApproval: Boolean,
    unit: DisplayUnit,
    nodeAgentMap: Map<String, String>,
    onRequestAction: (MemberActionRequestDto) -> Unit,
    onRequestGrantAction: (PeerGrantDto, String) -> Unit,
    onRequestRenameDevice: (MemberDeviceDto) -> Unit,
    onRequestWebClashInvite: () -> Unit
) {
    val c = IOS.colors
    var expanded by remember { mutableStateOf(member.isOwner) }
    val used = ByteUnits.parseWireBytes(member.periodUsedBytes)
    val lim = ByteUnits.parseWireBytes(member.quotaLimitBytes)
    val statusColor = when (member.status) {
        "whitelist" -> c.green
        "blacklisted" -> c.red
        else -> c.orange
    }
    val statusLabel = when (member.status) {
        "pending" -> if (awaitingApproval) "待审批" else "待注册"
        "revoked" -> "已撤销"
        "expired" -> "已过期"
        "whitelist" -> "白名单"
        "blacklisted" -> "黑名单"
        "paused" -> "已暂停"
        "quota_locked" -> "个人超额锁"
        else -> member.status
    }

    IOSCard(onClick = { expanded = !expanded }) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            IOSIconBadge(
                icon = if (member.isOwner) Icons.Rounded.VerifiedUser else Icons.Rounded.Person,
                tintColor = if (member.isOwner) c.blue else statusColor,
                size = 38.dp
            )
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(member.displayName, style = IOSType.headline, color = c.label)
                    if (member.isOwner) {
                        Text("本人", style = IOSType.caption2.copy(fontWeight = FontWeight.SemiBold), color = c.blue, modifier = Modifier.clip(CircleShape).background(c.blue.copy(alpha = 0.12f)).padding(horizontal = 6.dp, vertical = 2.dp))
                    }
                }
                Text("设备 ${member.deviceCount}/${member.deviceLimit} · ${member.activityLabel}", style = IOSType.caption, color = c.secondaryLabel)
            }
            IOSStatusPill(text = statusLabel, color = statusColor)
        }

        Spacer(Modifier.height(10.dp))
        val quotaText = if (member.quotaUnlimited || lim <= 0L) {
            "本月已用 ${ByteUnits.formatDisplayHonest(used, unit)} · 不限量"
        } else {
            "本月已用 ${ByteUnits.formatDisplayHonest(used, unit)} / ${ByteUnits.formatDisplay(lim, unit)}"
        }
        Text(quotaText, style = IOSType.footnote, color = c.secondaryLabel)
        if (!member.quotaUnlimited && lim > 0L) {
            Spacer(Modifier.height(6.dp))
            val prog = (used.toDouble() / lim.toDouble()).toFloat().coerceIn(0f, 1f)
            IOSQuotaBar(progress = prog, barColor = if (used >= lim) c.red else c.blue)
        }

        if (member.multiSourceHint) {
            Spacer(Modifier.height(8.dp))
            Text("⚠ 风险提示：短时多次切换来源（可能存在配置共享或移动网络切换，不会自动拉黑）", style = IOSType.caption, color = c.orange)
        }

        if (expanded) {
            Spacer(Modifier.height(12.dp))
            HorizontalDivider(thickness = 0.5.dp, color = c.separator.copy(alpha = 0.45f))
            Spacer(Modifier.height(10.dp))
            member.devices.forEach { dev ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 10.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(c.background)
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(dev.label, style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold), color = c.label)
                            if (dev.platform.isNotBlank()) {
                                Text(dev.platform, style = IOSType.caption2, color = c.secondaryLabel)
                            }
                            Icon(
                                Icons.Rounded.Edit,
                                contentDescription = "重命名设备",
                                tint = c.blue,
                                modifier = Modifier.size(15.dp).clickable { onRequestRenameDevice(dev) }
                            )
                        }
                        Text("${ByteUnits.formatDisplayHonest(ByteUnits.parseWireBytes(dev.periodUsedBytes), unit)} · ${dev.activityLabel}", style = IOSType.caption2, color = c.secondaryLabel)
                    }

                    // Per-node grant level (V1.1 B08 + B10 read-only agent guard + V1.2 C18 honest connection state)
                    dev.grants.forEach { g ->
                        val agStatus = nodeAgentMap[g.nodeKey] ?: "unknown"
                        val canEnforce = agStatus == "online"
                        Surface(color = c.card, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        "${g.nodeAlias.ifBlank { g.nodeKey.substringAfterLast('/') }} · ${g.shortFingerprint}",
                                        fontFamily = FontFamily.Monospace,
                                        style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold),
                                        color = c.label
                                    )
                                    Text(
                                        "${g.status} · ${g.tunnelIp}",
                                        fontFamily = FontFamily.Monospace,
                                        style = IOSType.caption2,
                                        color = if (g.status == "active") c.green else if (g.status == "revoked") c.red else c.orange
                                    )
                                }
                                if (g.status == "active") {
                                    val liveLabel = when {
                                        g.connectedObserved -> "已观察到连接" to c.green
                                        g.verifiedLive -> "已生效 · 尚未观察到连接" to c.blue
                                        else -> null
                                    }
                                    liveLabel?.let { (txt, tint) ->
                                        Text(txt, style = IOSType.caption2.copy(fontWeight = FontWeight.Medium), color = tint)
                                    }
                                }
                                if (g.status == "active" || g.status == "paused") {
                                    if (!canEnforce) {
                                        Text("节点管理程序当前为 $agStatus（只读/未就绪），暂不可执行单节点踢人", style = IOSType.caption2, color = c.orange)
                                    } else {
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            if (g.status == "active") {
                                                Text("暂停节点", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = c.orange, modifier = Modifier.clickable { onRequestGrantAction(g, "pause") }.padding(vertical = 2.dp, horizontal = 4.dp))
                                            } else {
                                                Text("恢复节点", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = c.green, modifier = Modifier.clickable { onRequestGrantAction(g, "resume") }.padding(vertical = 2.dp, horizontal = 4.dp))
                                            }
                                            Text("仅吊销此节点", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = c.red, modifier = Modifier.clickable { onRequestGrantAction(g, "revoke") }.padding(vertical = 2.dp, horizontal = 4.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (dev.status == "active" || dev.status == "paused") {
                        Spacer(Modifier.height(2.dp))
                        if (member.isOwner) {
                            IOSTintedButton(
                                text = "挂失此本人设备（吊销全部节点）",
                                tint = c.orange,
                                onClick = { onRequestAction(MemberActionRequestDto(action = "report_lost_owner_device", deviceId = dev.deviceId)) },
                                modifier = Modifier.fillMaxWidth()
                            )
                        } else {
                            IOSTintedButton(
                                text = "踢出此设备（全部节点）",
                                tint = c.red,
                                onClick = { onRequestAction(MemberActionRequestDto(action = "kick_device", deviceId = dev.deviceId)) },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }
            }

            if (member.isOwner && supportsCode) {
                IOSTintedButton(text = "添加本人设备", onClick = onRequestWebClashInvite, modifier = Modifier.fillMaxWidth())
            }
            if (!member.isOwner) {
                if (member.status != "blacklisted") {
                    IOSTintedButton(
                        text = if (supportsCode) "添加设备 · 生成邀请码" else "发 Clash 邀请（为此成员添设备）",
                        icon = Icons.Rounded.QrCode2,
                        tint = c.green,
                        onClick = onRequestWebClashInvite,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))
                }
                if (member.status != "pending") {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        when (member.status) {
                            "paused" -> IOSPrimaryButton(text = "恢复访问", color = c.green, onClick = { onRequestAction(MemberActionRequestDto(action = "unpause")) }, modifier = Modifier.weight(1f))
                            "blacklisted" -> IOSPrimaryButton(text = "解除黑名单", color = c.blue, onClick = { onRequestAction(MemberActionRequestDto(action = "unblacklist")) }, modifier = Modifier.weight(1f))
                            else -> {
                                IOSTintedButton(text = "暂停 1h", tint = c.orange, onClick = { onRequestAction(MemberActionRequestDto(action = "pause", pauseMinutes = 60)) }, modifier = Modifier.weight(1f))
                                IOSTintedButton(text = "踢出成员", tint = c.red, onClick = { onRequestAction(MemberActionRequestDto(action = "kick_member")) }, modifier = Modifier.weight(1f))
                                IOSPrimaryButton(text = "拉黑", color = c.red, onClick = { onRequestAction(MemberActionRequestDto(action = "blacklist")) }, modifier = Modifier.weight(1f))
                            }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                }
                IOSTintedButton(
                    text = "删除成员", icon = Icons.Rounded.Delete, tint = c.red,
                    onClick = { onRequestAction(MemberActionRequestDto(action = "delete_member", confirmed = true)) },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }
}

@Composable
private fun IOSAddDeviceBindingDialog(
    title: String,
    forOwner: Boolean,
    members: List<MemberDto>,
    nodes: List<NodeSummaryDto>,
    defaultLabel: String,
    onDismiss: () -> Unit,
    onCreate: (CreateDeviceBindingRequestDto) -> Unit
) {
    val c = IOS.colors
    var targetMemberId by remember { mutableStateOf(members.firstOrNull()?.memberId ?: "") }
    var deviceLabel by remember { mutableStateOf(defaultLabel) }
    var platform by remember { mutableStateOf("windows") }
    val selectedNodes = remember(nodes) { mutableStateMapOf<String, Boolean>().apply { nodes.forEach { put(it.nodeKey, true) } } }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = c.alertBackground,
        shape = RoundedCornerShape(16.dp),
        title = { Text(title, style = IOSType.headline) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                    Column {
                        if (!forOwner && members.isNotEmpty()) {
                            members.forEachIndexed { idx, m ->
                                if (idx > 0) IOSDivider()
                                val sel = targetMemberId == m.memberId
                                IOSRow(
                                    title = m.displayName,
                                    onClick = { targetMemberId = m.memberId },
                                    trailing = { Icon(if (sel) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked, null, tint = if (sel) c.blue else c.tertiaryLabel) }
                                )
                            }
                            IOSDivider()
                        }
                        IOSTextFieldRow(label = "新设备名称", value = deviceLabel, onValueChange = { deviceLabel = it }, placeholder = "例如 雷神笔记本")
                        IOSDivider()
                        Box(Modifier.padding(10.dp)) {
                            IOSSegmentedControl(
                                options = listOf("windows" to "Windows", "macos" to "macOS", "android" to "Android", "ios" to "iOS"),
                                selected = platform,
                                onSelect = { platform = it }
                            )
                        }
                        IOSDivider()
                        nodes.forEachIndexed { idx, nd ->
                            if (idx > 0) IOSDivider()
                            val chk = selectedNodes[nd.nodeKey] == true
                            IOSRow(
                                title = nd.alias.ifBlank { nd.name },
                                subtitle = nd.zone,
                                onClick = { selectedNodes[nd.nodeKey] = !chk },
                                trailing = { Icon(if (chk) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked, null, tint = if (chk) c.blue else c.tertiaryLabel) }
                            )
                        }
                    }
                }
                Text("绑定码 5 分钟内有效、单次使用；电脑端将在本地为每个节点生成独立私钥，私钥绝不上传。", style = IOSType.caption, color = c.secondaryLabel)
            }
        },
        confirmButton = {
            val picked = nodes.map { it.nodeKey }.filter { selectedNodes[it] == true }
            TextButton(
                enabled = deviceLabel.isNotBlank() && picked.isNotEmpty() && (forOwner || targetMemberId.isNotBlank()),
                onClick = {
                    onCreate(
                        CreateDeviceBindingRequestDto(
                            targetMemberId = if (forOwner) "" else targetMemberId,
                            forOwner = forOwner,
                            deviceLabel = deviceLabel.trim(),
                            platform = platform,
                            allowedNodes = picked,
                            bindingTtlMinutes = 5
                        )
                    )
                }
            ) { Text("生成绑定码", color = c.blue, fontWeight = FontWeight.Bold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消", color = c.secondaryLabel) } }
    )
}

@Composable
private fun IOSMigrationWizardDialog(
    inventory: MigrationInventoryResponseDto?,
    preview: MigrationPreviewResponseDto?,
    isLoading: Boolean,
    onDismiss: () -> Unit,
    onPreview: (List<ClaimAssignmentItemDto>) -> Unit,
    onApply: (previewVersion: Long, List<ClaimAssignmentItemDto>) -> Unit,
    onRollback: () -> Unit
) {
    val c = IOS.colors
    val candidates = inventory?.candidates.orEmpty()
    // Default quick assignment: pair candidates per node into "手机" / "台式机"
    val labelMap = remember(candidates) {
        mutableStateMapOf<String, String>().apply {
            val perNodeIndex = mutableMapOf<String, Int>()
            candidates.forEach { cand ->
                val key = cand.grantId.ifBlank { "${cand.nodeKey}|${cand.publicKey}" }
                val n = (perNodeIndex[cand.nodeKey] ?: 0) + 1
                perNodeIndex[cand.nodeKey] = n
                put(key, if (n == 1) "手机" else if (n == 2) "台式机" else "设备-$n")
            }
        }
    }

    fun buildAssignments(): List<ClaimAssignmentItemDto> = candidates.map { cand ->
        val key = cand.grantId.ifBlank { "${cand.nodeKey}|${cand.publicKey}" }
        val devLab = labelMap[key]?.trim()?.ifBlank { "本人设备" } ?: "本人设备"
        ClaimAssignmentItemDto(
            grantId = cand.grantId,
            publicKey = cand.publicKey,
            nodeKey = cand.nodeKey,
            targetIsOwner = true,
            targetDeviceLabel = devLab,
            platform = if (devLab.contains("手机")) "android" else "windows"
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = c.alertBackground,
        shape = RoundedCornerShape(16.dp),
        title = { Text("既有设备归并向导", style = IOSType.headline) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("将多个旧对端归并到唯一「机主本人」下的逻辑设备（如 手机、台式机）。仅整理控制面元数据，绝不改动或中断服务器当前 WireGuard 连接。", style = IOSType.caption, color = c.secondaryLabel)
                if (candidates.isEmpty()) {
                    Text("当前没有待整理的既有对端记录。", style = IOSType.footnote, color = c.secondaryLabel)
                } else {
                    candidates.forEach { cand ->
                        val key = cand.grantId.ifBlank { "${cand.nodeKey}|${cand.publicKey}" }
                        val cur = labelMap[key] ?: "手机"
                        Surface(color = c.card, shape = RoundedCornerShape(10.dp)) {
                            Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("${cand.nodeAlias.ifBlank { cand.nodeKey.substringAfterLast('/') }} · 指纹 ${cand.shortFingerprint} · ${cand.tunnelIp}", fontFamily = FontFamily.Monospace, style = IOSType.caption, color = c.label)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("手机", "台式机", "笔记本").forEach { preset ->
                                        val sel = cur == preset
                                        Box(
                                            modifier = Modifier
                                                .clip(CircleShape)
                                                .background(if (sel) c.blue else c.fill)
                                                .clickable { labelMap[key] = preset }
                                                .padding(horizontal = 10.dp, vertical = 4.dp)
                                        ) {
                                            Text(preset, style = IOSType.caption2, color = if (sel) Color.White else c.label)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                preview?.let { pv ->
                    Surface(color = if (pv.valid) c.green.copy(alpha = 0.12f) else c.red.copy(alpha = 0.12f), shape = RoundedCornerShape(10.dp)) {
                        Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(if (pv.valid) "预览通过（绝不改动运行中 WireGuard）" else "存在冲突，请调整设备归属", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = if (pv.valid) c.green else c.red)
                            Text(pv.summaryText, style = IOSType.caption, color = c.label)
                            pv.conflicts.forEach { cf ->
                                Text("• ${cf.reason}", style = IOSType.caption2, color = c.red)
                            }
                        }
                    }
                }

                if (inventory?.canRollback == true) {
                    IOSTintedButton(text = "回滚上次归并（保留已吊销状态）", tint = c.orange, onClick = onRollback, modifier = Modifier.fillMaxWidth())
                }
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                TextButton(enabled = candidates.isNotEmpty() && !isLoading, onClick = { onPreview(buildAssignments()) }) {
                    Text("1. 预览", color = c.indigo, fontWeight = FontWeight.SemiBold)
                }
                TextButton(
                    enabled = preview != null && preview.valid && !isLoading,
                    onClick = { onApply(preview!!.previewVersion, buildAssignments()) }
                ) {
                    Text("2. 确认归并", color = c.blue, fontWeight = FontWeight.Bold)
                }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("关闭", color = c.secondaryLabel) } }
    )
}

@Composable
private fun IOSInviteMemberDialog(
    nodes: List<NodeSummaryDto>,
    onDismiss: () -> Unit,
    onCreate: (CreateInviteRequestDto) -> Unit
) {
    val c = IOS.colors
    var name by remember { mutableStateOf("") }
    var quotaGB by remember { mutableStateOf("20") }
    var unlimited by remember { mutableStateOf(false) }
    var quotaMode by remember { mutableStateOf("auto_pause") }
    val selected = remember(nodes) { mutableStateMapOf<String, Boolean>().apply { nodes.forEach { put(it.nodeKey, true) } } }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = c.alertBackground,
        shape = RoundedCornerShape(16.dp),
        title = { Text("邀请新成员（旧版 10 分钟 JSON 码）", style = IOSType.headline) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                    Column {
                        IOSTextFieldRow(label = "成员备注名", value = name, onValueChange = { name = it }, placeholder = "例如 同学小周")
                        IOSDivider()
                        nodes.forEachIndexed { idx, nd ->
                            if (idx > 0) IOSDivider()
                            val chk = selected[nd.nodeKey] == true
                            IOSRow(
                                title = nd.alias.ifBlank { nd.name },
                                onClick = { selected[nd.nodeKey] = !chk },
                                trailing = { Icon(if (chk) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked, null, tint = if (chk) c.blue else c.tertiaryLabel) }
                            )
                        }
                        IOSDivider()
                        IOSRow(title = "个人不限量", trailing = { IOSSwitch(checked = unlimited, onCheckedChange = { unlimited = it }) })
                        if (!unlimited) {
                            IOSDivider()
                            IOSTextFieldRow(label = "个人月额度 (GB)", value = quotaGB, onValueChange = { quotaGB = it }, placeholder = "20")
                            IOSDivider()
                            Box(Modifier.padding(10.dp)) {
                                IOSSegmentedControl(
                                    options = listOf("auto_pause" to "超额暂停此人", "alert_only" to "仅提醒"),
                                    selected = quotaMode,
                                    onSelect = { quotaMode = it }
                                )
                            }
                        }
                    }
                }
                Text("成员超额绝不停止整台服务器，机主与其他成员继续正常运行。", style = IOSType.caption, color = c.secondaryLabel)
            }
        },
        confirmButton = {
            val pickedNodes = nodes.map { it.nodeKey }.filter { selected[it] == true }
            TextButton(
                enabled = name.isNotBlank() && pickedNodes.isNotEmpty(),
                onClick = {
                    val bytes = if (unlimited) 0L else ByteUnits.parseQuotaBytes(quotaGB, DisplayUnit.GB).getOrDefault(20_000_000_000L)
                    onCreate(
                        CreateInviteRequestDto(
                            displayName = name.trim(),
                            allowedNodes = pickedNodes,
                            deviceLimit = 2,
                            quotaUnlimited = unlimited,
                            quotaLimitBytes = bytes.toString(),
                            quotaDisplayUnit = "GB",
                            quotaDirection = "server_tx",
                            quotaMode = quotaMode
                        )
                    )
                }
            ) { Text("生成邀请码", color = c.blue, fontWeight = FontWeight.Bold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消", color = c.secondaryLabel) } }
    )
}
