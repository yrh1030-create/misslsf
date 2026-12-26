package dev.misslsf.app.ui

import android.app.Application
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.misslsf.app.core.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import java.time.Instant
import java.util.TimeZone

data class AppUiState(
    val accounts: List<AccountProfile> = emptyList(),
    val activeAccount: AccountProfile? = null,
    val displayUnit: DisplayUnit = DisplayUnit.GB,
    val dashboard: DashboardResponseDto? = null,
    val unifiedHealth: UnifiedHealthResponseDto? = null,
    val lastLocalSyncUtc: String = "",
    val isLoading: Boolean = false,
    val isOffline: Boolean = false,
    val errorMessage: String? = null,
    val toastMessage: String? = null,

    // Onboarding / discovery
    val discoveredInstances: List<DiscoveredInstanceDto> = emptyList(),
    val showNodeDiscovery: Boolean = false,

    // Node detail (isolated loading & error state so failures NEVER spin forever!)
    val nodeDetailNodeKey: String = "",
    val nodeDetail: NodeDetailResponseDto? = null,
    val nodeDetailLoading: Boolean = false,
    val nodeDetailError: String? = null,
    val nodeTrends: NodeTrendsResponseDto? = null,
    val nodeTrendsError: String? = null,
    val trendGranularity: String = "day",

    // Traffic Reconcile ("Why numbers differ")
    val reconcile: TrafficReconcileResponseDto? = null,
    val reconcileLoading: Boolean = false,
    val reconcileError: String? = null,

    // Policy preview
    val policyPreview: PolicyPreviewResponseDto? = null,

    // Members, V1.1 Migration & Device Onboarding
    val members: List<MemberDto> = emptyList(),
    val guestRequests: List<PendingGuestRequestDto> = emptyList(),
    val observedPeers: List<ObservedPeerDto> = emptyList(),
    val latestInvite: InviteDto? = null,
    val latestDeviceBinding: DeviceBindingResponseDto? = null,
    val latestAgentBootstrap: NodeAgentBootstrapResponseDto? = null,
    val migrationInventory: MigrationInventoryResponseDto? = null,
    val migrationPreview: MigrationPreviewResponseDto? = null,

    // Audit & Settings
    val events: List<AuditEventDto> = emptyList(),
    val notificationSettings: NotificationSettingsDto = NotificationSettingsDto(),
    val lastTestDelivery: DeliveryResultDto? = null,
    val creditReminder: CreditReminderDto = CreditReminderDto(),
    val devices: List<DeviceSummaryDto> = emptyList(),
    val latestPairingSession: PairingSessionCreateResponseDto? = null,
    val billingLinks: BillingLinksResponseDto? = null,
    val healthCheck: HealthResponseDto? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val store = AccountStore(application)
    private val api = ApiClient(store)

    private val _state = MutableStateFlow(AppUiState())
    val state: StateFlow<AppUiState> = _state.asStateFlow()

    init {
        // Keep in-memory AccountProfile strictly synchronized whenever ApiClient auto-refreshes tokens
        api.onTokensUpdated = { updated ->
            _state.update { st ->
                val newList = st.accounts.map { if (it.connectionId == updated.connectionId) updated else it }
                val newActive = if (st.activeAccount?.connectionId == updated.connectionId) updated else st.activeAccount
                st.copy(accounts = newList, activeAccount = newActive)
            }
        }
        loadAccountsFromStore()
    }

    private fun loadAccountsFromStore() {
        val accounts = store.listAccounts()
        val activeId = store.getActiveAccountId()
        val active = accounts.firstOrNull { it.connectionId == activeId } ?: accounts.firstOrNull()
        _state.update { it.copy(accounts = accounts, activeAccount = active) }
        if (active != null) {
            switchAccount(active)
        }
        store.storageNotice?.let { notice -> _state.update { it.copy(errorMessage = notice) } }
    }

    fun clearToast() = _state.update { it.copy(toastMessage = null) }
    fun clearError() = _state.update { it.copy(errorMessage = null) }
    fun setDisplayUnit(u: DisplayUnit) = _state.update { it.copy(displayUnit = u) }

    fun enterDemoMode() {
        val demo = AccountStore.DEMO_PROFILE
        store.saveAccount(demo)
        _state.update { it.copy(accounts = store.listAccounts()) }
        switchAccount(demo)
    }

    fun switchAccount(target: AccountProfile) {
        val freshTarget = if (target.isDemo) target else (store.getAccount(target.connectionId) ?: target)
        store.setActiveAccountId(freshTarget.connectionId)
        _state.update {
            it.copy(
                activeAccount = freshTarget,
                dashboard = null,
                unifiedHealth = null,
                nodeDetailNodeKey = "",
                nodeDetail = null,
                nodeDetailLoading = false,
                nodeDetailError = null,
                nodeTrends = null,
                nodeTrendsError = null,
                reconcile = null,
                reconcileError = null,
                members = emptyList(),
                guestRequests = emptyList(),
                observedPeers = emptyList(),
                migrationInventory = null,
                migrationPreview = null,
                latestDeviceBinding = null,
                events = emptyList(),
                devices = emptyList(),
                billingLinks = null,
                healthCheck = null,
                policyPreview = null,
                latestInvite = null,
                latestAgentBootstrap = null,
                latestPairingSession = null,
                isOffline = false,
                errorMessage = null
            )
        }
        if (freshTarget.isDemo) {
            _state.update {
                it.copy(
                    dashboard = DemoRepository.buildDashboard(),
                    members = DemoRepository.buildMembers(),
                    events = DemoRepository.buildAuditEvents(),
                    lastLocalSyncUtc = Instant.now().toString(),
                    unifiedHealth = UnifiedHealthResponseDto(
                        status = "healthy",
                        protectionStatus = "partial",
                        protectionSummary = "演示模式：仅本地模拟数据",
                        apiVersion = "1.1.0",
                        projectId = "demo-project-sandbox",
                        controlService = HealthComponentStatusDto("healthy", "本地演示服务"),
                        cloudScheduler = HealthComponentStatusDto("healthy", "每分钟巡检（演示）"),
                        notificationChannel = HealthComponentStatusDto("untested", "演示模式未开启外部邮件")
                    ),
                    notificationSettings = NotificationSettingsDto(
                        emailEnabled = false,
                        emailProvider = "gmail",
                        smtpHost = "smtp.gmail.com",
                        smtpPort = 587
                    ),
                    billingLinks = BillingLinksResponseDto(
                        projectId = "demo-project-sandbox",
                        costReportUrl = "https://console.cloud.google.com/billing/reports",
                        budgetsUrl = "https://console.cloud.google.com/billing/budgets",
                        creditsUrl = "https://console.cloud.google.com/billing/credits",
                        disclaimer = "演示模式：未接入真实账单权限时不展示虚构的 0 元金额。"
                    )
                )
            }
            return
        }
        store.loadCachedDashboard(freshTarget.connectionId)?.let { cached ->
            _state.update { it.copy(dashboard = cached) }
        }
        refreshDashboard(triggerCloudSync = false)
    }

    fun pairAndBindAccount(endpoint: String, pairingCode: String, label: String, onPaired: () -> Unit) {
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val deviceName = "${Build.MANUFACTURER} ${Build.MODEL}".trim()
                val kp = WireGuardLocal.generateKeypair()
                val resp = api.pairDevice(
                    endpoint = endpoint.trim(),
                    body = PairDeviceRequestDto(
                        pairingCode = pairingCode.trim(),
                        deviceName = deviceName.ifBlank { "Android Device" },
                        devicePublicKey = kp.publicKeyBase64
                    )
                )
                val profile = AccountProfile(
                    connectionId = resp.connectionId,
                    label = label.ifBlank { resp.projectId },
                    provider = resp.provider,
                    projectId = resp.projectId,
                    endpoint = endpoint.trim().trimEnd('/'),
                    deviceId = resp.deviceId,
                    accessToken = resp.accessToken,
                    refreshToken = resp.refreshToken,
                    accessTokenExpiresAtUtc = resp.expiresAtUtc,
                    isDemo = false
                )
                store.saveAccount(profile)
                val discovered = runCatching { api.discoverNodes(profile).instances }.getOrDefault(emptyList())
                _state.update {
                    it.copy(
                        accounts = store.listAccounts(),
                        discoveredInstances = discovered,
                        showNodeDiscovery = true,
                        isLoading = false,
                        toastMessage = "已绑定项目 ${resp.projectId}，请勾选要纳管的实例"
                    )
                }
                switchAccount(profile)
                onPaired()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = "配对失败：${err.message}") }
            }
        }
    }

    fun discoverNodes() {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val resp = api.discoverNodes(acc)
                _state.update { it.copy(discoveredInstances = resp.instances, showNodeDiscovery = true, isLoading = false) }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun dismissNodeDiscovery() = _state.update { it.copy(showNodeDiscovery = false) }

    fun bindSelectedNodes(items: List<BindNodeItemDto>) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.bindNodes(acc, BindNodesRequestDto(items))
                _state.update { it.copy(showNodeDiscovery = false, isLoading = false, toastMessage = "已纳管 ${items.size} 台节点并回填本周期可用历史数据") }
                refreshDashboard(triggerCloudSync = true)
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun refreshDashboard(triggerCloudSync: Boolean = false) {
        val acc = _state.value.activeAccount ?: return
        if (acc.isDemo) {
            _state.update {
                it.copy(
                    dashboard = DemoRepository.buildDashboard(),
                    lastLocalSyncUtc = Instant.now().toString(),
                    toastMessage = "已刷新本地演示数据"
                )
            }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val dash = if (triggerCloudSync) api.manualSync(acc)
                else api.getDashboard(acc, TimeZone.getDefault().id)
                val uh = runCatching { api.getUnifiedHealth(acc) }.getOrNull()
                store.saveCachedDashboard(acc.connectionId, dash)
                _state.update {
                    it.copy(
                        dashboard = dash,
                        unifiedHealth = uh ?: it.unifiedHealth,
                        lastLocalSyncUtc = Instant.now().toString(),
                        isOffline = false,
                        isLoading = false
                    )
                }
            }.onFailure { err ->
                _state.update {
                    it.copy(
                        isLoading = false,
                        isOffline = true,
                        errorMessage = "同步失败（保留上次成功数值）：${err.message}"
                    )
                }
            }
        }
    }

    fun loadTrafficReconcile(
        todayTimezone: String = TimeZone.getDefault().id,
        periodTimezone: String = "America/Los_Angeles",
        nodeKey: String = ""
    ) {
        val acc = _state.value.activeAccount ?: return
        if (acc.isDemo) {
            _state.update {
                it.copy(
                    reconcileLoading = false,
                    reconcileError = null,
                    reconcile = TrafficReconcileResponseDto(
                        nodeScopeLabel = "演示节点",
                        nic = ReconcileSourceNicDto(
                            periodEgressBytes = "3770000000",
                            todayEgressBytes = "5000000",
                            todayStatus = "has_data",
                            todayTimezone = todayTimezone,
                            periodTimezone = periodTimezone,
                            note = "演示模式：网卡口径用于整机和共享池策略。"
                        ),
                        wireguard = ReconcileSourceWgDto(
                            periodTxBytes = "2100000000",
                            hasComparableWindow = true,
                            comparableWindowNotice = "演示说明：节点管理程序从安装时刻起增量统计，不回补安装前的历史流量。",
                            note = "演示模式：WireGuard 隧道净流量用于成员与设备统计。"
                        ),
                        billing = ReconcileSourceBillingDto(
                            status = "unlinked",
                            displayValue = "未接入（不展示虚构 0 元）",
                            disclaimer = "最终计费以 Google Cloud 官方账单为准。"
                        ),
                        differences = listOf(
                            "1. 网卡口径含协议封装、系统后台及非 VPN 流量，高于隧道净流量。",
                            "2. 今日默认按手机当地时区划分，月度策略按策略时区划分。"
                        )
                    )
                )
            }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(reconcileLoading = true, reconcileError = null) }
            runCatching {
                val res = api.getTrafficReconcile(acc, todayTimezone, periodTimezone, nodeKey)
                _state.update { it.copy(reconcile = res, reconcileLoading = false, reconcileError = null) }
            }.onFailure { err ->
                _state.update { it.copy(reconcileLoading = false, reconcileError = err.message ?: "对账数据加载失败，请重试") }
            }
        }
    }

    /**
     * Loads node detail and trend series independently so:
     * 1. Failures ALWAYS finish loading state and render an explicit Chinese error + Retry button.
     * 2. A trend query failure (e.g. index building) NEVER blocks displaying the node overview & controls.
     */
    fun loadNodeDetail(nodeKey: String, granularity: String = _state.value.trendGranularity) {
        val acc = _state.value.activeAccount ?: return
        val switchingNode = _state.value.nodeDetailNodeKey != nodeKey
        if (acc.isDemo) {
            val nd = DemoRepository.buildDashboard().nodes.firstOrNull { it.nodeKey == nodeKey } ?: return
            _state.update {
                it.copy(
                    nodeDetailNodeKey = nodeKey,
                    nodeDetail = NodeDetailResponseDto(node = nd, recentActions = emptyList()),
                    nodeDetailLoading = false,
                    nodeDetailError = null,
                    nodeTrends = NodeTrendsResponseDto(nodeKey = nodeKey, granularity = granularity, points = DemoRepository.buildDashboard().dailySeries),
                    nodeTrendsError = null,
                    trendGranularity = granularity
                )
            }
            return
        }
        viewModelScope.launch {
            _state.update {
                it.copy(
                    nodeDetailNodeKey = nodeKey,
                    nodeDetail = if (switchingNode) null else it.nodeDetail,
                    nodeTrends = if (switchingNode) null else it.nodeTrends,
                    nodeDetailLoading = true,
                    nodeDetailError = null,
                    nodeTrendsError = null,
                    trendGranularity = granularity,
                    errorMessage = null
                )
            }
            val detailResult = runCatching { api.getNodeDetail(acc, nodeKey) }
            val trendsResult = runCatching { api.getNodeTrends(acc, nodeKey, granularity, TimeZone.getDefault().id) }

            val detail = detailResult.getOrNull()
            val detailErr = detailResult.exceptionOrNull()?.message
            val trends = trendsResult.getOrNull()
            val trendsErr = trendsResult.exceptionOrNull()?.message

            _state.update { st ->
                st.copy(
                    nodeDetail = detail ?: st.nodeDetail,
                    nodeDetailLoading = false,
                    nodeDetailError = if (detail == null) (detailErr ?: "节点详情加载失败，请重试") else null,
                    nodeTrends = trends ?: st.nodeTrends,
                    nodeTrendsError = if (trends == null) (trendsErr ?: "趋势图数据查询失败，请稍后重试") else null
                )
            }
        }
    }

    fun updateNodeAlias(nodeKey: String, newAlias: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.updateNodeAlias(acc, nodeKey, newAlias.trim())
                _state.update { it.copy(isLoading = false, toastMessage = "节点别名已更新") }
                loadNodeDetail(nodeKey)
                refreshDashboard(false)
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun executePower(nodeKey: String, action: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val res = api.executePower(acc, nodeKey, action)
                val msg = when {
                    action == "start" && res.newPublicIp.isNotBlank() && res.previousPublicIp.isNotBlank() && res.newPublicIp != res.previousPublicIp ->
                        "已开机！公网 IP 已变更：${res.previousPublicIp} -> ${res.newPublicIp}，请手动更新 Clash / WireGuard 端点"
                    res.status == "succeeded" -> "电源操作已确认完成 (${res.action})"
                    else -> "操作已提交（状态：${res.status}）"
                }
                _state.update { it.copy(isLoading = false, toastMessage = msg) }
                loadNodeDetail(nodeKey)
                refreshDashboard(false)
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun ackIpChange(nodeKey: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            runCatching {
                api.ackIpChange(acc, nodeKey)
                _state.update { it.copy(toastMessage = "已确认公网地址变更") }
                loadNodeDetail(nodeKey)
                refreshDashboard(false)
            }
        }
    }

    fun retryPowerAction(actionKey: String, nodeKey: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true) }
            runCatching {
                api.retryAction(acc, actionKey)
                _state.update { it.copy(isLoading = false, toastMessage = "已发起重试") }
                loadNodeDetail(nodeKey)
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun previewPolicy(existingPolicyId: String?, req: PolicyUpsertRequestDto) {
        val acc = _state.value.activeAccount ?: return
        if (acc.isDemo) {
            val unit = DisplayUnit.fromString(req.displayUnit)
            val lim = ByteUnits.parseWireBytes(req.limitBytes)
            val res = ByteUnits.parseWireBytes(req.reserveBytes)
            val trig = (lim - res).coerceAtLeast(0L)
            val summary = if (req.unlimited) {
                "演示预览：所选节点将按不限量统计，不触发自动停机。"
            } else if (req.mode == "alert_only") {
                "演示预览：本月合计达到 ${ByteUnits.formatDisplay(lim, unit)} 时只通知您，服务器继续运行。每月 ${req.resetDay} 日按 ${req.timezone} 重置。"
            } else {
                "演示预览：本月合计达到 ${ByteUnits.formatDisplay(trig, unit)}（额度 ${ByteUnits.formatDisplay(lim, unit)}，提前量 ${ByteUnits.formatDisplay(res, unit)}）时自动停止所选目标并通知您。"
            }
            _state.update {
                it.copy(
                    policyPreview = PolicyPreviewResponseDto(
                        humanSummary = summary,
                        confirmationPrompt = if (req.mode == "auto_stop") "演示模式不允许真正保存云端策略。" else "",
                        requiresConfirmation = req.mode == "auto_stop"
                    )
                )
            }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val p = api.previewPolicy(acc, existingPolicyId, req)
                _state.update { it.copy(policyPreview = p, isLoading = false) }
            }.onFailure { err ->
                store.saveOfflinePolicyDraft(acc.connectionId, api.json.encodeToString(req))
                _state.update { it.copy(isLoading = false, errorMessage = "预览失败（已暂存为离线草稿）：${err.message}") }
            }
        }
    }

    fun savePolicy(existingPolicyId: String?, req: PolicyUpsertRequestDto, onSaved: () -> Unit) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                if (existingPolicyId.isNullOrBlank()) {
                    api.createPolicy(acc, req)
                } else {
                    api.updatePolicy(acc, existingPolicyId, req)
                }
                store.clearOfflinePolicyDraft(acc.connectionId)
                _state.update { it.copy(isLoading = false, policyPreview = null, toastMessage = "策略已保存并立即生效") }
                refreshDashboard(false)
                onSaved()
            }.onFailure { err ->
                store.saveOfflinePolicyDraft(acc.connectionId, api.json.encodeToString(req))
                val friendly = if (err is ApiException && err.httpCode == 409) {
                    "其他设备刚更改了此策略，请刷新页面核对最新配置后再保存。"
                } else "保存失败（已保留草稿）：${err.message}"
                _state.update { it.copy(isLoading = false, errorMessage = friendly) }
            }
        }
    }

    fun overridePolicy(policyId: String, action: String, additionalBytes: String = "") {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.overridePolicy(acc, policyId, PolicyOverrideRequestDto(action, additionalBytes, confirmed = true))
                _state.update { it.copy(isLoading = false, toastMessage = "本周期策略覆盖已生效") }
                refreshDashboard(false)
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    // --- Members & V1.1 Hierarchy / Migration / Device Onboarding ---

    fun loadMembersTab() {
        val acc = _state.value.activeAccount ?: return
        if (acc.isDemo) {
            _state.update { it.copy(members = DemoRepository.buildMembers()) }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val m = api.listMembers(acc).members
                val allReqs = api.listGuestRequests(acc).requests
                val nowInst = Instant.now()
                val g = allReqs.filter { req ->
                    req.status == "pending_approval" ||
                        req.status == "partial_failed" ||
                        (req.mode == "web_clash" && req.status == "approved" && (
                            req.nodes.any { it.status == "preparing" || it.status == "offline" || it.status == "failed" || it.status == "agent_upgrade_required" } ||
                                runCatching { req.deliveryExpiresAtUtc.isNotBlank() && Instant.parse(req.deliveryExpiresAtUtc).isAfter(nowInst) }.getOrDefault(false)
                            ))
                }
                _state.update { current ->
                    if (current.activeAccount?.connectionId != acc.connectionId) current
                    else current.copy(
                        members = m,
                        guestRequests = g,
                        latestInvite = current.latestInvite?.takeIf { invite ->
                            m.any { it.memberId == invite.memberId && it.status != "deleted" && it.status != "blacklisted" } &&
                                allReqs.none { it.inviteId == invite.inviteId && it.status != "cancelled" } &&
                                runCatching { Instant.parse(invite.expiresAtUtc).isAfter(nowInst) }.getOrDefault(false)
                        },
                        latestDeviceBinding = current.latestDeviceBinding?.takeIf { binding ->
                            binding.forOwner || m.any { it.memberId == binding.memberId }
                        }
                    )
                }
                val o = api.listObservedPeers(acc).observedPeers.filter { !it.claimed }
                val inv = runCatching { api.getMigrationInventory(acc) }.getOrNull()
                val uh = runCatching { api.getUnifiedHealth(acc) }.getOrNull()
                val dash = runCatching { api.getDashboard(acc, TimeZone.getDefault().id) }.getOrNull()
                _state.update {
                    if (it.activeAccount?.connectionId != acc.connectionId) it else it.copy(
                        observedPeers = o,
                        migrationInventory = inv ?: it.migrationInventory,
                        unifiedHealth = uh ?: it.unifiedHealth,
                        dashboard = dash ?: it.dashboard,
                        isLoading = false
                    )
                }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun loadMigrationInventory() {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null, migrationPreview = null) }
            runCatching {
                val inv = api.getMigrationInventory(acc)
                _state.update { it.copy(migrationInventory = inv, isLoading = false) }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun previewMigration(assignments: List<ClaimAssignmentItemDto>) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val prev = api.previewMigration(acc, MigrationPreviewRequestDto(assignments))
                _state.update { it.copy(migrationPreview = prev, isLoading = false) }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun applyMigration(previewVersion: Long, assignments: List<ClaimAssignmentItemDto>, onDone: () -> Unit) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val res = api.applyMigration(acc, MigrationApplyRequestDto(previewVersion, assignments, confirmed = true))
                _state.update { it.copy(migrationPreview = null, isLoading = false, toastMessage = res.message.ifBlank { "既有设备归并完成，未改动服务器运行配置" }) }
                loadMembersTab()
                onDone()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun rollbackMigration() {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.rollbackMigration(acc)
                _state.update { it.copy(isLoading = false, toastMessage = "已回滚上次归并元数据（已吊销/拉黑状态严格保持不变）") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun createDeviceBinding(req: CreateDeviceBindingRequestDto) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val bnd = api.createDeviceBinding(acc, req)
                _state.update {
                    it.copy(
                        latestDeviceBinding = bnd,
                        isLoading = false,
                        toastMessage = "已生成 5 分钟单次设备绑定码：${bnd.deviceLabel}"
                    )
                }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    // The plaintext result belongs to the calling screen's coroutine only.
    suspend fun deviceCode(connection: String, request: IssueCodeDto?, id: String, revoke: Boolean): DeviceCodeDto {
        val account = requireNotNull(activeRealAccountOrToast()).also { check(it.connectionId == connection) }
        if (revoke) api.revokeCode(account, id)
        val result = if (request == null) api.codeInfo(account, id) else api.issueCode(account, request)
        check(_state.value.activeAccount?.connectionId == connection)
        return result
    }

    suspend fun recentCodes(connection: String): List<DeviceCodeDto> {
        val account = requireNotNull(activeRealAccountOrToast()).also { check(it.connectionId == connection) }
        return api.codeList(account).items.also { check(_state.value.activeAccount?.connectionId == connection) }
    }

    fun createInvite(req: CreateInviteRequestDto) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val inv = api.createInvite(acc, req)
                val msg = if (inv.mode == "web_clash") "已生成 10 分钟单次 Clash 网页邀请，请分享给同学" else "已生成 10 分钟单次邀请码"
                _state.update { it.copy(latestInvite = inv, isLoading = false, toastMessage = msg) }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun cancelInvite(inviteId: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.cancelInvite(acc, inviteId)
                _state.update { it.copy(latestInvite = null, isLoading = false, toastMessage = "已取消该邀请，原链接立即作废") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun approveWebClashRequest(req: PendingGuestRequestDto) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.approveGuestRequestV12(
                    acc,
                    req.requestId,
                    ApproveGuestRequestV12Dto(
                        verifiedCodeConfirmed = true,
                        expectedRequestVersion = req.requestVersion,
                        expectedPermissionVersion = req.permissionVersion
                    )
                )
                _state.update { it.copy(isLoading = false, toastMessage = "已核对批准「${req.deviceLabel}」，等待节点回读生效后同学端将自动解锁导出") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun rejectGuestRequest(req: PendingGuestRequestDto, reason: String = "code_mismatch") {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.rejectGuestRequestV12(
                    acc,
                    req.requestId,
                    RejectGuestRequestV12Dto(expectedRequestVersion = req.requestVersion, reason = reason)
                )
                _state.update { it.copy(isLoading = false, toastMessage = "已拒绝并作废该申请（成员未被拉黑）") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun retryWebApplicationNode(requestId: String, nodeKey: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.retryWebApplicationNode(acc, requestId, nodeKey)
                _state.update { it.copy(isLoading = false, toastMessage = "已重新触发该节点配置同步") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun approveGuestRequest(requestId: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                // Prefer V1.1 partial-delivery-aware approval; fall back to V1.0 if talking to older server
                val v11 = runCatching { api.approveDeviceRequestV11(acc, requestId) }.getOrNull()
                if (v11 != null) {
                    val msg = if (v11.status == "partial_failed") {
                        "部分节点下发成功，失败节点可在列表中单独重试（已成功节点可先导出配置）"
                    } else {
                        "已批准「${v11.deviceLabel}」并签发每节点独立密钥授权"
                    }
                    _state.update { it.copy(isLoading = false, toastMessage = msg) }
                } else {
                    api.approveGuestRequest(acc, requestId)
                    _state.update { it.copy(isLoading = false, toastMessage = "已批准设备并签发唯一隧道地址") }
                }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun retryDeviceNode(requestId: String, nodeKey: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.retryDeviceNode(acc, requestId, nodeKey)
                _state.update { it.copy(isLoading = false, toastMessage = "已重发该节点授权配置") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun executeMemberAction(memberId: String, req: MemberActionRequestDto) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val res = try {
                    api.executeMemberAction(acc, memberId, req)
                } catch (err: ApiException) {
                    if (req.action == "delete_member" && err.message?.contains("unsupported member action") == true) {
                        error("云端版本暂不支持删除成员，请先更新云端服务。")
                    }
                    throw err
                }
                _state.update { current ->
                    if (current.activeAccount?.connectionId != acc.connectionId) current
                    else if (req.action == "delete_member") current.copy(
                        members = current.members.filterNot { it.memberId == memberId },
                        guestRequests = current.guestRequests.filterNot { it.memberId == memberId },
                        latestInvite = current.latestInvite?.takeUnless { it.memberId == memberId },
                        latestDeviceBinding = current.latestDeviceBinding?.takeUnless { it.memberId == memberId },
                        isLoading = false, toastMessage = res.impactSummary
                    ) else current.copy(isLoading = false, toastMessage = res.impactSummary)
                }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun executeGrantAction(grantId: String, action: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val res = api.executeGrantAction(acc, grantId, GrantActionRequestDto(action = action, confirmed = true))
                _state.update { it.copy(isLoading = false, toastMessage = res.impactSummary.ifBlank { "节点授权操作已执行" }) }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun updateDeviceLabel(deviceId: String, label: String, platform: String = "") {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.updateDevice(acc, deviceId, DeviceUpdateRequestDto(label = label.trim(), platform = platform))
                _state.update { it.copy(isLoading = false, toastMessage = "设备信息已更新") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun claimObservedPeer(req: ClaimObservedPeerRequestDto) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.claimObservedPeer(acc, req)
                _state.update { it.copy(isLoading = false, toastMessage = "已认领既有 WireGuard 对端") }
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun bootstrapNodeAgent(nodeKey: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val resp = api.bootstrapNodeAgent(acc, NodeAgentBootstrapRequestDto(nodeKey = nodeKey))
                _state.update { it.copy(latestAgentBootstrap = resp, isLoading = false, toastMessage = "已生成 10 分钟节点安装命令") }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun enableStrictWhitelist(nodeKey: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                api.enableStrictWhitelist(acc, nodeKey)
                _state.update { it.copy(isLoading = false, toastMessage = "已对该节点启用严格白名单托管") }
                refreshDashboard(false)
                loadMembersTab()
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    // --- Audit, Gmail Notifications, Credit Reminder, Devices, Unified Health & Unbind ---

    fun loadAuditAndSettings() {
        val acc = _state.value.activeAccount ?: return
        if (acc.isDemo) {
            _state.update { it.copy(events = DemoRepository.buildAuditEvents()) }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val evs = api.listEvents(acc).events
                val ncfg = api.getNotificationSettings(acc)
                val devs = api.listDevices(acc).devices
                val bill = api.getBillingLinks(acc)
                val uh = runCatching { api.getUnifiedHealth(acc) }.getOrNull()
                val hc = runCatching { api.healthCheck(acc.endpoint) }.getOrNull()
                val cred = runCatching { api.getCreditReminder(acc) }.getOrNull()
                _state.update {
                    it.copy(
                        events = evs,
                        notificationSettings = ncfg,
                        devices = devs,
                        billingLinks = bill,
                        unifiedHealth = uh ?: it.unifiedHealth,
                        healthCheck = hc,
                        creditReminder = cred ?: it.creditReminder,
                        isLoading = false
                    )
                }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun saveCreditReminder(rem: CreditReminderDto) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val saved = api.updateCreditReminder(acc, rem)
                _state.update { it.copy(creditReminder = saved, isLoading = false, toastMessage = "赠金到期提醒已保存（手动记录，实际余额以云控制台为准）") }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun saveNotificationSettings(req: UpdateNotificationSettingsRequestDto, sendTest: Boolean = false) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val saved = api.updateNotificationSettings(acc, req)
                val testRes = if (sendTest) api.testNotification(acc) else null
                val msg = when {
                    testRes != null && testRes.emailSent -> "设置已保存，SMTP 服务器已受理测试邮件（实际送达请以收件箱为准）。"
                    testRes != null && testRes.emailError.isNotBlank() -> "设置已保存，但邮件发送失败：${testRes.emailError}"
                    testRes != null -> "设置已保存，站内测试通知已记录。"
                    else -> "通知设置已保存"
                }
                _state.update {
                    it.copy(
                        notificationSettings = saved,
                        lastTestDelivery = testRes,
                        isLoading = false,
                        toastMessage = msg
                    )
                }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun testNotificationOnly() {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val res = api.testNotification(acc)
                val msg = if (res.emailSent) "SMTP 服务器已受理测试邮件（请以收件箱实际送达为准）"
                else if (res.emailError.isNotBlank()) "邮件发送失败：${res.emailError}"
                else "站内测试通知已记录"
                _state.update { it.copy(lastTestDelivery = res, isLoading = false, toastMessage = msg) }
            }.onFailure { err ->
                _state.update { it.copy(isLoading = false, errorMessage = err.message) }
            }
        }
    }

    fun exportCsv(onCsvReady: (String) -> Unit) {
        val acc = _state.value.activeAccount ?: return
        if (acc.isDemo) {
            val csv = buildString {
                appendLine("timestamp_utc,node_alias,period,direction,bytes,action,result")
                DemoRepository.buildAuditEvents().forEach {
                    appendLine("${it.timestampUtc},${it.nodeAlias},${it.periodKey},${it.direction},${it.bytes},${it.action},${it.result}")
                }
            }
            onCsvReady(csv)
            return
        }
        viewModelScope.launch {
            runCatching { api.exportSanitizedCsv(acc) }
                .onSuccess(onCsvReady)
                .onFailure { err -> _state.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun createNewPairingCode() {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            runCatching {
                val sess = api.createPairingSession(acc)
                _state.update { it.copy(latestPairingSession = sess, toastMessage = "已签发 5 分钟一次性新手机配对码") }
            }.onFailure { err -> _state.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun revokeDevice(deviceId: String) {
        val acc = activeRealAccountOrToast() ?: return
        viewModelScope.launch {
            runCatching {
                api.revokeDevice(acc, deviceId)
                _state.update { it.copy(toastMessage = "已撤销该设备访问凭证") }
                loadAuditAndSettings()
            }.onFailure { err -> _state.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun unbindActiveAccount(disableCloudPoliciesFirst: Boolean) {
        val acc = _state.value.activeAccount ?: return
        viewModelScope.launch {
            if (!acc.isDemo && disableCloudPoliciesFirst) {
                val policies = _state.value.dashboard?.policies.orEmpty()
                for (p in policies) {
                    if (p.enabled) {
                        runCatching {
                            api.updatePolicy(
                                acc,
                                p.policyId,
                                PolicyUpsertRequestDto(
                                    expectedVersion = p.version,
                                    name = p.name,
                                    members = p.members,
                                    targets = p.targets,
                                    direction = p.direction,
                                    unlimited = p.unlimited,
                                    limitBytes = p.limitBytes,
                                    displayUnit = p.displayUnit,
                                    mode = p.mode,
                                    reserveBytes = p.reserveBytes,
                                    alerts = p.alerts,
                                    timezone = p.timezone,
                                    resetDay = p.resetDay,
                                    autoResume = p.autoResume,
                                    enabled = false,
                                    acceptHistoryGap = true,
                                    confirmedRiskAction = true
                                )
                            )
                        }
                    }
                }
            }
            store.removeAccount(acc.connectionId)
            val remaining = store.listAccounts()
            val next = remaining.firstOrNull()
            _state.update {
                it.copy(
                    accounts = remaining,
                    activeAccount = next,
                    dashboard = null,
                    toastMessage = if (disableCloudPoliciesFirst) "已停用云端策略并解绑此手机" else "已从此手机移除（云端策略保持原状态继续运行）"
                )
            }
            if (next != null) switchAccount(next)
        }
    }

    // --- Guest Onboarding Calls ---

    suspend fun guestSubmitKeys(endpoint: String, req: GuestSubmitKeysRequestDto): GuestSubmitKeysResponseDto =
        api.guestSubmitKeys(endpoint, req)

    suspend fun guestPoll(endpoint: String, requestId: String, pollToken: String): GuestPollResponseDto =
        api.guestPoll(endpoint, requestId, pollToken)

    private fun activeRealAccountOrToast(): AccountProfile? {
        val acc = _state.value.activeAccount
        if (acc == null) {
            _state.update { it.copy(toastMessage = "请先添加或选择云账户") }
            return null
        }
        if (acc.isDemo) {
            _state.update { it.copy(toastMessage = "当前为本地演示模式，禁止执行云端修改或电源操作") }
            return null
        }
        return acc
    }
}
