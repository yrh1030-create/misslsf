package dev.misslsf.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DataUsage
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import dev.misslsf.app.core.PolicyDto
import dev.misslsf.app.ui.MainViewModel
import dev.misslsf.app.ui.design.IOS
import dev.misslsf.app.ui.design.IOSTabBar
import dev.misslsf.app.ui.screens.*
import dev.misslsf.app.ui.theme.MisslsfTheme

private enum class RootScreen { ONBOARDING, MAIN, NODE_DETAIL, RECONCILE, GUEST }
private enum class MainTab(val label: String) {
    HOME("流量"),
    POLICIES("策略"),
    MEMBERS("成员"),
    SETTINGS("设置")
}

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MisslsfTheme {
                MisslsfRoot(viewModel)
            }
        }
    }
}

@Composable
private fun MisslsfRoot(vm: MainViewModel) {
    val state by vm.state.collectAsState()
    val c = IOS.colors
    val snackbarHostState = remember { SnackbarHostState() }

    var rootScreen by remember {
        mutableStateOf(if (state.activeAccount == null) RootScreen.ONBOARDING else RootScreen.MAIN)
    }
    var currentTab by remember { mutableStateOf(MainTab.HOME) }
    var selectedNodeKey by remember { mutableStateOf("") }
    var editingPolicy by remember { mutableStateOf<PolicyDto?>(null) }

    LaunchedEffect(state.activeAccount) {
        if (state.activeAccount == null && rootScreen == RootScreen.MAIN) {
            rootScreen = RootScreen.ONBOARDING
        }
    }

    LaunchedEffect(state.toastMessage) {
        state.toastMessage?.let {
            snackbarHostState.showSnackbar(it)
            vm.clearToast()
        }
    }

    LaunchedEffect(state.errorMessage) {
        state.errorMessage?.let {
            snackbarHostState.showSnackbar(it)
            vm.clearError()
        }
    }

    Scaffold(
        containerColor = c.background,
        snackbarHost = {
            SnackbarHost(snackbarHostState) { data ->
                Snackbar(
                    snackbarData = data,
                    shape = RoundedCornerShape(14.dp),
                    containerColor = if (c.isDark) Color(0xFF2C2C2E) else Color(0xFF1C1C1E),
                    contentColor = Color.White,
                    actionColor = c.blue
                )
            }
        },
        bottomBar = {
            if (rootScreen == RootScreen.MAIN && state.activeAccount != null) {
                IOSTabBar(
                    items = listOf(
                        Triple(MainTab.HOME.label, Icons.Rounded.DataUsage, currentTab == MainTab.HOME),
                        Triple(MainTab.POLICIES.label, Icons.Rounded.Tune, currentTab == MainTab.POLICIES),
                        Triple(MainTab.MEMBERS.label, Icons.Rounded.Group, currentTab == MainTab.MEMBERS),
                        Triple(MainTab.SETTINGS.label, Icons.Rounded.Settings, currentTab == MainTab.SETTINGS)
                    ),
                    onSelectIndex = { idx ->
                        when (idx) {
                            0 -> currentTab = MainTab.HOME
                            1 -> { editingPolicy = null; currentTab = MainTab.POLICIES }
                            2 -> { currentTab = MainTab.MEMBERS; vm.loadMembersTab() }
                            3 -> { currentTab = MainTab.SETTINGS; vm.loadAuditAndSettings() }
                        }
                    }
                )
            }
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(c.background)
                .statusBarsPadding()
                .padding(bottom = padding.calculateBottomPadding())
        ) {
            when (rootScreen) {
                RootScreen.ONBOARDING -> OnboardingScreen(
                    state = state,
                    onEnterDemo = {
                        vm.enterDemoMode()
                        rootScreen = RootScreen.MAIN
                        currentTab = MainTab.HOME
                    },
                    onPair = { ep, code, label ->
                        vm.pairAndBindAccount(ep, code, label) {
                            rootScreen = RootScreen.MAIN
                            currentTab = MainTab.HOME
                        }
                    },
                    onOpenGuestMode = { rootScreen = RootScreen.GUEST },
                    onBack = if (state.activeAccount != null) ({ rootScreen = RootScreen.MAIN }) else null
                )

                RootScreen.GUEST -> GuestModeScreen(
                    onBack = { rootScreen = if (state.activeAccount == null) RootScreen.ONBOARDING else RootScreen.MAIN },
                    onSubmitKeys = { ep, req -> vm.guestSubmitKeys(ep, req) },
                    onPollApproval = { ep, reqId, tok -> vm.guestPoll(ep, reqId, tok) }
                )

                RootScreen.NODE_DETAIL -> NodeDetailScreen(
                    state = state,
                    onBack = { rootScreen = RootScreen.MAIN },
                    onChangeGranularity = { g -> vm.loadNodeDetail(selectedNodeKey, g) },
                    onRefresh = { vm.loadNodeDetail(selectedNodeKey) },
                    onUpdateAlias = { alias -> vm.updateNodeAlias(selectedNodeKey, alias) },
                    onPowerAction = { act -> vm.executePower(selectedNodeKey, act) },
                    onAckIpChange = { vm.ackIpChange(selectedNodeKey) },
                    onRetryAction = { ak -> vm.retryPowerAction(ak, selectedNodeKey) }
                )

                RootScreen.RECONCILE -> ReconcileScreen(
                    state = state,
                    onBack = { rootScreen = RootScreen.MAIN },
                    onReload = { todayTz, periodTz -> vm.loadTrafficReconcile(todayTz, periodTz) }
                )

                RootScreen.MAIN -> when (currentTab) {
                    MainTab.HOME -> DashboardScreen(
                        state = state,
                        onSwitchAccount = { vm.switchAccount(it) },
                        onAddAccount = { rootScreen = RootScreen.ONBOARDING },
                        onRefresh = { vm.refreshDashboard(triggerCloudSync = true) },
                        onDiscoverNodes = { vm.discoverNodes() },
                        onUnitChange = { vm.setDisplayUnit(it) },
                        onEditPolicy = { p ->
                            editingPolicy = p
                            currentTab = MainTab.POLICIES
                        },
                        onCreatePolicy = {
                            editingPolicy = null
                            currentTab = MainTab.POLICIES
                        },
                        onOverridePolicy = { pid, act, bytes -> vm.overridePolicy(pid, act, bytes) },
                        onOpenNodeDetail = { nk ->
                            selectedNodeKey = nk
                            vm.loadNodeDetail(nk)
                            rootScreen = RootScreen.NODE_DETAIL
                        },
                        onOpenReconcile = {
                            vm.loadTrafficReconcile()
                            rootScreen = RootScreen.RECONCILE
                        }
                    )

                    MainTab.POLICIES -> PoliciesScreen(
                        state = state,
                        initialEditingPolicy = editingPolicy,
                        onPreview = { id, req -> vm.previewPolicy(id, req) },
                        onSave = { id, req ->
                            vm.savePolicy(id, req) {
                                editingPolicy = null
                                currentTab = MainTab.HOME
                            }
                        }
                    )

                    MainTab.MEMBERS -> MembersScreen(
                        state = state,
                        onRefresh = { vm.loadMembersTab() },
                        onCreateInvite = { vm.createInvite(it) },
                        onCode = vm::deviceCode,
                        onRecentCodes = vm::recentCodes,
                        onCancelInvite = { vm.cancelInvite(it) },
                        onCreateDeviceBinding = { vm.createDeviceBinding(it) },
                        onApproveGuest = { vm.approveGuestRequest(it) },
                        onApproveWebClash = { vm.approveWebClashRequest(it) },
                        onRejectGuestRequest = { req, reason -> vm.rejectGuestRequest(req, reason) },
                        onRetryDeviceNode = { reqId, nk -> vm.retryDeviceNode(reqId, nk) },
                        onRetryWebNode = { reqId, nk -> vm.retryWebApplicationNode(reqId, nk) },
                        onMemberAction = { mid, req -> vm.executeMemberAction(mid, req) },
                        onGrantAction = { gid, act -> vm.executeGrantAction(gid, act) },
                        onRenameDevice = { did, lab -> vm.updateDeviceLabel(did, lab) },
                        onLoadMigration = { vm.loadMigrationInventory() },
                        onPreviewMigration = { vm.previewMigration(it) },
                        onApplyMigration = { ver, list, done -> vm.applyMigration(ver, list, done) },
                        onRollbackMigration = { vm.rollbackMigration() },
                        onClaimObserved = { vm.claimObservedPeer(it) },
                        onBootstrapAgent = { vm.bootstrapNodeAgent(it) },
                        onEnableWhitelist = { vm.enableStrictWhitelist(it) }
                    )

                    MainTab.SETTINGS -> AuditSettingsScreen(
                        state = state,
                        onRefresh = { vm.loadAuditAndSettings() },
                        onSaveNotifications = { req, test -> vm.saveNotificationSettings(req, test) },
                        onTestNotification = { vm.testNotificationOnly() },
                        onSaveCreditReminder = { vm.saveCreditReminder(it) },
                        onExportCsv = { cb -> vm.exportCsv(cb) },
                        onCreatePairingCode = { vm.createNewPairingCode() },
                        onRevokeDevice = { vm.revokeDevice(it) },
                        onUnbindAccount = { disableFirst -> vm.unbindActiveAccount(disableFirst) }
                    )
                }
            }
        }
    }

    if (state.showNodeDiscovery) {
        NodeDiscoveryDialog(
            instances = state.discoveredInstances,
            onDismiss = { vm.dismissNodeDiscovery() },
            onBind = { vm.bindSelectedNodes(it) }
        )
    }
}
