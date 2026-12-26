package dev.misslsf.app.core

import dev.misslsf.app.BuildConfig
import kotlinx.serialization.Serializable

@Serializable
data class ErrorResponseDto(
    val code: String = "",
    val message: String = "",
    val missingPermissions: List<String> = emptyList(),
    val repairHint: String = "",
    val blockingPolicyIds: List<String> = emptyList()
)

@Serializable
data class HealthResponseDto(
    val status: String = "",
    val apiVersion: String = "",
    val minAppVersion: String = "",
    val projectId: String = "",
    val provider: String = "",
    val lastTickAtUtc: String = "",
    val protectionStatus: String = "unknown",
    val serverTimeUtc: String = ""
)

@Serializable
data class PairDeviceRequestDto(
    val pairingCode: String,
    val deviceName: String,
    val devicePublicKey: String,
    val platform: String = "android",
    val appVersion: String = BuildConfig.VERSION_NAME
)

@Serializable
data class PairDeviceResponseDto(
    val connectionId: String = "",
    val ownerId: String = "",
    val deviceId: String = "",
    val projectId: String = "",
    val provider: String = "gcp",
    val accessToken: String = "",
    val refreshToken: String = "",
    val expiresAtUtc: String = "",
    val permissions: List<String> = emptyList(),
    val controlVersion: String = ""
)

@Serializable
data class RefreshTokenRequestDto(
    val deviceId: String,
    val refreshToken: String
)

@Serializable
data class RefreshTokenResponseDto(
    val accessToken: String = "",
    val refreshToken: String = "",
    val expiresAtUtc: String = ""
)

@Serializable
data class PairingSessionCreateResponseDto(
    val pairingCode: String = "",
    val endpoint: String = "",
    val projectId: String = "",
    val expiresAt: String = "",
    val qrPayload: String = ""
)

@Serializable
data class DeviceSummaryDto(
    val deviceId: String = "",
    val deviceName: String = "",
    val platform: String = "",
    val pairedAt: String = "",
    val lastSeenAt: String = "",
    val revoked: Boolean = false,
    val isCurrent: Boolean = false
)

@Serializable
data class DeviceListResponseDto(val devices: List<DeviceSummaryDto> = emptyList())

@Serializable
data class DiscoveredInstanceDto(
    val projectId: String = "",
    val zone: String = "",
    val instanceId: String = "",
    val name: String = "",
    val state: String = "",
    val networkTier: String = "UNKNOWN",
    val publicIp: String = "",
    val isManagedInstanceGroup: Boolean = false,
    val alreadyBound: Boolean = false
)

@Serializable
data class DiscoverResponseDto(val instances: List<DiscoveredInstanceDto> = emptyList())

@Serializable
data class BindNodeItemDto(
    val projectId: String,
    val zone: String,
    val instanceId: String,
    val name: String,
    val alias: String,
    val group: String = ""
)

@Serializable
data class BindNodesRequestDto(val nodes: List<BindNodeItemDto>)

@Serializable
data class ActiveLockDto(
    val policyId: String = "",
    val policyName: String = "",
    val periodKey: String = "",
    val reason: String = "",
    val lockedAtUtc: String = "",
    val stoppedByThisPolicy: Boolean = false
)

@Serializable
data class NodeSummaryDto(
    val nodeKey: String = "",
    val connectionId: String = "",
    val projectId: String = "",
    val zone: String = "",
    val instanceId: String = "",
    val name: String = "",
    val alias: String = "",
    val group: String = "",
    val state: String = "UNKNOWN",
    val networkTier: String = "UNKNOWN",
    val publicIp: String = "",
    val previousPublicIp: String = "",
    val ipChanged: Boolean = false,
    val isManagedInstanceGroup: Boolean = false,
    val powerAuthorized: Boolean = false,
    val rebuiltMismatch: Boolean = false,
    val healthStatus: String = "healthy",
    val lastSampleAtUtc: String = "",
    val trackingStartAtUtc: String = "",
    val periodEgressBytes: String = "0",
    val periodIngressBytes: String = "0",
    val todayEgressBytes: String = "0",
    val todayIngressBytes: String = "0",
    val currentEgressMbps: Double = 0.0,
    val currentIngressMbps: Double = 0.0,
    val activeLocks: List<ActiveLockDto> = emptyList(),
    val agentStatus: String = "not_installed"
)

@Serializable
data class TrendPointDto(
    val bucketStartUtc: String = "",
    val bucketEndUtc: String = "",
    val egressBytes: String = "0",
    val ingressBytes: String = "0",
    val egressMbps: Double = 0.0,
    val ingressMbps: Double = 0.0,
    val hasGap: Boolean = false
)

@Serializable
data class NodeTrendsResponseDto(
    val nodeKey: String = "",
    val granularity: String = "day",
    val points: List<TrendPointDto> = emptyList()
)

@Serializable
data class ActionRecordDto(
    val eventId: String = "",
    val actionKey: String = "",
    val nodeKey: String = "",
    val nodeAlias: String = "",
    val instanceId: String = "",
    val policyId: String = "",
    val trigger: String = "",
    val action: String = "",
    val operationId: String = "",
    val status: String = "",
    val attempts: Int = 0,
    val actor: String = "",
    val createdAtUtc: String = "",
    val updatedAtUtc: String = "",
    val nextRetryAtUtc: String = "",
    val errorCode: String = "",
    val errorMessage: String = "",
    val previousPublicIp: String = "",
    val newPublicIp: String = ""
)

@Serializable
data class NodeDetailResponseDto(
    val node: NodeSummaryDto = NodeSummaryDto(),
    val recentActions: List<ActionRecordDto> = emptyList()
)

@Serializable
data class PowerActionRequestDto(val action: String)

@Serializable
data class AlertThresholdDto(
    val type: String = "percent",
    val percent: Int = 0,
    val fixedBytes: String = ""
)

@Serializable
data class PolicyPeriodDto(
    val periodKey: String = "",
    val periodStartUtc: String = "",
    val periodEndUtc: String = "",
    val usedBytes: String = "0",
    val manualBytes: String = "0",
    val effectiveLimitBytes: String = "0",
    val remainingBytes: String = "0",
    val exceededBytes: String = "0",
    val exactRemainingText: String = "",
    val progressPercent: Double = 0.0,
    val coverageStatus: String = "complete",
    val trackingStartAtUtc: String = "",
    val needsReconciliation: Boolean = false,
    val lastEvaluatedAtUtc: String = "",
    val healthStatus: String = "healthy",
    val suggestedReserveBytes: String = ""
)

@Serializable
data class PolicyDto(
    val policyId: String = "",
    val version: Long = 0,
    val name: String = "",
    val members: List<String> = emptyList(),
    val targets: List<String> = emptyList(),
    val direction: String = "egress",
    val unlimited: Boolean = false,
    val limitBytes: String = "0",
    val displayUnit: String = "GB",
    val mode: String = "alert_only",
    val reserveBytes: String = "0",
    val triggerLineBytes: String = "0",
    val alerts: List<AlertThresholdDto> = emptyList(),
    val timezone: String = "America/Los_Angeles",
    val resetDay: Int = 1,
    val autoResume: Boolean = false,
    val missingDataProtectEnabled: Boolean = false,
    val enabled: Boolean = true,
    val pausedForPeriodKey: String = "",
    val extraAllowanceBytes: String = "",
    val period: PolicyPeriodDto? = null,
    val updatedAtUtc: String = ""
)

@Serializable
data class PolicyUpsertRequestDto(
    val expectedVersion: Long = 0,
    val name: String = "",
    val scopeMode: String = "shared",
    val members: List<String>,
    val targets: List<String>,
    val direction: String = "egress",
    val unlimited: Boolean = false,
    val limitBytes: String = "0",
    val displayUnit: String = "GB",
    val mode: String = "alert_only",
    val reserveBytes: String = "0",
    val alerts: List<AlertThresholdDto> = emptyList(),
    val timezone: String = "America/Los_Angeles",
    val resetDay: Int = 1,
    val autoResume: Boolean = false,
    val missingDataProtectEnabled: Boolean = false,
    val enabled: Boolean = true,
    val acceptHistoryGap: Boolean = false,
    val confirmedRiskAction: Boolean = false
)

@Serializable
data class PolicyPreviewResponseDto(
    val humanSummary: String = "",
    val confirmationPrompt: String = "",
    val requiresConfirmation: Boolean = false,
    val willTriggerImmediately: Boolean = false,
    val immediateStopNodeKeys: List<String> = emptyList(),
    val immediateStopNodeNames: List<String> = emptyList(),
    val currentUsedBytes: String = "0",
    val triggerLineBytes: String = "0",
    val hasHistoryGap: Boolean = false,
    val trackingStartAtUtc: String = "",
    val missingPowerNodeNames: List<String> = emptyList(),
    val batchPoliciesToGenerate: Int = 1
)

@Serializable
data class PolicyOverrideRequestDto(
    val action: String,
    val additionalBytes: String = "",
    val confirmed: Boolean = true
)

@Serializable
data class DashboardResponseDto(
    val projectId: String = "",
    val protectionStatus: String = "unknown",
    val lastCloudTickAtUtc: String = "",
    val lastCloudSampleAtUtc: String = "",
    val syncedAtUtc: String = "",
    val uniqueEgressBytes: String = "0",
    val uniqueIngressBytes: String = "0",
    val todayUniqueEgress: String = "0",
    val todayUniqueIngress: String = "0",
    val billingDisclaimer: String = "服务器监控值，最终计费以云账单为准",
    val showFreeTierWarning: Boolean = false,
    val freeTierWarningText: String = "",
    val dailySeries: List<TrendPointDto> = emptyList(),
    val nodes: List<NodeSummaryDto> = emptyList(),
    val policies: List<PolicyDto> = emptyList(),
    val unreadAlertCount: Int = 0
)

// --- Members & Guest ---

@Serializable
data class PeerGrantDto(
    val grantId: String = "",
    val nodeKey: String = "",
    val nodeAlias: String = "",
    val publicKey: String = "",
    val shortFingerprint: String = "",
    val tunnelIp: String = "",
    val status: String = "",
    val syncState: String = "",
    val periodTxBytes: String = "0",
    val periodRxBytes: String = "0",
    val lastHandshakeUtc: String = "",
    val appliedAtUtc: String = "",
    val verifiedLive: Boolean = false,
    val connectedObserved: Boolean = false
)

@Serializable
data class MemberDeviceDto(
    val deviceId: String = "",
    val memberId: String = "",
    val label: String = "",
    val platform: String = "",
    val isOwner: Boolean = false,
    val status: String = "",
    val quotaLimitBytes: String = "",
    val periodUsedBytes: String = "0",
    val lastHandshakeAtUtc: String = "",
    val activityLabel: String = "数据未知",
    val multiSourceHint: Boolean = false,
    val grants: List<PeerGrantDto> = emptyList()
)

@Serializable
data class MemberDto(
    val registrationDeadlineUtc: String = "",
    val memberId: String = "",
    val displayName: String = "",
    val isOwner: Boolean = false,
    val status: String = "",
    val allowedNodes: List<String> = emptyList(),
    val deviceLimit: Int = 2,
    val deviceCount: Int = 0,
    val quotaUnlimited: Boolean = false,
    val quotaLimitBytes: String = "0",
    val quotaDisplayUnit: String = "GB",
    val quotaDirection: String = "server_tx",
    val quotaMode: String = "auto_pause",
    val periodUsedBytes: String = "0",
    val periodRxBytes: String = "0",
    val periodTxBytes: String = "0",
    val expiresAtUtc: String = "",
    val pausedUntilUtc: String = "",
    val lastHandshakeAtUtc: String = "",
    val activityLabel: String = "数据未知",
    val multiSourceHint: Boolean = false,
    val devices: List<MemberDeviceDto> = emptyList()
)

@Serializable
data class MembersListResponseDto(val members: List<MemberDto> = emptyList())

@Serializable
data class IssueCodeDto(
    val purpose: String = "",
    val memberId: String = "",
    val displayName: String = "",
    val allowedNodes: List<String> = emptyList(),
    val quotaUnlimited: Boolean = false,
    val quotaLimitBytes: String = "0",
    val quotaMode: String = "auto_pause",
    val memberExpiresUtc: String = "",
    val deviceNote: String = "",
    val replaceId: String = ""
)

@Serializable
data class DeviceCodeDto(
    val inviteId: String, val displayName: String, val memberId: String,
    val purpose: String, val expiresAtUtc: String, val joinUrl: String,
    val tail: String, val status: String, val summary: String,
    val code: String = "", val deviceId: String = "", val reason: String = "",
    val scope: List<String>? = null
)

@Serializable
data class CodeListDto(val items: List<DeviceCodeDto> = emptyList())

@Serializable
data class CreateInviteRequestDto(
    val memberId: String = "",
    val displayName: String,
    val allowedNodes: List<String>,
    val deviceLimit: Int = 2,
    val quotaUnlimited: Boolean = false,
    val quotaLimitBytes: String = "0",
    val quotaDisplayUnit: String = "GB",
    val quotaDirection: String = "server_tx",
    val quotaMode: String = "auto_pause",
    val memberExpiresUtc: String = "",
    val inviteTtlMinutes: Int = 10,
    val mode: String = "",
    val supersedePrevious: Boolean = false
)

@Serializable
data class InviteDto(
    val inviteId: String = "",
    val inviteCode: String = "",
    val mode: String = "",
    val endpoint: String = "",
    val memberId: String = "",
    val displayName: String = "",
    val allowedNodes: List<String> = emptyList(),
    val status: String = "",
    val expiresAtUtc: String = "",
    val memberExpiresUtc: String = "",
    val qrPayload: String = "",
    val shareUrl: String = "",
    val shareText: String = "",
    val supersededCount: Int = 0
)

@Serializable
data class WebNodeProgressDto(
    val nodeRef: String = "",
    val nodeKey: String = "",
    val nodeAlias: String = "",
    val grantId: String = "",
    val shortFingerprint: String = "",
    val status: String = "",
    val reason: String = "",
    val appliedAtUtc: String = "",
    val lastHandshakeUtc: String = "",
    val connectedObserved: Boolean = false,
    val canRetry: Boolean = false
)

@Serializable
data class PendingGuestRequestDto(
    val expiresAtUtc: String = "",
    val requestId: String = "",
    val inviteId: String = "",
    val mode: String = "",
    val memberId: String = "",
    val memberName: String = "",
    val deviceLabel: String = "",
    val platform: String = "",
    val verifyCode: String = "",
    val verifyCodeDisplay: String = "",
    val requestVersion: Long = 1,
    val permissionVersion: Long = 1,
    val quotaSummary: String = "",
    val memberExpiresUtc: String = "",
    val reviewExpiresAtUtc: String = "",
    val deliveryExpiresAtUtc: String = "",
    val approvedDeviceId: String = "",
    val fingerprints: Map<String, String> = emptyMap(),
    val nodeAliases: Map<String, String> = emptyMap(),
    val status: String = "",
    val createdAt: String = "",
    val nodes: List<WebNodeProgressDto> = emptyList()
)

@Serializable
data class ApproveGuestRequestV12Dto(
    val verifiedCodeConfirmed: Boolean = true,
    val expectedRequestVersion: Long = 0,
    val expectedPermissionVersion: Long = 0
)

@Serializable
data class RejectGuestRequestV12Dto(
    val expectedRequestVersion: Long = 0,
    val reason: String = "code_mismatch"
)

@Serializable
data class GuestRequestsListResponseDto(val requests: List<PendingGuestRequestDto> = emptyList())

@Serializable
data class GuestNodeKeyEntryDto(val nodeKey: String, val publicKey: String)

@Serializable
data class GuestSubmitKeysRequestDto(
    val inviteCode: String,
    val deviceLabel: String,
    val nodeKeys: List<GuestNodeKeyEntryDto>
)

@Serializable
data class GuestSubmitKeysResponseDto(
    val requestId: String = "",
    val status: String = "",
    val fingerprints: Map<String, String> = emptyMap(),
    val pollToken: String = "",
    val expiresAtUtc: String = ""
)

@Serializable
data class NonSecretPeerConfigDto(
    val nodeKey: String = "",
    val nodeAlias: String = "",
    val serverPublicKey: String = "",
    val endpointHost: String = "",
    val endpointPort: Int = 51820,
    val assignedTunnelIp: String = "",
    val dns: String = "1.1.1.1",
    val mtu: Int = 1420,
    val allowedIps: String = "0.0.0.0/0, ::/0",
    val persistentKeepalive: Int = 25
)

@Serializable
data class GuestPollResponseDto(
    val status: String = "",
    val nodeConfigs: List<NonSecretPeerConfigDto> = emptyList()
)

@Serializable
data class MemberActionRequestDto(
    val action: String,
    val deviceId: String = "",
    val nodeKeys: List<String> = emptyList(),
    val pauseMinutes: Int = 0,
    val pauseToCycle: Boolean = false,
    val reason: String = "",
    val confirmed: Boolean = true
)

@Serializable
data class MemberActionResponseDto(
    val revocationId: String = "",
    val overallStatus: String = "",
    val impactSummary: String = "",
    val nodeStatuses: Map<String, String> = emptyMap()
)

@Serializable
data class ObservedPeerDto(
    val nodeKey: String = "",
    val publicKey: String = "",
    val shortFingerprint: String = "",
    val allowedIps: String = "",
    val claimed: Boolean = false
)

@Serializable
data class ObservedPeersListResponseDto(val observedPeers: List<ObservedPeerDto> = emptyList())

@Serializable
data class ClaimObservedPeerRequestDto(
    val nodeKey: String,
    val publicKey: String,
    val displayName: String,
    val deviceLabel: String,
    val isOwner: Boolean
)

@Serializable
data class NodeAgentBootstrapRequestDto(
    val nodeKey: String,
    val interfaceName: String = "wg0",
    val tunnelCidr: String = "10.66.66.0/24",
    val serverTunnelIp: String = "10.66.66.1",
    val listenPort: Int = 51820
)

@Serializable
data class NodeAgentBootstrapResponseDto(
    val bootstrapToken: String = "",
    val expiresAtUtc: String = "",
    val installCommand: String = ""
)

// --- Audit, Gmail Notifications & Billing ---

@Serializable
data class AuditEventDto(
    val eventId: String = "",
    val timestampUtc: String = "",
    val category: String = "",
    val severity: String = "info",
    val nodeAlias: String = "",
    val periodKey: String = "",
    val direction: String = "",
    val bytes: String = "",
    val action: String = "",
    val result: String = "",
    val message: String = "",
    val read: Boolean = false
)

@Serializable
data class AuditEventsListResponseDto(val events: List<AuditEventDto> = emptyList())

@Serializable
data class AlertsSummaryResponseDto(
    val unreadCount: Int = 0,
    val latestUnread: AuditEventDto? = null,
    val serverTimeUtc: String = ""
)

@Serializable
data class NotificationSettingsDto(
    val emailEnabled: Boolean = false,
    val emailProvider: String = "gmail",
    val smtpHost: String = "smtp.gmail.com",
    val smtpPort: Int = 587,
    val smtpUsername: String = "",
    val recipientEmail: String = "",
    val hasSmtpPassword: Boolean = false,
    val webhookEnabled: Boolean = false,
    val webhookType: String = "",
    val webhookUrl: String = "",
    val lastTestStatus: String = "",
    val lastTestDetail: String = "",
    val lastTestAtUtc: String = ""
)

@Serializable
data class UpdateNotificationSettingsRequestDto(
    val emailEnabled: Boolean,
    val emailProvider: String = "gmail",
    val smtpHost: String = "smtp.gmail.com",
    val smtpPort: Int = 587,
    val smtpUsername: String,
    val smtpPassword: String = "",
    val recipientEmail: String,
    val webhookEnabled: Boolean = false,
    val webhookType: String = "",
    val webhookUrl: String = "",
    val webhookToken: String = ""
)

@Serializable
data class DeliveryResultDto(
    val inAppSaved: Boolean = false,
    val emailAttempted: Boolean = false,
    val emailSent: Boolean = false,
    val emailError: String = "",
    val webhookSent: Boolean = false,
    val webhookError: String = ""
)

@Serializable
data class BillingLinksResponseDto(
    val projectId: String = "",
    val costReportUrl: String = "",
    val budgetsUrl: String = "",
    val creditsUrl: String = "",
    val disclaimer: String = "",
    val billingDataLinked: Boolean = false
)

// --- V1.1 Incremental DTOs ---

@Serializable
data class HealthComponentStatusDto(
    val status: String = "unknown",
    val label: String = "",
    val lastSuccessAtUtc: String = "",
    val reason: String = "",
    val repairHint: String = ""
)

@Serializable
data class NodeCapabilityHealthDto(
    val agentVersion: String = "",
    val lastUsageAtUtc: String = "",
    val pendingDeltas: Long? = null,
    val oldestPendingUtc: String = "",
    val uploadError: String = "",
    val nodeKey: String = "",
    val alias: String = "",
    val zone: String = "",
    val instanceState: String = "",
    val agentStatus: String = "not_installed",
    val canKickMember: Boolean = false,
    val canPowerControl: Boolean = false,
    val isMig: Boolean = false,
    val rebuiltMismatch: Boolean = false,
    val lastSampleAtUtc: String = "",
    val lastAgentBeatUtc: String = "",
    val reason: String = "",
    val repairHint: String = ""
)

@Serializable
data class UnifiedHealthResponseDto(
    val status: String = "unknown",
    val protectionStatus: String = "unknown",
    val protectionSummary: String = "",
    val apiVersion: String = "",
    val minAppVersion: String = "",
    val capabilities: List<String> = emptyList(),
    val projectId: String = "",
    val provider: String = "",
    val serverTimeUtc: String = "",
    val suggestedRefreshSec: Int = 60,
    val controlService: HealthComponentStatusDto = HealthComponentStatusDto(),
    val cloudScheduler: HealthComponentStatusDto = HealthComponentStatusDto(),
    val notificationChannel: HealthComponentStatusDto = HealthComponentStatusDto(),
    val nodes: List<NodeCapabilityHealthDto> = emptyList()
)

@Serializable
data class MigrationCandidateGrantDto(
    val grantId: String = "",
    val legacyMemberId: String = "",
    val legacyMemberName: String = "",
    val legacyDeviceId: String = "",
    val nodeKey: String = "",
    val nodeAlias: String = "",
    val publicKey: String = "",
    val shortFingerprint: String = "",
    val tunnelIp: String = "",
    val status: String = "",
    val lastHandshakeUtc: String = "",
    val periodTxBytes: String = "0",
    val periodRxBytes: String = "0",
    val needsClaim: Boolean = false
)

@Serializable
data class MigrationInventoryResponseDto(
    val ownerMemberId: String = "",
    val duplicateOwnerCount: Int = 0,
    val unclaimedCount: Int = 0,
    val migrationVersion: Long = 0,
    val canRollback: Boolean = false,
    val candidates: List<MigrationCandidateGrantDto> = emptyList(),
    val unassignedUsageBytes: String = "0"
)

@Serializable
data class ClaimAssignmentItemDto(
    val grantId: String = "",
    val publicKey: String = "",
    val nodeKey: String = "",
    val targetMemberId: String = "",
    val targetIsOwner: Boolean = true,
    val targetMemberName: String = "",
    val targetDeviceId: String = "",
    val targetDeviceLabel: String = "",
    val platform: String = ""
)

@Serializable
data class MigrationPreviewRequestDto(
    val assignments: List<ClaimAssignmentItemDto> = emptyList()
)

@Serializable
data class MigrationConflictDto(
    val grantId: String = "",
    val nodeKey: String = "",
    val reason: String = ""
)

@Serializable
data class MigrationPreviewResponseDto(
    val previewVersion: Long = 0,
    val valid: Boolean = false,
    val resultMemberCount: Int = 0,
    val resultDeviceCount: Int = 0,
    val resultGrantCount: Int = 0,
    val summaryText: String = "",
    val conflicts: List<MigrationConflictDto> = emptyList(),
    val willModifyWireGuard: Boolean = false
)

@Serializable
data class MigrationApplyRequestDto(
    val previewVersion: Long,
    val assignments: List<ClaimAssignmentItemDto>,
    val confirmed: Boolean = true
)

@Serializable
data class MigrationApplyResponseDto(
    val migrationId: String = "",
    val migrationVersion: Long = 0,
    val ownerMemberId: String = "",
    val deviceCount: Int = 0,
    val grantCount: Int = 0,
    val message: String = ""
)

@Serializable
data class CreateDeviceBindingRequestDto(
    val targetMemberId: String = "",
    val forOwner: Boolean = true,
    val deviceLabel: String,
    val platform: String = "windows",
    val allowedNodes: List<String>,
    val deviceQuotaBytes: String = "",
    val expiresAtUtc: String = "",
    val bindingTtlMinutes: Int = 5
)

@Serializable
data class DeviceBindingResponseDto(
    val bindingId: String = "",
    val bindingCode: String = "",
    val endpoint: String = "",
    val memberId: String = "",
    val forOwner: Boolean = true,
    val deviceLabel: String = "",
    val platform: String = "",
    val allowedNodes: List<String> = emptyList(),
    val status: String = "",
    val expiresAtUtc: String = "",
    val qrPayload: String = "",
    val cliCommand: String = ""
)

@Serializable
data class DeviceNodeDeliveryStatusDto(
    val nodeKey: String = "",
    val nodeAlias: String = "",
    val grantId: String = "",
    val shortFingerprint: String = "",
    val status: String = "",
    val errorMessage: String = "",
    val config: NonSecretPeerConfigDto? = null
)

@Serializable
data class DevicePollV11ResponseDto(
    val requestId: String = "",
    val deviceId: String = "",
    val deviceLabel: String = "",
    val platform: String = "",
    val status: String = "",
    val nodes: List<DeviceNodeDeliveryStatusDto> = emptyList()
)

@Serializable
data class RetryDeviceNodeRequestDto(val nodeKey: String)

@Serializable
data class GrantActionRequestDto(
    val action: String,
    val reason: String = "",
    val confirmed: Boolean = true
)

@Serializable
data class DeviceUpdateRequestDto(
    val label: String = "",
    val platform: String = "",
    val deviceQuotaBytes: String = "",
    val addNodes: List<String> = emptyList()
)

@Serializable
data class ReconcileSourceNicDto(
    val periodEgressBytes: String = "0",
    val periodIngressBytes: String = "0",
    val todayEgressBytes: String = "0",
    val todayIngressBytes: String = "0",
    val todayStatus: String = "no_samples",
    val todayStartUtc: String = "",
    val todayEndUtc: String = "",
    val todayTimezone: String = "",
    val periodStartUtc: String = "",
    val periodEndUtc: String = "",
    val periodTimezone: String = "",
    val monitoringStartAtUtc: String = "",
    val lastSampleAtUtc: String = "",
    val note: String = ""
)

@Serializable
data class ReconcileSourceWgDto(
    val periodTxBytes: String = "0",
    val periodRxBytes: String = "0",
    val todayTxBytes: String = "0",
    val todayRxBytes: String = "0",
    val collectionStartAtUtc: String = "",
    val lastReportAtUtc: String = "",
    val unassignedBytes: String = "0",
    val hasComparableWindow: Boolean = false,
    val comparableWindowNotice: String = "",
    val note: String = ""
)

@Serializable
data class ReconcileSourceBillingDto(
    val status: String = "unlinked",
    val displayValue: String = "",
    val disclaimer: String = ""
)

@Serializable
data class TrafficReconcileResponseDto(
    val nodeScopeLabel: String = "",
    val nic: ReconcileSourceNicDto = ReconcileSourceNicDto(),
    val wireguard: ReconcileSourceWgDto = ReconcileSourceWgDto(),
    val billing: ReconcileSourceBillingDto = ReconcileSourceBillingDto(),
    val differences: List<String> = emptyList()
)

@Serializable
data class UpdateNodeAliasRequestDto(
    val nodeKey: String,
    val alias: String,
    val group: String = ""
)

@Serializable
data class CreditReminderDto(
    val enabled: Boolean = false,
    val label: String = "",
    val amountText: String = "",
    val currency: String = "USD",
    val expiresDate: String = "",
    val sourceNotice: String = "手动记录（非云账单自动同步）",
    val updatedAtUtc: String = ""
)
