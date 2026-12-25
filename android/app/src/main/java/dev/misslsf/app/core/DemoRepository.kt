package dev.misslsf.app.core

import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * 100% synthetic sanitized offline demo data (PRD §2.1).
 * Contains ZERO real projects, billing IDs, IPs, or keys. Cloud actions are strictly blocked.
 */
object DemoRepository {

    fun buildDashboard(): DashboardResponseDto {
        val now = Instant.now()
        val sampleTime = now.minus(2, ChronoUnit.MINUTES).toString()
        val syncTime = now.toString()

        val tokyo = NodeSummaryDto(
            nodeKey = "demo-project-sandbox/asia-northeast1-a/demo-tokyo-01",
            connectionId = "demo_local_sandbox",
            projectId = "demo-project-sandbox",
            zone = "asia-northeast1-a",
            instanceId = "1000000000000000001",
            name = "demo-tokyo-01",
            alias = "示例东京节点",
            group = "亚洲",
            state = "RUNNING",
            networkTier = "STANDARD",
            publicIp = "203.0.113.10", // RFC 5737 TEST-NET-3 documentation IP
            powerAuthorized = true,
            healthStatus = "healthy",
            lastSampleAtUtc = sampleTime,
            trackingStartAtUtc = now.minus(14, ChronoUnit.DAYS).toString(),
            periodEgressBytes = "126000000000", // 126 GB
            periodIngressBytes = "18400000000",
            todayEgressBytes = "6800000000",
            todayIngressBytes = "1100000000",
            currentEgressMbps = 14.2,
            currentIngressMbps = 2.1,
            agentStatus = "online"
        )

        val oregon = NodeSummaryDto(
            nodeKey = "demo-project-sandbox/us-west1-a/demo-oregon-01",
            connectionId = "demo_local_sandbox",
            projectId = "demo-project-sandbox",
            zone = "us-west1-a",
            instanceId = "1000000000000000002",
            name = "demo-oregon-01",
            alias = "示例俄勒冈节点",
            group = "北美",
            state = "RUNNING",
            networkTier = "STANDARD",
            publicIp = "198.51.100.20", // RFC 5737 TEST-NET-2 documentation IP
            powerAuthorized = true,
            healthStatus = "healthy",
            lastSampleAtUtc = sampleTime,
            trackingStartAtUtc = now.minus(14, ChronoUnit.DAYS).toString(),
            periodEgressBytes = "62000000000", // 62 GB
            periodIngressBytes = "9200000000",
            todayEgressBytes = "3200000000",
            todayIngressBytes = "520000000",
            currentEgressMbps = 7.8,
            currentIngressMbps = 1.4,
            agentStatus = "online"
        )

        val sharedPolicy = PolicyDto(
            policyId = "demo_pol_shared",
            version = 3,
            name = "东京 + 俄勒冈共享池（演示）",
            members = listOf(tokyo.nodeKey, oregon.nodeKey),
            targets = listOf(tokyo.nodeKey, oregon.nodeKey),
            direction = "egress",
            unlimited = false,
            limitBytes = "200000000000", // 200 GB
            displayUnit = "GB",
            mode = "auto_stop",
            reserveBytes = "5000000000", // 5 GB reserve
            triggerLineBytes = "195000000000", // 195 GB trigger line
            alerts = listOf(AlertThresholdDto("percent", 80), AlertThresholdDto("percent", 90)),
            timezone = "America/Los_Angeles",
            resetDay = 1,
            autoResume = false,
            enabled = true,
            period = PolicyPeriodDto(
                periodKey = "2026-12-01",
                periodStartUtc = "2026-12-01T08:00:00Z",
                periodEndUtc = "2027-01-01T08:00:00Z",
                usedBytes = "188000000000", // 188 GB (94%)
                manualBytes = "0",
                effectiveLimitBytes = "200000000000",
                remainingBytes = "12000000000",
                exceededBytes = "0",
                exactRemainingText = "12.00 GB (12,000,000,000 B)",
                progressPercent = 94.0,
                coverageStatus = "complete",
                lastEvaluatedAtUtc = sampleTime,
                healthStatus = "healthy",
                suggestedReserveBytes = "1000000000"
            ),
            updatedAtUtc = sampleTime
        )

        val days = (6 downTo 0).map { d ->
            val dayStart = now.minus(d.toLong(), ChronoUnit.DAYS).truncatedTo(ChronoUnit.DAYS)
            val eg = ((18 + (d * 5) % 14) * 1_000_000_000L)
            val ig = (eg / 6)
            TrendPointDto(
                bucketStartUtc = dayStart.toString(),
                bucketEndUtc = dayStart.plus(1, ChronoUnit.DAYS).toString(),
                egressBytes = eg.toString(),
                ingressBytes = ig.toString(),
                egressMbps = (eg * 8.0) / (86400.0 * 1_000_000.0),
                ingressMbps = (ig * 8.0) / (86400.0 * 1_000_000.0)
            )
        }

        return DashboardResponseDto(
            projectId = "demo-project-sandbox",
            protectionStatus = "healthy",
            lastCloudTickAtUtc = sampleTime,
            lastCloudSampleAtUtc = sampleTime,
            syncedAtUtc = syncTime,
            uniqueEgressBytes = "188000000000",
            uniqueIngressBytes = "27600000000",
            todayUniqueEgress = "10000000000",
            todayUniqueIngress = "1620000000",
            billingDisclaimer = "本地演示数据 · 实际使用时为服务器监控值，最终计费以 Google Cloud 账单为准",
            showFreeTierWarning = false,
            dailySeries = days,
            nodes = listOf(tokyo, oregon),
            policies = listOf(sharedPolicy),
            unreadAlertCount = 1
        )
    }

    fun buildMembers(): List<MemberDto> {
        val now = Instant.now()
        return listOf(
            MemberDto(
                memberId = "demo_owner",
                displayName = "机主本人（示例）",
                isOwner = true,
                status = "whitelist",
                allowedNodes = listOf("demo-project-sandbox/asia-northeast1-a/demo-tokyo-01", "demo-project-sandbox/us-west1-a/demo-oregon-01"),
                deviceLimit = 5,
                deviceCount = 2,
                quotaUnlimited = true,
                quotaDisplayUnit = "GB",
                periodUsedBytes = "169400000000",
                periodTxBytes = "169400000000",
                periodRxBytes = "24000000000",
                lastHandshakeAtUtc = now.minus(1, ChronoUnit.MINUTES).toString(),
                activityLabel = "最近活动",
                devices = listOf(
                    MemberDeviceDto(
                        deviceId = "demo_owner_phone",
                        memberId = "demo_owner",
                        label = "本人手机",
                        isOwner = true,
                        status = "active",
                        periodUsedBytes = "72000000000",
                        activityLabel = "最近活动",
                        grants = listOf(
                            PeerGrantDto("dg1", "demo-project-sandbox/asia-northeast1-a/demo-tokyo-01", "示例东京节点", "DEMO_KEY_OWNER_1", "A1B2-C3D4", "10.66.66.2/32", "active", "applied", "50000000000", "7000000000")
                        )
                    ),
                    MemberDeviceDto(
                        deviceId = "demo_owner_pc",
                        memberId = "demo_owner",
                        label = "本人电脑",
                        isOwner = true,
                        status = "active",
                        periodUsedBytes = "97400000000",
                        activityLabel = "最近活动",
                        grants = listOf(
                            PeerGrantDto("dg2", "demo-project-sandbox/us-west1-a/demo-oregon-01", "示例俄勒冈节点", "DEMO_KEY_OWNER_2", "E5F6-7890", "10.66.66.3/32", "active", "applied", "97400000000", "17000000000")
                        )
                    )
                )
            ),
            MemberDto(
                memberId = "demo_member_zhou",
                displayName = "同学小周（示例）",
                isOwner = false,
                status = "whitelist",
                allowedNodes = listOf("demo-project-sandbox/asia-northeast1-a/demo-tokyo-01"),
                deviceLimit = 2,
                deviceCount = 2,
                quotaUnlimited = false,
                quotaLimitBytes = "20000000000", // 20 GB
                quotaDisplayUnit = "GB",
                quotaDirection = "server_tx",
                quotaMode = "auto_pause",
                periodUsedBytes = "18600000000", // 18.6 GB / 20 GB
                periodTxBytes = "18600000000",
                periodRxBytes = "3600000000",
                lastHandshakeAtUtc = now.minus(3, ChronoUnit.MINUTES).toString(),
                activityLabel = "最近活动",
                multiSourceHint = true,
                devices = listOf(
                    MemberDeviceDto(
                        deviceId = "demo_zhou_phone",
                        memberId = "demo_member_zhou",
                        label = "小周手机",
                        status = "active",
                        periodUsedBytes = "11200000000",
                        activityLabel = "最近活动",
                        multiSourceHint = true,
                        grants = listOf(
                            PeerGrantDto("dg3", "demo-project-sandbox/asia-northeast1-a/demo-tokyo-01", "示例东京节点", "DEMO_KEY_ZHOU_1", "9F8E-7D6C", "10.66.66.4/32", "active", "applied", "11200000000", "2100000000")
                        )
                    ),
                    MemberDeviceDto(
                        deviceId = "demo_zhou_pc",
                        memberId = "demo_member_zhou",
                        label = "小周电脑",
                        status = "active",
                        periodUsedBytes = "7400000000",
                        activityLabel = "暂无近期活动",
                        grants = listOf(
                            PeerGrantDto("dg4", "demo-project-sandbox/asia-northeast1-a/demo-tokyo-01", "示例东京节点", "DEMO_KEY_ZHOU_2", "5B4A-3C2D", "10.66.66.5/32", "active", "applied", "7400000000", "1500000000")
                        )
                    )
                )
            )
        )
    }

    fun buildAuditEvents(): List<AuditEventDto> {
        val now = Instant.now()
        return listOf(
            AuditEventDto(
                eventId = "demo_ev_1",
                timestampUtc = now.minus(12, ChronoUnit.MINUTES).toString(),
                category = "alert",
                severity = "warning",
                nodeAlias = "示例东京节点 + 示例俄勒冈节点",
                periodKey = "2026-12-01",
                direction = "egress",
                bytes = "180000000000",
                action = "quota_warning",
                result = "90%",
                message = "流量预警：共享池已达 90%（180.00 GB / 200.00 GB），距 195 GB 触发线还剩 15 GB"
            ),
            AuditEventDto(
                eventId = "demo_ev_2",
                timestampUtc = now.minus(2, ChronoUnit.HOURS).toString(),
                category = "member",
                severity = "info",
                nodeAlias = "示例东京节点",
                action = "guest_device_approved",
                result = "approved",
                message = "已批准示例成员「同学小周」设备「小周手机」接入示例东京节点（10.66.66.4/32）"
            )
        )
    }
}
