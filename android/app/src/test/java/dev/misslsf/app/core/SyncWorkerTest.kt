package dev.misslsf.app.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncWorkerTest {

    private class FakeStorage : BackgroundSyncStorage {
        val lastNotified = mutableMapOf<String, String>()
        val savedDashboards = mutableMapOf<String, DashboardResponseDto>()

        override fun getLastNotifiedEventId(connectionId: String): String? = lastNotified[connectionId]
        override fun setLastNotifiedEventId(connectionId: String, eventId: String) {
            lastNotified[connectionId] = eventId
        }
        override fun saveCachedDashboard(connectionId: String, dash: DashboardResponseDto) {
            savedDashboards[connectionId] = dash
        }
    }

    private fun account(id: String, label: String = id) = AccountProfile(
        connectionId = id,
        label = label,
        projectId = "proj-$id",
        endpoint = "https://example.invalid",
        deviceId = "dev-$id",
        accessToken = "tok",
        refreshToken = "ref"
    )

    @Test
    fun newServerIdleUnreadAndRepeatNeverCallDashboardOrEventsOrOverwriteCache() = runBlocking {
        var summaryCalls = 0
        var dashCalls = 0
        var eventsCalls = 0
        var currentSummary = AlertsSummaryResponseDto(unreadCount = 0, latestUnread = null, serverTimeUtc = "2026-12-26T12:00:00Z")

        val client = object : BackgroundAlertClient {
            override suspend fun getAlertsSummary(acc: AccountProfile): AlertsSummaryResponseDto {
                summaryCalls++
                return currentSummary
            }
            override suspend fun getDashboard(acc: AccountProfile, timezone: String): DashboardResponseDto {
                dashCalls++
                error("must not call getDashboard on v1.3.4+ server")
            }
            override suspend fun listEvents(acc: AccountProfile): AuditEventsListResponseDto {
                eventsCalls++
                error("must not call listEvents on v1.3.4+ server")
            }
        }
        val storage = FakeStorage()
        val existingCache = DashboardResponseDto(projectId = "proj-a", uniqueEgressBytes = "12345")
        storage.savedDashboards["a"] = existingCache

        val notifications = mutableListOf<Triple<Int, String, String>>()
        val accA = account("a", "主力账号")

        // 1. Idle (0 unread): only summary called, 0 notifications, cache untouched
        val r1 = syncSingleAccountAlerts(accA, client, storage, "UTC") { id, t, m -> notifications.add(Triple(id, t, m)) }
        assertTrue(r1.succeeded)
        assertFalse(r1.usedLegacyFallback)
        assertEquals(0, notifications.size)
        assertEquals(0, dashCalls)
        assertEquals(0, eventsCalls)
        assertEquals(existingCache, storage.savedDashboards["a"])

        // 2. Unread (> 99 badge formats as 99+): notifies once, never calls dashboard/events
        currentSummary = AlertsSummaryResponseDto(
            unreadCount = 128,
            latestUnread = AuditEventDto(eventId = "ev_101", message = "节点东京达到 80% 预警", read = false),
            serverTimeUtc = "2026-12-26T12:15:00Z"
        )
        val r2 = syncSingleAccountAlerts(accA, client, storage, "UTC") { id, t, m -> notifications.add(Triple(id, t, m)) }
        assertTrue(r2.succeeded)
        assertEquals("ev_101", r2.notifiedEventId)
        assertEquals(1, notifications.size)
        assertTrue(notifications[0].second.contains("(99+)"))
        assertEquals(0, dashCalls)
        assertEquals(0, eventsCalls)
        assertEquals(existingCache, storage.savedDashboards["a"])

        // 3. Same event repeated on next 15m sync: MUST NOT notify twice!
        val r3 = syncSingleAccountAlerts(accA, client, storage, "UTC") { id, t, m -> notifications.add(Triple(id, t, m)) }
        assertTrue(r3.succeeded)
        assertNull(r3.notifiedEventId)
        assertEquals(1, notifications.size)
        assertEquals(3, summaryCalls)
        assertEquals(0, dashCalls)
        assertEquals(0, eventsCalls)

        // 4. Multi-account isolation: account B with same eventId still notifies independently!
        val accB = account("b", "备用账号")
        val r4 = syncSingleAccountAlerts(accB, client, storage, "UTC") { id, t, m -> notifications.add(Triple(id, t, m)) }
        assertTrue(r4.succeeded)
        assertEquals("ev_101", r4.notifiedEventId)
        assertEquals(2, notifications.size)
        assertEquals("ev_101", storage.lastNotified["a"])
        assertEquals("ev_101", storage.lastNotified["b"])
    }

    @Test
    fun legacy404FallsBackCleanlyWhile503FailsWithoutFallbackOrZeroUnread() = runBlocking {
        var dashCalls = 0
        var eventsCalls = 0
        var summaryStatus = 404

        val client = object : BackgroundAlertClient {
            override suspend fun getAlertsSummary(acc: AccountProfile): AlertsSummaryResponseDto {
                throw ApiException(summaryStatus, ErrorResponseDto(code = "ERR", message = "err"))
            }
            override suspend fun getDashboard(acc: AccountProfile, timezone: String): DashboardResponseDto {
                dashCalls++
                return DashboardResponseDto(projectId = "proj-old", syncedAtUtc = "2026-12-26T12:00:00Z", unreadAlertCount = 2)
            }
            override suspend fun listEvents(acc: AccountProfile): AuditEventsListResponseDto {
                eventsCalls++
                return AuditEventsListResponseDto(listOf(AuditEventDto(eventId = "ev_legacy_1", message = "旧版提醒", read = false)))
            }
        }
        val storage = FakeStorage()
        val notifications = mutableListOf<Triple<Int, String, String>>()
        val acc = account("old", "旧服务")

        // 404 -> falls back to legacy dashboard + events and deduplicates
        val r404 = syncSingleAccountAlerts(acc, client, storage, "UTC") { id, t, m -> notifications.add(Triple(id, t, m)) }
        assertTrue(r404.succeeded)
        assertTrue(r404.usedLegacyFallback)
        assertEquals("ev_legacy_1", r404.notifiedEventId)
        assertEquals(1, dashCalls)
        assertEquals(1, eventsCalls)
        assertEquals(1, notifications.size)
        assertEquals("proj-old", storage.savedDashboards["old"]?.projectId)

        // 503 -> MUST NOT fall back to dashboard, MUST report failure (never 0 unread!)
        summaryStatus = 503
        val r503 = syncSingleAccountAlerts(acc, client, storage, "UTC") { id, t, m -> notifications.add(Triple(id, t, m)) }
        assertFalse(r503.succeeded)
        assertFalse(r503.usedLegacyFallback)
        assertNull(r503.unreadCount)
        assertEquals(1, dashCalls)
        assertEquals(1, eventsCalls)
        assertEquals("ev_legacy_1", storage.lastNotified["old"])
    }
}
