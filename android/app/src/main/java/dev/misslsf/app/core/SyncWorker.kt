package dev.misslsf.app.core

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.TimeZone
import java.util.concurrent.TimeUnit

internal interface BackgroundAlertClient {
    suspend fun getAlertsSummary(acc: AccountProfile): AlertsSummaryResponseDto
    suspend fun getDashboard(acc: AccountProfile, timezone: String): DashboardResponseDto
    suspend fun listEvents(acc: AccountProfile): AuditEventsListResponseDto
}

internal interface BackgroundSyncStorage {
    fun getLastNotifiedEventId(connectionId: String): String?
    fun setLastNotifiedEventId(connectionId: String, eventId: String)
    fun saveCachedDashboard(connectionId: String, dash: DashboardResponseDto)
}

internal data class SyncAlertOutcome(
    val succeeded: Boolean,
    val usedLegacyFallback: Boolean = false,
    val notifiedEventId: String? = null,
    val unreadCount: Int? = null
)

internal fun formatUnreadBadge(count: Int): String =
    if (count > 99) "99+" else count.coerceAtLeast(0).toString()

/**
 * Pure JVM-testable background sync logic (R3/R2):
 * - Calls ONLY lightweight GET /api/v1/alerts/summary on v1.3.4+ servers (never fetches full dashboard/trends/events).
 * - Never overwrites offline dashboard cache with empty data.
 * - Falls back to legacy dashboard+events ONLY on HTTP 404 (old server compatibility).
 * - Other errors (500/503/network) fail cleanly without reporting 0 unread or falling back.
 * - Deduplicates notifications per account using lastNotifiedEventId so identical events notify once
 *   and multiple accounts never interfere.
 */
internal suspend fun syncSingleAccountAlerts(
    acc: AccountProfile,
    client: BackgroundAlertClient,
    storage: BackgroundSyncStorage,
    timezoneId: String,
    notify: (id: Int, title: String, message: String) -> Unit
): SyncAlertOutcome {
    if (acc.isDemo) return SyncAlertOutcome(succeeded = true)

    val summary = try {
        client.getAlertsSummary(acc)
    } catch (e: ApiException) {
        if (e.httpCode != 404) {
            return SyncAlertOutcome(succeeded = false)
        }
        return syncLegacyFallback(acc, client, storage, timezoneId, notify)
    } catch (_: Throwable) {
        return SyncAlertOutcome(succeeded = false)
    }

    val latest = summary.latestUnread
    if (summary.unreadCount > 0 && latest != null && latest.eventId.isNotBlank()) {
        val prevId = storage.getLastNotifiedEventId(acc.connectionId)
        if (prevId != latest.eventId) {
            val badge = formatUnreadBadge(summary.unreadCount)
            notify(
                acc.connectionId.hashCode(),
                "[misslsf] ${acc.label} 新提醒 ($badge)",
                latest.message
            )
            storage.setLastNotifiedEventId(acc.connectionId, latest.eventId)
            return SyncAlertOutcome(
                succeeded = true,
                usedLegacyFallback = false,
                notifiedEventId = latest.eventId,
                unreadCount = summary.unreadCount
            )
        }
    }
    return SyncAlertOutcome(
        succeeded = true,
        usedLegacyFallback = false,
        notifiedEventId = null,
        unreadCount = summary.unreadCount
    )
}

private suspend fun syncLegacyFallback(
    acc: AccountProfile,
    client: BackgroundAlertClient,
    storage: BackgroundSyncStorage,
    timezoneId: String,
    notify: (id: Int, title: String, message: String) -> Unit
): SyncAlertOutcome {
    return runCatching {
        val dash = client.getDashboard(acc, timezoneId)
        // Only save dashboard cache when legacy server returns a real non-empty dashboard response.
        if (dash.projectId.isNotBlank() || dash.syncedAtUtc.isNotBlank() || dash.nodes.isNotEmpty()) {
            storage.saveCachedDashboard(acc.connectionId, dash)
        }
        var notifiedId: String? = null
        if (dash.unreadAlertCount > 0) {
            val latest = client.listEvents(acc).events.firstOrNull { !it.read }
            if (latest != null && latest.eventId.isNotBlank()) {
                val prevId = storage.getLastNotifiedEventId(acc.connectionId)
                if (prevId != latest.eventId) {
                    val badge = formatUnreadBadge(dash.unreadAlertCount)
                    notify(
                        acc.connectionId.hashCode(),
                        "[misslsf] ${acc.label} 新提醒 ($badge)",
                        latest.message
                    )
                    storage.setLastNotifiedEventId(acc.connectionId, latest.eventId)
                    notifiedId = latest.eventId
                }
            }
        }
        SyncAlertOutcome(
            succeeded = true,
            usedLegacyFallback = true,
            notifiedEventId = notifiedId,
            unreadCount = dash.unreadAlertCount
        )
    }.getOrElse {
        SyncAlertOutcome(succeeded = false, usedLegacyFallback = true)
    }
}

/**
 * Periodic background sync worker (zero author push server baseline).
 * Fetches lightweight unread alert summaries and surfaces local Android notifications when permitted.
 * Real-time alerts are delivered independently via user-configured Gmail SMTP / Webhook.
 */
class SyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val store = AccountStore(applicationContext)
        val api = ApiClient(store)
        val accounts = store.listAccounts().filterNot { it.isDemo }
        if (accounts.isEmpty()) return Result.success()

        ensureChannel(applicationContext)

        val clientAdapter = object : BackgroundAlertClient {
            override suspend fun getAlertsSummary(acc: AccountProfile) = api.getAlertsSummary(acc)
            override suspend fun getDashboard(acc: AccountProfile, timezone: String) = api.getDashboard(acc, timezone)
            override suspend fun listEvents(acc: AccountProfile) = api.listEvents(acc)
        }
        val storageAdapter = object : BackgroundSyncStorage {
            override fun getLastNotifiedEventId(connectionId: String) = store.getLastNotifiedEventId(connectionId)
            override fun setLastNotifiedEventId(connectionId: String, eventId: String) = store.setLastNotifiedEventId(connectionId, eventId)
            override fun saveCachedDashboard(connectionId: String, dash: DashboardResponseDto) = store.saveCachedDashboard(connectionId, dash)
        }
        val tzId = TimeZone.getDefault().id
        var anyFailed = false
        for (acc in accounts) {
            val out = syncSingleAccountAlerts(
                acc = acc,
                client = clientAdapter,
                storage = storageAdapter,
                timezoneId = tzId
            ) { id, title, msg ->
                postLocalNotification(applicationContext, id, title, msg)
            }
            if (!out.succeeded) {
                anyFailed = true
            }
        }
        return if (anyFailed) Result.retry() else Result.success()
    }

    companion object {
        const val CHANNEL_ID = "misslsf_alerts"
        private const val WORK_NAME = "misslsf_periodic_sync"

        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val req = PeriodicWorkRequestBuilder<SyncWorker>(15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                req
            )
        }

        fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "misslsf 流量与安全提醒",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = "定期同步到的云端流量预警、停机结果与成员安全通知"
                }
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.createNotificationChannel(ch)
            }
        }

        fun postLocalNotification(context: Context, id: Int, title: String, message: String) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            val notif = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(message))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .build()
            NotificationManagerCompat.from(context).notify(id, notif)
        }
    }
}
