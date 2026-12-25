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

/**
 * Periodic background sync worker (zero author push server baseline).
 * Fetches unread cloud events and surfaces local Android notifications when permitted.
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

        for (acc in accounts) {
            runCatching {
                val dash = api.getDashboard(acc, TimeZone.getDefault().id)
                store.saveCachedDashboard(acc.connectionId, dash)
                if (dash.unreadAlertCount > 0) {
                    val events = api.listEvents(acc).events.filter { !it.read }
                    val latest = events.firstOrNull()
                    if (latest != null) {
                        postLocalNotification(
                            applicationContext,
                            acc.connectionId.hashCode(),
                            "[misslsf] ${acc.label} 新提醒 (${dash.unreadAlertCount})",
                            latest.message
                        )
                    }
                }
            }
        }
        return Result.success()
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
