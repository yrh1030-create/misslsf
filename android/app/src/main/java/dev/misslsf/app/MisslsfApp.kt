package dev.misslsf.app

import android.app.Application
import dev.misslsf.app.core.SyncWorker

class MisslsfApp : Application() {
    override fun onCreate() {
        super.onCreate()
        SyncWorker.ensureChannel(this)
        SyncWorker.schedule(this)
    }
}
