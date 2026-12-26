package dev.misslsf.app.core

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException

/**
 * Opens the encrypted credential store. Tokens are NEVER written to disk in plaintext:
 * - Only confirmed cryptographic/keystore corruption resets the encrypted store.
 * - Transient keystore/IO failures fall back to process-lifetime memory WITHOUT deleting disk data,
 *   so the next app launch can retry cleanly.
 * - Legacy plaintext migration deletes the old file ONLY after commit() succeeds AND read-back matches.
 */
internal class SecurePrefs internal constructor(
    val prefs: SharedPreferences,
    val notice: String?,
    val isPersistent: Boolean = true
) {
    companion object {
        private const val ENCRYPTED = "misslsf_accounts_enc"
        private const val LEGACY_PLAINTEXT = "misslsf_accounts_fallback"
        private const val ATTEMPTS = 3

        const val NOTICE_RESET_CORRUPTED = "本机加密存储已损坏并重置，请重新配对"
        const val NOTICE_TRANSIENT_MEMORY =
            "本机安全存储暂时不可用，本次仅在内存运行且未清除原加密数据；重启应用将重试，如需立即使用请重新配对"
        const val NOTICE_UNAVAILABLE_MEMORY =
            "本机安全存储不可用，配对信息不会保存，关闭应用后需重新配对"
        const val NOTICE_MIGRATION_FAILED =
            "旧配对数据迁移校验失败，未删除原记录，请重试或重新配对"

        private var shared: SecurePrefs? = null

        /** One instance per process, so the UI and SyncWorker always see the same tokens. */
        @Synchronized
        fun open(context: Context): SecurePrefs =
            shared ?: openWith(
                opener = { encrypted(context) },
                resetter = {
                    context.deleteSharedPreferences(ENCRYPTED)
                    KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                        .deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS)
                },
                legacyRead = {
                    context.getSharedPreferences(LEGACY_PLAINTEXT, Context.MODE_PRIVATE).all
                },
                legacyDelete = {
                    context.deleteSharedPreferences(LEGACY_PLAINTEXT)
                }
            ).also { shared = it }

        internal fun openWith(
            opener: () -> SharedPreferences,
            resetter: () -> Unit,
            legacyRead: () -> Map<String, *>,
            legacyDelete: () -> Unit,
            sleep: (Long) -> Unit = { Thread.sleep(it) }
        ): SecurePrefs {
            val opened = createWith(opener, resetter, sleep)
            return migrateLegacyWith(opened, legacyRead, legacyDelete)
        }

        internal fun isPermanentCorruption(t: Throwable?): Boolean {
            var cur = t
            val visited = HashSet<Throwable>()
            while (cur != null && visited.add(cur)) {
                when (cur) {
                    is AEADBadTagException,
                    is BadPaddingException,
                    is InvalidKeyException,
                    is UnrecoverableKeyException -> return true
                }
                val cls = cur.javaClass.name
                if (cls == "android.security.keystore.KeyPermanentlyInvalidatedException" ||
                    cls.endsWith("InvalidProtocolBufferException")
                ) {
                    return true
                }
                val msg = cur.message?.lowercase().orEmpty()
                if (cur is GeneralSecurityException && (
                        msg.contains("decryption failed") ||
                        msg.contains("cannot decrypt") ||
                        msg.contains("mac check") ||
                        msg.contains("keyset") ||
                        msg.contains("tag mismatch") ||
                        msg.contains("corrupt") ||
                        msg.contains("invalidated")
                    )
                ) {
                    return true
                }
                if (cur is SecurityException && (
                        msg.contains("decryption failed") ||
                        msg.contains("cannot decrypt") ||
                        msg.contains("keyset") ||
                        msg.contains("corrupt")
                    )
                ) {
                    return true
                }
                if (cur is IOException && msg.contains("corrupt")) {
                    return true
                }
                cur = cur.cause
            }
            return false
        }

        private fun createWith(
            opener: () -> SharedPreferences,
            resetter: () -> Unit,
            sleep: (Long) -> Unit
        ): SecurePrefs {
            var lastError: Throwable? = null
            // Keystore failures are often transient, so retry before deciding.
            repeat(ATTEMPTS) { attempt ->
                val res = runCatching { opener() }
                res.onSuccess { return SecurePrefs(it, null, isPersistent = true) }
                lastError = res.exceptionOrNull()
                if (attempt < ATTEMPTS - 1) sleep(100)
            }

            // Never wipe encrypted disk data or master key on transient failures!
            if (!isPermanentCorruption(lastError)) {
                return SecurePrefs(
                    MemoryPreferences(),
                    NOTICE_TRANSIENT_MEMORY,
                    isPersistent = false
                )
            }

            runCatching {
                resetter()
                opener()
            }.onSuccess {
                return SecurePrefs(it, NOTICE_RESET_CORRUPTED, isPersistent = true)
            }

            return SecurePrefs(
                MemoryPreferences(),
                NOTICE_UNAVAILABLE_MEMORY,
                isPersistent = false
            )
        }

        private fun encrypted(context: Context): SharedPreferences {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                context,
                ENCRYPTED,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        }

        /**
         * Moves tokens that versions before 1.3.3 may have left in plaintext.
         * Deletes LEGACY_PLAINTEXT ONLY when persistent encrypted storage commits AND reads back identically.
         * When running in memory-only fallback, NEVER deletes the legacy file or silently discards accounts.
         */
        private fun migrateLegacyWith(
            opened: SecurePrefs,
            legacyRead: () -> Map<String, *>,
            legacyDelete: () -> Unit
        ): SecurePrefs {
            val values = runCatching { legacyRead() }.getOrElse { return opened }
            if (values.isEmpty()) return opened

            if (!opened.isPersistent) {
                // In memory-only mode, do not delete legacy data or pretend migration succeeded.
                return opened
            }

            val target = opened.prefs
            val existing = runCatching { target.getString("accounts_json", null) }.getOrNull()
            if (existing != null) {
                runCatching { legacyDelete() }
                return opened
            }

            val stringEntries = LinkedHashMap<String, String>()
            values.forEach { (key, value) ->
                if (value is String) stringEntries[key] = value
            }
            if (stringEntries.isEmpty()) {
                runCatching { legacyDelete() }
                return opened
            }

            val committed = runCatching {
                val editor = target.edit()
                stringEntries.forEach { (key, value) -> editor.putString(key, value) }
                editor.commit()
            }.getOrDefault(false)

            val verified = committed && runCatching {
                stringEntries.all { (key, expected) -> target.getString(key, null) == expected }
            }.getOrDefault(false)

            if (verified) {
                runCatching { legacyDelete() }
                return opened
            }

            val notice = opened.notice ?: NOTICE_MIGRATION_FAILED
            return SecurePrefs(target, notice, isPersistent = true)
        }
    }
}

/** Process-lifetime SharedPreferences that never touches disk. */
internal class MemoryPreferences : SharedPreferences {
    private val values = HashMap<String, Any>()

    private fun value(key: String?): Any? =
        if (key == null) null else synchronized(values) { values[key] }

    override fun getAll(): MutableMap<String, *> = synchronized(values) { HashMap(values) }
    override fun getString(key: String?, defValue: String?): String? = value(key) as? String ?: defValue
    override fun getInt(key: String?, defValue: Int): Int = value(key) as? Int ?: defValue
    override fun getLong(key: String?, defValue: Long): Long = value(key) as? Long ?: defValue
    override fun getFloat(key: String?, defValue: Float): Float = value(key) as? Float ?: defValue
    override fun getBoolean(key: String?, defValue: Boolean): Boolean = value(key) as? Boolean ?: defValue

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
        (value(key) as? Set<String>)?.toMutableSet() ?: defValues

    override fun contains(key: String?): Boolean = value(key) != null
    override fun edit(): SharedPreferences.Editor = MemoryEditor()

    // Nothing in the app observes credential changes through this interface.
    override fun registerOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?
    ) = Unit

    override fun unregisterOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?
    ) = Unit

    private inner class MemoryEditor : SharedPreferences.Editor {
        private val changes = LinkedHashMap<String, Any?>()
        private var clearFirst = false

        private fun put(key: String?, value: Any?): SharedPreferences.Editor {
            if (key != null) changes[key] = value
            return this
        }

        override fun putString(key: String?, value: String?) = put(key, value)
        override fun putStringSet(key: String?, values: MutableSet<String>?) = put(key, values?.toSet())
        override fun putInt(key: String?, value: Int) = put(key, value)
        override fun putLong(key: String?, value: Long) = put(key, value)
        override fun putFloat(key: String?, value: Float) = put(key, value)
        override fun putBoolean(key: String?, value: Boolean) = put(key, value)
        override fun remove(key: String?) = put(key, null)

        override fun clear(): SharedPreferences.Editor {
            clearFirst = true
            return this
        }

        override fun commit(): Boolean {
            synchronized(this@MemoryPreferences.values) {
                val target = this@MemoryPreferences.values
                if (clearFirst) target.clear()
                changes.forEach { (key, value) -> if (value == null) target.remove(key) else target[key] = value }
            }
            return true
        }

        override fun apply() {
            commit()
        }
    }
}
