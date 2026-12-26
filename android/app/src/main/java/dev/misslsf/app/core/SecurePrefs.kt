package dev.misslsf.app.core

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.security.KeyStore

/**
 * Opens the encrypted credential store. Tokens are NEVER written to disk in plaintext:
 * a damaged store is reset (the user pairs again), and without a working Keystore
 * credentials only live in memory until the process ends.
 */
internal class SecurePrefs private constructor(
    val prefs: SharedPreferences,
    val notice: String?
) {
    companion object {
        private const val ENCRYPTED = "misslsf_accounts_enc"
        private const val LEGACY_PLAINTEXT = "misslsf_accounts_fallback"
        private const val ATTEMPTS = 3

        private var shared: SecurePrefs? = null

        /** One instance per process, so the UI and SyncWorker always see the same tokens. */
        @Synchronized
        fun open(context: Context): SecurePrefs =
            shared ?: create(context).also {
                migrateLegacy(context, it.prefs)
                shared = it
            }

        private fun create(context: Context): SecurePrefs {
            // Keystore failures are often transient, so retry before discarding anything.
            repeat(ATTEMPTS) { attempt ->
                runCatching { encrypted(context) }.onSuccess { return SecurePrefs(it, null) }
                if (attempt < ATTEMPTS - 1) Thread.sleep(100)
            }
            runCatching {
                context.deleteSharedPreferences(ENCRYPTED)
                KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                    .deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS)
                encrypted(context)
            }.onSuccess {
                return SecurePrefs(it, "本机加密存储已损坏并重置，请重新配对")
            }
            return SecurePrefs(
                MemoryPreferences(),
                "本机安全存储不可用，配对信息不会保存，关闭应用后需重新配对"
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

        /** Moves tokens that versions before 1.3.3 may have left in plaintext, then deletes the file. */
        private fun migrateLegacy(context: Context, target: SharedPreferences) {
            val legacy = context.getSharedPreferences(LEGACY_PLAINTEXT, Context.MODE_PRIVATE)
            val values = legacy.all
            if (values.isEmpty()) return
            if (target.getString("accounts_json", null) == null) {
                val editor = target.edit()
                values.forEach { (key, value) -> if (value is String) editor.putString(key, value) }
                editor.commit()
            }
            context.deleteSharedPreferences(LEGACY_PLAINTEXT)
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
