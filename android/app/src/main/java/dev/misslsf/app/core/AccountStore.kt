package dev.misslsf.app.core

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

@Serializable
data class AccountProfile(
    val connectionId: String,
    val label: String,
    val provider: String = "gcp",
    val projectId: String,
    val endpoint: String,
    val deviceId: String,
    val accessToken: String,
    val refreshToken: String,
    val accessTokenExpiresAtUtc: String = "",
    val isDemo: Boolean = false
)

/**
 * Minimal credential store interface so ApiClient can always read/write the freshest
 * rotated tokens atomically and remain 100% unit-testable on JVM.
 */
interface CredentialStore {
    fun getAccount(connectionId: String): AccountProfile?
    fun updateTokens(
        connectionId: String,
        accessToken: String,
        refreshToken: String,
        accessTokenExpiresAtUtc: String = ""
    ): AccountProfile?
}

/**
 * Isolated per-account credential and offline cache store backed by Android Keystore.
 * Zero developer credentials, endpoints, or billing IDs are bundled in the APK.
 */
class AccountStore(private val context: Context) : CredentialStore {

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    private val prefs: SharedPreferences by lazy {
        runCatching {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                context,
                "misslsf_accounts_enc",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        }.getOrElse {
            // Fallback only if hardware keystore unavailable in emulator/unit environment
            context.getSharedPreferences("misslsf_accounts_fallback", Context.MODE_PRIVATE)
        }
    }

    private val cacheDir: File by lazy {
        File(context.filesDir, "account_caches").apply { mkdirs() }
    }

    @Synchronized
    fun listAccounts(): List<AccountProfile> {
        val raw = prefs.getString("accounts_json", null) ?: return emptyList()
        return runCatching { json.decodeFromString<List<AccountProfile>>(raw) }.getOrDefault(emptyList())
    }

    @Synchronized
    override fun getAccount(connectionId: String): AccountProfile? =
        listAccounts().firstOrNull { it.connectionId == connectionId }

    @Synchronized
    fun getActiveAccountId(): String? = prefs.getString("active_connection_id", null)

    @Synchronized
    fun setActiveAccountId(connectionId: String?) {
        prefs.edit().apply {
            if (connectionId == null) remove("active_connection_id")
            else putString("active_connection_id", connectionId)
        }.apply()
    }

    @Synchronized
    fun saveAccount(profile: AccountProfile) {
        val list = listAccounts().filterNot { it.connectionId == profile.connectionId } + profile
        prefs.edit()
            .putString("accounts_json", json.encodeToString(list))
            .putString("active_connection_id", profile.connectionId)
            .commit()
    }

    @Synchronized
    override fun updateTokens(
        connectionId: String,
        accessToken: String,
        refreshToken: String,
        accessTokenExpiresAtUtc: String
    ): AccountProfile? {
        var result: AccountProfile? = null
        val updated = listAccounts().map {
            if (it.connectionId == connectionId) {
                val next = it.copy(
                    accessToken = accessToken,
                    refreshToken = refreshToken,
                    accessTokenExpiresAtUtc = accessTokenExpiresAtUtc.ifBlank { it.accessTokenExpiresAtUtc }
                )
                result = next
                next
            } else it
        }
        prefs.edit().putString("accounts_json", json.encodeToString(updated)).commit()
        return result
    }

    @Synchronized
    fun removeAccount(connectionId: String) {
        val remaining = listAccounts().filterNot { it.connectionId == connectionId }
        prefs.edit().putString("accounts_json", json.encodeToString(remaining)).commit()
        File(cacheDir, "dash_${safeName(connectionId)}.json").delete()
        if (getActiveAccountId() == connectionId) {
            setActiveAccountId(remaining.firstOrNull()?.connectionId)
        }
    }

    fun saveCachedDashboard(connectionId: String, dash: DashboardResponseDto) {
        runCatching {
            File(cacheDir, "dash_${safeName(connectionId)}.json")
                .writeText(json.encodeToString(dash))
        }
    }

    fun loadCachedDashboard(connectionId: String): DashboardResponseDto? = runCatching {
        val f = File(cacheDir, "dash_${safeName(connectionId)}.json")
        if (!f.exists()) null else json.decodeFromString<DashboardResponseDto>(f.readText())
    }.getOrNull()

    fun saveOfflinePolicyDraft(connectionId: String, draftJson: String) {
        prefs.edit().putString("draft_${safeName(connectionId)}", draftJson).apply()
    }

    fun loadOfflinePolicyDraft(connectionId: String): String? =
        prefs.getString("draft_${safeName(connectionId)}", null)

    fun clearOfflinePolicyDraft(connectionId: String) {
        prefs.edit().remove("draft_${safeName(connectionId)}").apply()
    }

    private fun safeName(id: String): String = id.replace(Regex("[^a-zA-Z0-9_-]"), "_")

    companion object {
        val DEMO_PROFILE = AccountProfile(
            connectionId = "demo_local_sandbox",
            label = "本地演示账户",
            provider = "demo",
            projectId = "demo-project-sandbox",
            endpoint = "demo://local",
            deviceId = "demo_device",
            accessToken = "",
            refreshToken = "",
            isDemo = true
        )
    }
}
