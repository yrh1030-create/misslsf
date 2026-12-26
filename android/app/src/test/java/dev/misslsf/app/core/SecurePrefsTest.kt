package dev.misslsf.app.core

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import javax.crypto.AEADBadTagException

class SecurePrefsTest {

    @Test
    fun transientFailureFallsBackToMemoryWithoutResettingOrDeletingLegacy() {
        var resetCalls = 0
        var legacyDeleted = false
        val opened = SecurePrefs.openWith(
            opener = { throw IOException("Keystore service temporarily unavailable") },
            resetter = { resetCalls++ },
            legacyRead = { mapOf("accounts_json" to """[{"connectionId":"c1"}]""") },
            legacyDelete = { legacyDeleted = true },
            sleep = {}
        )
        assertFalse(opened.isPersistent)
        assertEquals(0, resetCalls)
        assertFalse(legacyDeleted)
        assertEquals(SecurePrefs.NOTICE_TRANSIENT_MEMORY, opened.notice)
        assertNull(opened.prefs.getString("accounts_json", null))
    }

    @Test
    fun permanentCorruptionResetsEncryptedStoreAndNotifiesUser() {
        var resetCalls = 0
        var failUntilReset = true
        val backing = MemoryPreferences()
        val opened = SecurePrefs.openWith(
            opener = {
                if (failUntilReset) throw RuntimeException("wrap", AEADBadTagException("mac mismatch"))
                backing
            },
            resetter = {
                resetCalls++
                failUntilReset = false
            },
            legacyRead = { emptyMap<String, Any>() },
            legacyDelete = {},
            sleep = {}
        )
        assertTrue(opened.isPersistent)
        assertEquals(1, resetCalls)
        assertEquals(SecurePrefs.NOTICE_RESET_CORRUPTED, opened.notice)
    }

    @Test
    fun legacyMigrationRequiresCommitAndReadBackMatchBeforeDeleting() {
        var legacyDeleted = false
        val failingCommitPrefs = object : SharedPreferences by MemoryPreferences() {
            override fun edit(): SharedPreferences.Editor {
                val real = MemoryPreferences().edit()
                return object : SharedPreferences.Editor by real {
                    override fun commit(): Boolean = false
                }
            }
        }
        val resFail = SecurePrefs.openWith(
            opener = { failingCommitPrefs },
            resetter = {},
            legacyRead = { mapOf("accounts_json" to """[{"connectionId":"c1"}]""") },
            legacyDelete = { legacyDeleted = true },
            sleep = {}
        )
        assertFalse(legacyDeleted)
        assertEquals(SecurePrefs.NOTICE_MIGRATION_FAILED, resFail.notice)

        // Now verify successful commit + identical read-back deletes legacy plaintext.
        val goodPrefs = MemoryPreferences()
        val resOk = SecurePrefs.openWith(
            opener = { goodPrefs },
            resetter = {},
            legacyRead = {
                mapOf(
                    "accounts_json" to """[{"connectionId":"c1"}]""",
                    "active_connection_id" to "c1"
                )
            },
            legacyDelete = { legacyDeleted = true },
            sleep = {}
        )
        assertTrue(legacyDeleted)
        assertNull(resOk.notice)
        assertEquals("""[{"connectionId":"c1"}]""", resOk.prefs.getString("accounts_json", null))
        assertEquals("c1", resOk.prefs.getString("active_connection_id", null))
    }

    @Test
    fun corruptedResetFailureFallsBackToMemoryWithExplicitNotice() {
        var resetCalls = 0
        val res = SecurePrefs.openWith(
            opener = { throw AEADBadTagException("permanent corruption") },
            resetter = { resetCalls++ },
            legacyRead = { emptyMap<String, Any>() },
            legacyDelete = {},
            sleep = {}
        )
        assertEquals(1, resetCalls)
        assertFalse(res.isPersistent)
        assertNotNull(res.notice)
        assertEquals(SecurePrefs.NOTICE_UNAVAILABLE_MEMORY, res.notice)
    }
}
