package dev.misslsf.app.core

import org.junit.Assert.*
import org.junit.Test

class MemoryPreferencesTest {
    @Test fun storesRemovesAndClears() {
        val prefs = MemoryPreferences()
        val editor = prefs.edit().putString("a", "1").putInt("n", 2)
        assertNull(prefs.getString("a", null))
        editor.commit()
        assertEquals("1", prefs.getString("a", null))
        assertEquals(2, prefs.getInt("n", 0))
        prefs.edit().remove("a").apply()
        assertFalse(prefs.contains("a"))
        prefs.edit().clear().putString("b", "3").apply()
        assertEquals(setOf("b"), prefs.all.keys)
    }
}
