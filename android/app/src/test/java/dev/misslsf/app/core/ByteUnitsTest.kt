package dev.misslsf.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ByteUnitsTest {

    @Test
    fun exactGbAndGibParsing() {
        assertEquals(200_000_000_000L, ByteUnits.parseQuotaBytes("200", DisplayUnit.GB).getOrThrow())
        assertEquals(214_748_364_800L, ByteUnits.parseQuotaBytes("200", DisplayUnit.GiB).getOrThrow())
        assertEquals(ByteUnits.PRESET_GCP_200_GIB_BYTES, 214_748_364_800L)
        assertEquals(1_234_000_000L, ByteUnits.parseQuotaBytes("1.234", DisplayUnit.GB).getOrThrow())
    }

    @Test
    fun rejectsZeroNegativeAndTooManyDecimals() {
        assertTrue(ByteUnits.parseQuotaBytes("0", DisplayUnit.GB).isFailure)
        assertTrue(ByteUnits.parseQuotaBytes("-5", DisplayUnit.GB).isFailure)
        assertTrue(ByteUnits.parseQuotaBytes("1.2345", DisplayUnit.GB).isFailure)
        assertEquals(0L, ByteUnits.parseQuotaBytes("0", DisplayUnit.GB, allowZero = true).getOrThrow())
    }

    @Test
    fun exactRemainingNeverUsesRoundedDisplay() {
        val limit = 200_000_000_000L
        val used = limit - 1L
        assertEquals("200.00 GB", ByteUnits.formatDisplay(used, DisplayUnit.GB))
        assertEquals("1 B", ByteUnits.formatExactRemaining(limit, used, DisplayUnit.GB))
    }

    @Test
    fun displayUnitSwitchPreservesExactBytes() {
        val bytes = 200_000_000_000L
        assertEquals("186.26 GiB", ByteUnits.formatDisplay(bytes, DisplayUnit.GiB))
        assertEquals("214.75 GB", ByteUnits.formatDisplay(ByteUnits.PRESET_GCP_200_GIB_BYTES, DisplayUnit.GB))
    }
}
