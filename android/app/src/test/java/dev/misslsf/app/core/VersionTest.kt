package dev.misslsf.app.core

import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test

class VersionTest {
    @Test fun telemetryDistinguishesUnknownAndEmpty() {
        val old = Json.decodeFromString<NodeCapabilityHealthDto>("{}")
        assertNull(old.pendingDeltas)
        assertEquals("", old.agentVersion)
        val live = Json.decodeFromString<NodeCapabilityHealthDto>(
            """{"agentVersion":"1.3.1","pendingDeltas":0,"uploadError":"HTTP 429"}""")
        assertEquals(0L, live.pendingDeltas)
        assertEquals("HTTP 429", live.uploadError)
    }
}
