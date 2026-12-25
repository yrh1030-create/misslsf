package dev.misslsf.app.core

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Ensures Go nil slices/maps serialized as JSON `null` never throw JsonDecodingException on Android.
 */
class ApiSerializationTest {

    @OptIn(ExperimentalSerializationApi::class)
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
        explicitNulls = false
        isLenient = true
    }

    @Test
    fun registrationDeadlinesAndConfirmedDeletion() {
        val members = json.decodeFromString<MembersListResponseDto>(
            """{"members":[{"memberId":"old"},{"memberId":"new","registrationDeadlineUtc":"2026-12-25T09:10:00Z"}]}"""
        ).members
        assertEquals("", members.first().registrationDeadlineUtc)
        assertEquals("2026-12-25T09:10:00Z", members.last().registrationDeadlineUtc)
        val request = json.encodeToString(MemberActionRequestDto(action = "delete_member", confirmed = true))
        assertTrue(request.contains("\"delete_member\""))
        assertTrue(request.contains("\"confirmed\":true"))
    }

    @Test
    fun decodesGoNullSlicesGracefully() {
        val m = json.decodeFromString<MembersListResponseDto>("""{"members":null}""")
        assertTrue(m.members.isEmpty())

        val g = json.decodeFromString<GuestRequestsListResponseDto>("""{"requests":null}""")
        assertTrue(g.requests.isEmpty())

        val o = json.decodeFromString<ObservedPeersListResponseDto>("""{"observedPeers":null}""")
        assertTrue(o.observedPeers.isEmpty())

        val e = json.decodeFromString<AuditEventsListResponseDto>("""{"events":null}""")
        assertTrue(e.events.isEmpty())

        val d = json.decodeFromString<DashboardResponseDto>(
            """{"projectId":"p1","dailySeries":null,"nodes":null,"policies":null}"""
        )
        assertEquals("p1", d.projectId)
        assertTrue(d.dailySeries.isEmpty())
        assertTrue(d.nodes.isEmpty())
        assertTrue(d.policies.isEmpty())

        val nd = json.decodeFromString<NodeDetailResponseDto>(
            """{"node":{"nodeKey":"p/z/n","activeLocks":null},"recentActions":null}"""
        )
        assertTrue(nd.node.activeLocks.isEmpty())
        assertTrue(nd.recentActions.isEmpty())
    }
}
