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
    @Test
    fun deviceCodeHistoryHasNoPlaintextAndOwnerRequestHasNoAdminRole() {
        val history = json.decodeFromString<CodeListDto>(
            """{"items":[{"inviteId":"dc_test","displayName":"小周","memberId":"m","purpose":"member","expiresAtUtc":"2026-12-26T00:00:00Z","joinUrl":"https://example.invalid/join","tail":"A234","status":"waiting","summary":"20 GB","scope":null}]}"""
        )
        assertEquals("", history.items.single().code)
        val body = json.encodeToString(IssueCodeDto(purpose = "self", allowedNodes = listOf("a","b")))
        assertTrue(!body.contains("admin") && !body.contains("privateKey"))
        assertEquals(listOf("a", "b"), json.decodeFromString<IssueCodeDto>(body).allowedNodes)
    }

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

    @Test
    fun decodesV12WebClashContractsAndCapabilities() {
        val health = json.decodeFromString<UnifiedHealthResponseDto>(
            """{"status":"ok","apiVersion":"1.2.0","capabilities":["web_clash_v2"],"nodes":null}"""
        )
        assertTrue(health.capabilities.contains("web_clash_v2"))

        val inv = json.decodeFromString<InviteDto>(
            """{"inviteId":"inv_1","mode":"web_clash","displayName":"同学小周","shareUrl":"https://example.run.app/invite#abc","shareText":"测试邀请","expiresAtUtc":"2026-12-25T10:10:00Z"}"""
        )
        assertEquals("web_clash", inv.mode)
        assertTrue(inv.shareUrl.contains("#abc"))

        val reqs = json.decodeFromString<GuestRequestsListResponseDto>(
            """{"requests":[{"requestId":"gr_1","mode":"web_clash","memberName":"同学小周","deviceLabel":"小米手机","platform":"android","verifyCode":"48217360","verifyCodeDisplay":"4821 7360","requestVersion":2,"permissionVersion":3,"status":"pending_approval","expiresAtUtc":"2026-12-25T10:10:00Z","reviewExpiresAtUtc":"2026-12-25T10:10:00Z","nodes":[{"nodeRef":"nr_1","nodeKey":"p/z/n1","nodeAlias":"东京节点","status":"preparing","connectedObserved":false,"canRetry":true}]}]}"""
        )
        assertEquals(1, reqs.requests.size)
        val r = reqs.requests.first()
        assertEquals("web_clash", r.mode)
        assertEquals("4821 7360", r.verifyCodeDisplay)
        assertEquals(2L, r.requestVersion)
        assertEquals(3L, r.permissionVersion)
        assertEquals(1, r.nodes.size)
        assertEquals("东京节点", r.nodes.first().nodeAlias)
        assertTrue(r.nodes.first().canRetry)

        val approvePayload = json.encodeToString(
            ApproveGuestRequestV12Dto(verifiedCodeConfirmed = true, expectedRequestVersion = 2, expectedPermissionVersion = 3)
        )
        assertTrue(approvePayload.contains("\"verifiedCodeConfirmed\":true"))
        assertTrue(approvePayload.contains("\"expectedPermissionVersion\":3"))
    }
}
