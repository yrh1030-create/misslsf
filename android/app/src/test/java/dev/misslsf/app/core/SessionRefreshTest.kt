package dev.misslsf.app.core

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class SessionRefreshTest {

    private class InMemoryCredStore(initial: AccountProfile) : CredentialStore {
        private val map = ConcurrentHashMap<String, AccountProfile>().apply {
            put(initial.connectionId, initial)
        }
        override fun getAccount(connectionId: String): AccountProfile? = map[connectionId]
        override fun updateTokens(
            connectionId: String,
            accessToken: String,
            refreshToken: String,
            accessTokenExpiresAtUtc: String
        ): AccountProfile? {
            return map.computeIfPresent(connectionId) { _, prev ->
                prev.copy(
                    accessToken = accessToken,
                    refreshToken = refreshToken,
                    accessTokenExpiresAtUtc = accessTokenExpiresAtUtc.ifBlank { prev.accessTokenExpiresAtUtc }
                )
            }
        }
    }

    /** Zero-dependency tiny local HTTP/1.1 test server built on standard java.net.ServerSocket. */
    private class TinyHttpServer(
        private val handler: (method: String, path: String, authHeader: String) -> Pair<Int, String>
    ) : AutoCloseable {
        private val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        private val pool = Executors.newCachedThreadPool()
        private val running = AtomicBoolean(true)
        val baseUrl: String get() = "http://127.0.0.1:${ss.localPort}"

        init {
            pool.submit {
                while (running.get()) {
                    val sock = try { ss.accept() } catch (_: Exception) { break }
                    pool.submit {
                        sock.use { s ->
                            val rawIn = s.getInputStream()
                            fun readLineBytes(): String? {
                                val buf = java.io.ByteArrayOutputStream()
                                var prev = -1
                                while (true) {
                                    val b = rawIn.read()
                                    if (b == -1) return if (buf.size() == 0) null else buf.toString("UTF-8")
                                    if (b == '\n'.code) {
                                        val str = buf.toString("UTF-8")
                                        return if (prev == '\r'.code && str.endsWith("\r")) str.dropLast(1) else str
                                    }
                                    buf.write(b)
                                    prev = b
                                }
                            }
                            val reqLine = readLineBytes() ?: return@use
                            val parts = reqLine.split(" ")
                            val method = parts.getOrElse(0) { "GET" }
                            val path = parts.getOrElse(1) { "/" }
                            var auth = ""
                            var contentLen = 0
                            while (true) {
                                val h = readLineBytes() ?: break
                                if (h.isEmpty()) break
                                if (h.startsWith("Authorization:", ignoreCase = true)) {
                                    auth = h.substringAfter(":").trim()
                                } else if (h.startsWith("Content-Length:", ignoreCase = true)) {
                                    contentLen = h.substringAfter(":").trim().toIntOrNull() ?: 0
                                }
                            }
                            if (contentLen > 0) {
                                val bodyBuf = ByteArray(contentLen)
                                var read = 0
                                while (read < contentLen) {
                                    val n = rawIn.read(bodyBuf, read, contentLen - read)
                                    if (n <= 0) break
                                    read += n
                                }
                            }
                            val (status, body) = handler(method, path, auth)
                            val bodyBytes = body.toByteArray(Charsets.UTF_8)
                            val resp = buildString {
                                append("HTTP/1.1 $status OK\r\n")
                                append("Content-Type: application/json\r\n")
                                append("Content-Length: ${bodyBytes.size}\r\n")
                                append("Connection: close\r\n\r\n")
                            }
                            val out = s.getOutputStream()
                            out.write(resp.toByteArray(Charsets.UTF_8))
                            out.write(bodyBytes)
                            out.flush()
                        }
                    }
                }
            }
        }

        override fun close() {
            running.set(false)
            runCatching { ss.close() }
            pool.shutdownNow()
        }
    }

    @Test
    fun createInviteWithStaleCallerAccountAutoRefreshesAndSucceeds() = runBlocking {
        val refreshCount = AtomicInteger(0)
        TinyHttpServer { _, path, auth ->
            when (path) {
                "/api/v1/auth/refresh" -> {
                    val count = refreshCount.incrementAndGet()
                    200 to """{"accessToken":"access_fresh_$count","refreshToken":"refresh_fresh_$count","expiresAtUtc":"2099-01-01T00:00:00Z"}"""
                }
                "/api/v1/members/invites" -> {
                    if (auth != "Bearer access_fresh_1") {
                        401 to """{"code":"TOKEN_EXPIRED","message":"token expired"}"""
                    } else {
                        201 to """{"inviteId":"inv_1","inviteCode":"INV-TEST-001","displayName":"同学A","status":"active"}"""
                    }
                }
                else -> 404 to "{}"
            }
        }.use { server ->
            val staleCallerAcc = AccountProfile(
                connectionId = "conn_1",
                label = "主项目",
                projectId = "proj-1",
                endpoint = server.baseUrl,
                deviceId = "dev_1",
                accessToken = "access_expired_0",
                refreshToken = "refresh_stale_0"
            )
            // CredentialStore holds latest valid refresh token while caller passes stale in-memory AccountProfile
            val storeAcc = staleCallerAcc.copy(accessToken = "access_expired_1", refreshToken = "refresh_valid_1")
            val store = InMemoryCredStore(storeAcc)

            var callbackProfile: AccountProfile? = null
            val api = ApiClient(store, onTokensUpdated = { callbackProfile = it })

            val invite = api.createInvite(
                staleCallerAcc,
                CreateInviteRequestDto(displayName = "同学A", allowedNodes = listOf("proj-1/zone/vm"))
            )
            assertEquals("INV-TEST-001", invite.inviteCode)
            assertEquals(1, refreshCount.get())
            assertEquals("access_fresh_1", store.getAccount("conn_1")?.accessToken)
            assertEquals("refresh_fresh_1", callbackProfile?.refreshToken)
        }
    }

    @Test
    fun concurrentExpiredRequestsTriggerOnlyOneRefreshAndAllSucceed() = runBlocking {
        val refreshCount = AtomicInteger(0)
        TinyHttpServer { _, path, auth ->
            when (path) {
                "/api/v1/auth/refresh" -> {
                    Thread.sleep(60)
                    val n = refreshCount.incrementAndGet()
                    200 to """{"accessToken":"access_shared_$n","refreshToken":"refresh_shared_$n","expiresAtUtc":"2099-01-01T00:00:00Z"}"""
                }
                "/api/v1/members" -> {
                    if (auth == "Bearer access_shared_1") {
                        200 to """{"members":[]}"""
                    } else {
                        401 to """{"code":"TOKEN_EXPIRED","message":"token expired"}"""
                    }
                }
                else -> 404 to "{}"
            }
        }.use { server ->
            val acc = AccountProfile(
                connectionId = "conn_race",
                label = "竞态测试",
                projectId = "proj-r",
                endpoint = server.baseUrl,
                deviceId = "dev_r",
                accessToken = "access_old",
                refreshToken = "refresh_old"
            )
            val api = ApiClient(InMemoryCredStore(acc))
            val results = (1..5).map { async { api.listMembers(acc) } }.awaitAll()
            assertEquals(5, results.size)
            assertEquals(1, refreshCount.get())
        }
    }

    @Test
    fun revokedDeviceIsRejectedImmediatelyWithoutSilentBypass() = runBlocking {
        val refreshCalled = AtomicBoolean(false)
        TinyHttpServer { _, path, _ ->
            if (path == "/api/v1/auth/refresh") {
                refreshCalled.set(true)
                401 to """{"code":"DEVICE_REVOKED","message":"device revoked"}"""
            } else {
                401 to """{"code":"DEVICE_REVOKED","message":"device revoked"}"""
            }
        }.use { server ->
            val acc = AccountProfile(
                connectionId = "conn_rev",
                label = "已撤销",
                projectId = "proj-x",
                endpoint = server.baseUrl,
                deviceId = "dev_rev",
                accessToken = "access_rev",
                refreshToken = "refresh_rev",
                accessTokenExpiresAtUtc = Instant.now().plusSeconds(3600).toString()
            )
            val api = ApiClient(InMemoryCredStore(acc))
            try {
                api.listMembers(acc)
                fail("expected ApiException for revoked device")
            } catch (e: ApiException) {
                assertEquals(401, e.httpCode)
                assertEquals("DEVICE_REVOKED", e.error.code)
                assertFalse("refresh must NOT be called when DEVICE_REVOKED", refreshCalled.get())
            }
        }
    }

    @Test
    fun sanitizeErrorDtoHidesFirestoreIndexRPCAndProjectId() {
        val raw = ErrorResponseDto(
            code = "TRENDS_FAILED",
            message = "rpc error: code = FailedPrecondition desc = The query requires an index. https://console.firebase.google.com/v1/r/project/secret-proj-42/firestore/indexes?create_composite=abc"
        )
        val clean = ApiClient.sanitizeErrorDto(500, raw)
        assertEquals("DB_INDEX_REQUIRED", clean.code)
        assertFalse(clean.message.contains("FailedPrecondition"))
        assertFalse(clean.message.contains("console.firebase.google.com"))
        assertFalse(clean.message.contains("secret-proj-42"))
        assertTrue(clean.message.contains("索引"))
    }
}
