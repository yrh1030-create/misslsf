package dev.misslsf.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.URLEncoder
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

class ApiException(
    val httpCode: Int,
    val error: ErrorResponseDto
) : Exception(error.message.ifBlank { "HTTP $httpCode" })

/**
 * Stateless HTTPS API client talking strictly to the user's own Cloud Run control plane.
 *
 * Unified Session Auto-Renewal (Root-Cause Fix for `token expired`):
 * 1. NEVER trusts a caller's stale in-memory AccountProfile tokens; ALWAYS resolves the latest
 *    persisted (accessToken, refreshToken, expiresAtUtc) from CredentialStore before every request.
 * 2. Proactively refreshes tokens within 120s of expiry before sending requests.
 * 3. Reactively handles HTTP 401 (TOKEN_EXPIRED / UNAUTHENTICATED) across ALL authenticated
 *    endpoints using a per-account mutex + double-checked lock so concurrent requests share one
 *    refresh call and never trigger refresh-token rotation collisions.
 * 4. Immediately surfaces DEVICE_REVOKED without masking revocation security.
 * 5. Sanitizes any raw backend RPC/index/internal-URL error strings before showing to users.
 */
class ApiClient(
    private val accountStore: CredentialStore,
    var onTokensUpdated: ((AccountProfile) -> Unit)? = null,
    private val nowProvider: () -> Instant = { Instant.now() }
) {

    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
        explicitNulls = false
        isLenient = true
    }
    private val mediaJson = "application/json; charset=utf-8".toMediaType()
    private val http = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(30, TimeUnit.SECONDS)
        .build()

    private val refreshLocks = ConcurrentHashMap<String, Any>()

    suspend fun healthCheck(endpoint: String): HealthResponseDto = withContext(Dispatchers.IO) {
        val base = endpoint.trimEnd('/')
        runCatching {
            val req = Request.Builder().url("$base/api/v1/health").get().build()
            executeDecode<HealthResponseDto>(req)
        }.getOrElse {
            val req = Request.Builder().url("$base/healthz").get().build()
            executeDecode(req)
        }
    }

    suspend fun pairDevice(endpoint: String, body: PairDeviceRequestDto): PairDeviceResponseDto =
        withContext(Dispatchers.IO) {
            val url = endpoint.trimEnd('/') + "/api/v1/auth/pair"
            val req = Request.Builder()
                .url(url)
                .post(json.encodeToString(body).toRequestBody(mediaJson))
                .build()
            executeDecode(req)
        }

    suspend fun guestSubmitKeys(endpoint: String, body: GuestSubmitKeysRequestDto): GuestSubmitKeysResponseDto =
        withContext(Dispatchers.IO) {
            val url = endpoint.trimEnd('/') + "/guest/v1/submit-keys"
            val req = Request.Builder()
                .url(url)
                .post(json.encodeToString(body).toRequestBody(mediaJson))
                .build()
            executeDecode(req)
        }

    suspend fun guestPoll(endpoint: String, requestId: String, pollToken: String): GuestPollResponseDto =
        withContext(Dispatchers.IO) {
            val url = endpoint.trimEnd('/') + "/guest/v1/requests/$requestId"
            val req = Request.Builder()
                .url(url)
                .header("X-Poll-Token", pollToken)
                .get()
                .build()
            executeDecode(req)
        }

    // --- Authenticated Calls (ALL go through executeAuthedString with unified auto-renewal) ---

    suspend fun getUnifiedHealth(acc: AccountProfile): UnifiedHealthResponseDto =
        authedGet(acc, "/api/v1/health/unified")

    suspend fun getTrafficReconcile(
        acc: AccountProfile,
        todayTimezone: String,
        periodTimezone: String = "America/Los_Angeles",
        nodeKey: String = ""
    ): TrafficReconcileResponseDto {
        val nk = if (nodeKey.isBlank()) "" else "&nodeKey=${enc(nodeKey)}"
        return authedGet(
            acc,
            "/api/v1/reconcile?todayTimezone=${enc(todayTimezone)}&periodTimezone=${enc(periodTimezone)}$nk"
        )
    }

    suspend fun getDashboard(acc: AccountProfile, timezone: String): DashboardResponseDto =
        authedGet(acc, "/api/v1/dashboard?timezone=${enc(timezone)}")

    suspend fun manualSync(acc: AccountProfile): DashboardResponseDto =
        authedPost(acc, "/api/v1/sync", "{}")

    suspend fun discoverNodes(acc: AccountProfile): DiscoverResponseDto =
        authedGet(acc, "/api/v1/nodes/discover")

    suspend fun bindNodes(acc: AccountProfile, body: BindNodesRequestDto) {
        authedPostRaw(acc, "/api/v1/nodes/bind", json.encodeToString(body))
    }

    suspend fun updateNodeAlias(acc: AccountProfile, nodeKey: String, alias: String, group: String = "") {
        authedPatchRaw(acc, "/api/v1/nodes/alias", json.encodeToString(UpdateNodeAliasRequestDto(nodeKey, alias, group)))
    }

    suspend fun getNodeDetail(acc: AccountProfile, nodeKey: String): NodeDetailResponseDto =
        authedGet(acc, "/api/v1/nodes/detail?nodeKey=${enc(nodeKey)}")

    suspend fun getNodeTrends(acc: AccountProfile, nodeKey: String, granularity: String, timezone: String): NodeTrendsResponseDto =
        authedGet(acc, "/api/v1/nodes/trends?nodeKey=${enc(nodeKey)}&granularity=${enc(granularity)}&timezone=${enc(timezone)}")

    suspend fun executePower(acc: AccountProfile, nodeKey: String, action: String): ActionRecordDto =
        authedPost(acc, "/api/v1/nodes/power?nodeKey=${enc(nodeKey)}", json.encodeToString(PowerActionRequestDto(action)))

    suspend fun ackIpChange(acc: AccountProfile, nodeKey: String) {
        authedPostRaw(acc, "/api/v1/nodes/ack-ip-change?nodeKey=${enc(nodeKey)}", "{}")
    }

    suspend fun previewPolicy(acc: AccountProfile, existingPolicyId: String?, body: PolicyUpsertRequestDto): PolicyPreviewResponseDto {
        val suffix = if (existingPolicyId.isNullOrBlank()) "" else "?policyId=${enc(existingPolicyId)}"
        return authedPost(acc, "/api/v1/policies/preview$suffix", json.encodeToString(body))
    }

    suspend fun createPolicy(acc: AccountProfile, body: PolicyUpsertRequestDto) {
        authedPostRaw(acc, "/api/v1/policies", json.encodeToString(body))
    }

    suspend fun updatePolicy(acc: AccountProfile, policyId: String, body: PolicyUpsertRequestDto): PolicyDto =
        authedPut(acc, "/api/v1/policies/$policyId", json.encodeToString(body))

    suspend fun overridePolicy(acc: AccountProfile, policyId: String, body: PolicyOverrideRequestDto): PolicyDto =
        authedPost(acc, "/api/v1/policies/$policyId/override", json.encodeToString(body))

    suspend fun listMembers(acc: AccountProfile): MembersListResponseDto =
        authedGet(acc, "/api/v1/members")

    suspend fun listGuestRequests(acc: AccountProfile): GuestRequestsListResponseDto =
        authedGet(acc, "/api/v1/members/guest-requests")

    suspend fun approveGuestRequest(acc: AccountProfile, requestId: String) {
        authedPostRaw(acc, "/api/v1/members/guest-requests/$requestId/approve", "{}")
    }

    suspend fun approveDeviceRequestV11(acc: AccountProfile, requestId: String): DevicePollV11ResponseDto =
        authedPost(acc, "/api/v1/members/device-requests/$requestId/approve", "{}")

    suspend fun retryDeviceNode(acc: AccountProfile, requestId: String, nodeKey: String): DevicePollV11ResponseDto =
        authedPost(acc, "/api/v1/members/device-requests/$requestId/retry-node", json.encodeToString(RetryDeviceNodeRequestDto(nodeKey)))

    suspend fun issueCode(acc: AccountProfile, body: IssueCodeDto): DeviceCodeDto =
        authedPost(acc, "/api/v3/device-codes", json.encodeToString(body))

    suspend fun codeInfo(acc: AccountProfile, id: String): DeviceCodeDto =
        authedGet(acc, "/api/v3/device-codes/$id")

    suspend fun codeList(acc: AccountProfile): CodeListDto =
        authedGet(acc, "/api/v3/device-codes")

    suspend fun revokeCode(acc: AccountProfile, id: String) {
        authedPostRaw(acc, "/api/v3/device-codes/$id/revoke", "{}")
    }

    suspend fun createInvite(acc: AccountProfile, body: CreateInviteRequestDto): InviteDto =
        authedPost(acc, "/api/v1/members/invites", json.encodeToString(body))

    suspend fun cancelInvite(acc: AccountProfile, inviteId: String) {
        authedPostRaw(acc, "/api/v1/members/invites/$inviteId/cancel", "{}")
    }

    suspend fun approveGuestRequestV12(acc: AccountProfile, requestId: String, body: ApproveGuestRequestV12Dto): PendingGuestRequestDto =
        authedPost(acc, "/api/v2/guest-requests/$requestId/approve", json.encodeToString(body))

    suspend fun rejectGuestRequestV12(acc: AccountProfile, requestId: String, body: RejectGuestRequestV12Dto) {
        authedPostRaw(acc, "/api/v2/guest-requests/$requestId/reject", json.encodeToString(body))
    }

    suspend fun retryWebApplicationNode(acc: AccountProfile, requestId: String, nodeKey: String): PendingGuestRequestDto =
        authedPost(acc, "/api/v2/guest-requests/$requestId/retry-node", json.encodeToString(RetryDeviceNodeRequestDto(nodeKey)))

    suspend fun createDeviceBinding(acc: AccountProfile, body: CreateDeviceBindingRequestDto): DeviceBindingResponseDto =
        authedPost(acc, "/api/v1/members/device-bindings", json.encodeToString(body))

    suspend fun executeMemberAction(acc: AccountProfile, memberId: String, body: MemberActionRequestDto): MemberActionResponseDto =
        authedPost(acc, "/api/v1/members/$memberId/action", json.encodeToString(body))

    suspend fun executeGrantAction(acc: AccountProfile, grantId: String, body: GrantActionRequestDto): MemberActionResponseDto =
        authedPost(acc, "/api/v1/members/grants/$grantId/action", json.encodeToString(body))

    suspend fun updateDevice(acc: AccountProfile, deviceId: String, body: DeviceUpdateRequestDto) {
        authedPatchRaw(acc, "/api/v1/members/devices/$deviceId", json.encodeToString(body))
    }

    suspend fun getMigrationInventory(acc: AccountProfile): MigrationInventoryResponseDto =
        authedGet(acc, "/api/v1/members/migration/inventory")

    suspend fun previewMigration(acc: AccountProfile, body: MigrationPreviewRequestDto): MigrationPreviewResponseDto =
        authedPost(acc, "/api/v1/members/migration/preview", json.encodeToString(body))

    suspend fun applyMigration(acc: AccountProfile, body: MigrationApplyRequestDto): MigrationApplyResponseDto =
        authedPost(acc, "/api/v1/members/migration/apply", json.encodeToString(body))

    suspend fun rollbackMigration(acc: AccountProfile) {
        authedPostRaw(acc, "/api/v1/members/migration/rollback", "{}")
    }

    suspend fun listObservedPeers(acc: AccountProfile, nodeKey: String = ""): ObservedPeersListResponseDto {
        val q = if (nodeKey.isBlank()) "" else "?nodeKey=${enc(nodeKey)}"
        return authedGet(acc, "/api/v1/members/observed-peers$q")
    }

    suspend fun claimObservedPeer(acc: AccountProfile, body: ClaimObservedPeerRequestDto) {
        authedPostRaw(acc, "/api/v1/members/observed-peers/claim", json.encodeToString(body))
    }

    suspend fun bootstrapNodeAgent(acc: AccountProfile, body: NodeAgentBootstrapRequestDto): NodeAgentBootstrapResponseDto =
        authedPost(acc, "/api/v1/members/agents/bootstrap", json.encodeToString(body))

    suspend fun enableStrictWhitelist(acc: AccountProfile, nodeKey: String) {
        authedPostRaw(acc, "/api/v1/members/agents/enable-whitelist", """{"nodeKey":"$nodeKey","confirmed":true}""")
    }

    suspend fun getAlertsSummary(acc: AccountProfile): AlertsSummaryResponseDto =
        authedGet(acc, "/api/v1/alerts/summary")

    suspend fun listEvents(acc: AccountProfile): AuditEventsListResponseDto =
        authedGet(acc, "/api/v1/events?limit=200")

    suspend fun exportSanitizedCsv(acc: AccountProfile): String = withContext(Dispatchers.IO) {
        executeAuthedString(acc, "GET", "/api/v1/events/export.csv", null)
    }

    suspend fun getNotificationSettings(acc: AccountProfile): NotificationSettingsDto =
        authedGet(acc, "/api/v1/settings/notifications")

    suspend fun updateNotificationSettings(acc: AccountProfile, body: UpdateNotificationSettingsRequestDto): NotificationSettingsDto =
        authedPut(acc, "/api/v1/settings/notifications", json.encodeToString(body))

    suspend fun testNotification(acc: AccountProfile): DeliveryResultDto =
        authedPost(acc, "/api/v1/settings/notifications/test", "{}")

    suspend fun getCreditReminder(acc: AccountProfile): CreditReminderDto =
        authedGet(acc, "/api/v1/settings/credit-reminder")

    suspend fun updateCreditReminder(acc: AccountProfile, body: CreditReminderDto): CreditReminderDto =
        authedPut(acc, "/api/v1/settings/credit-reminder", json.encodeToString(body))

    suspend fun getBillingLinks(acc: AccountProfile): BillingLinksResponseDto =
        authedGet(acc, "/api/v1/billing/links")

    suspend fun listDevices(acc: AccountProfile): DeviceListResponseDto =
        authedGet(acc, "/api/v1/auth/devices")

    suspend fun createPairingSession(acc: AccountProfile): PairingSessionCreateResponseDto =
        authedPost(acc, "/api/v1/auth/pairing-sessions", "{}")

    suspend fun revokeDevice(acc: AccountProfile, deviceId: String) {
        authedPostRaw(acc, "/api/v1/auth/devices/$deviceId/revoke", "{}")
    }

    suspend fun retryAction(acc: AccountProfile, actionKey: String): ActionRecordDto =
        authedPost(acc, "/api/v1/actions/$actionKey/retry", "{}")

    // --- Internal HTTP Mechanics ---

    private suspend inline fun <reified T> authedGet(acc: AccountProfile, path: String): T =
        withContext(Dispatchers.IO) {
            val raw = executeAuthedString(acc, "GET", path, null)
            json.decodeFromString(raw)
        }

    private suspend inline fun <reified T> authedPost(acc: AccountProfile, path: String, bodyJson: String): T =
        withContext(Dispatchers.IO) {
            val raw = executeAuthedString(acc, "POST", path, bodyJson)
            json.decodeFromString(raw)
        }

    private suspend inline fun <reified T> authedPut(acc: AccountProfile, path: String, bodyJson: String): T =
        withContext(Dispatchers.IO) {
            val raw = executeAuthedString(acc, "PUT", path, bodyJson)
            json.decodeFromString(raw)
        }

    private suspend fun authedPostRaw(acc: AccountProfile, path: String, bodyJson: String) =
        withContext(Dispatchers.IO) {
            executeAuthedString(acc, "POST", path, bodyJson)
        }

    private suspend fun authedPatchRaw(acc: AccountProfile, path: String, bodyJson: String) =
        withContext(Dispatchers.IO) {
            executeAuthedString(acc, "PATCH", path, bodyJson)
        }

    private fun isExpiringSoon(expiresAtUtc: String): Boolean {
        if (expiresAtUtc.isBlank()) return false
        return runCatching {
            val exp = Instant.parse(expiresAtUtc)
            !nowProvider().plusSeconds(120).isBefore(exp)
        }.getOrDefault(false)
    }

    private fun executeAuthedString(acc: AccountProfile, method: String, path: String, bodyJson: String?): String {
        val idemKey = if (method != "GET") UUID.randomUUID().toString() else null

        // Always read the latest persisted tokens from CredentialStore (never trust caller's stale AccountProfile!)
        var current = accountStore.getAccount(acc.connectionId) ?: acc

        // Proactive refresh when access token is within 2 minutes of expiry
        if (current.refreshToken.isNotBlank() && isExpiringSoon(current.accessTokenExpiresAtUtc)) {
            refreshUnderLock(current.connectionId, failedAccessToken = null, fallbackAcc = current)?.let { updated ->
                current = updated
            }
        }

        val first = runSingle(current.endpoint, method, path, current.accessToken, bodyJson, idemKey)
        if (first.code == 401 && !first.body.contains("DEVICE_REVOKED") && current.refreshToken.isNotBlank()) {
            val refreshed = refreshUnderLock(
                connectionId = current.connectionId,
                failedAccessToken = current.accessToken,
                fallbackAcc = current
            )
            if (refreshed != null) {
                val second = runSingle(refreshed.endpoint, method, path, refreshed.accessToken, bodyJson, idemKey)
                return unwrapResponse(second)
            }
        }
        return unwrapResponse(first)
    }

    private fun refreshUnderLock(
        connectionId: String,
        failedAccessToken: String?,
        fallbackAcc: AccountProfile
    ): AccountProfile? {
        val lock = refreshLocks.computeIfAbsent(connectionId) { Any() }
        synchronized(lock) {
            val latest = accountStore.getAccount(connectionId) ?: fallbackAcc
            // Double-checked lock: if another concurrent request already rotated accessToken, reuse it!
            if (failedAccessToken != null && latest.accessToken.isNotBlank() && latest.accessToken != failedAccessToken) {
                return latest
            }
            if (failedAccessToken == null && !isExpiringSoon(latest.accessTokenExpiresAtUtc)) {
                return latest
            }
            if (latest.refreshToken.isBlank()) return null

            val url = latest.endpoint.trimEnd('/') + "/api/v1/auth/refresh"
            val reqBody = json.encodeToString(RefreshTokenRequestDto(latest.deviceId, latest.refreshToken))
            val req = Request.Builder().url(url).post(reqBody.toRequestBody(mediaJson)).build()
            return runCatching {
                http.newCall(req).execute().use { resp ->
                    val raw = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        if (resp.code == 401 && raw.contains("DEVICE_REVOKED")) {
                            throw ApiException(
                                401,
                                ErrorResponseDto(code = "DEVICE_REVOKED", message = "此手机的访问凭证已被撤销，请重新配对。")
                            )
                        }
                        return null
                    }
                    val parsed = json.decodeFromString<RefreshTokenResponseDto>(raw)
                    val saved = accountStore.updateTokens(
                        connectionId = connectionId,
                        accessToken = parsed.accessToken,
                        refreshToken = parsed.refreshToken,
                        accessTokenExpiresAtUtc = parsed.expiresAtUtc
                    ) ?: latest.copy(
                        accessToken = parsed.accessToken,
                        refreshToken = parsed.refreshToken,
                        accessTokenExpiresAtUtc = parsed.expiresAtUtc
                    )
                    onTokensUpdated?.invoke(saved)
                    saved
                }
            }.getOrElse { err ->
                if (err is ApiException) throw err
                null
            }
        }
    }

    private data class RawResp(val code: Int, val body: String)

    private fun runSingle(
        endpoint: String,
        method: String,
        path: String,
        token: String,
        bodyJson: String?,
        idemKey: String?
    ): RawResp {
        val url = endpoint.trimEnd('/') + path
        val builder = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $token")
        if (idemKey != null) builder.header("Idempotency-Key", idemKey)
        when (method) {
            "POST" -> builder.post((bodyJson ?: "{}").toRequestBody(mediaJson))
            "PUT" -> builder.put((bodyJson ?: "{}").toRequestBody(mediaJson))
            "PATCH" -> builder.patch((bodyJson ?: "{}").toRequestBody(mediaJson))
            else -> builder.get()
        }
        http.newCall(builder.build()).execute().use { resp ->
            return RawResp(resp.code, resp.body?.string().orEmpty())
        }
    }

    private fun unwrapResponse(r: RawResp): String {
        if (r.code in 200..299) return r.body
        val errDto = runCatching { json.decodeFromString<ErrorResponseDto>(r.body) }
            .getOrDefault(ErrorResponseDto(code = "HTTP_${r.code}", message = r.body.ifBlank { "请求失败 (HTTP ${r.code})" }))
        throw ApiException(r.code, sanitizeErrorDto(r.code, errDto))
    }

    private inline fun <reified T> executeDecode(req: Request): T {
        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                val err = runCatching { json.decodeFromString<ErrorResponseDto>(raw) }
                    .getOrDefault(ErrorResponseDto(code = "HTTP_${resp.code}", message = raw.ifBlank { "HTTP ${resp.code}" }))
                throw ApiException(resp.code, sanitizeErrorDto(resp.code, err))
            }
            return json.decodeFromString(raw)
        }
    }

    private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")

    companion object {
        private val INTERNAL_URL_REGEX = Regex("https?://console\\.(firebase|cloud)\\.google\\.com\\S*")
        private val PROJECT_PATH_REGEX = Regex("projects/[a-zA-Z0-9._-]+/(databases|locations|zones|instances|secrets)[^\\s\",]*")
        private val RAW_RPC_REGEX = Regex("(rpc error:|FailedPrecondition|PermissionDenied|googleapi:|firestore\\.googleapis\\.com)", RegexOption.IGNORE_CASE)

        /**
         * Defense-in-depth client sanitization: guarantees raw gRPC/Firestore errors,
         * GCP project IDs, and internal console URLs are never rendered to normal users.
         */
        fun sanitizeErrorDto(httpCode: Int, err: ErrorResponseDto): ErrorResponseDto {
            val raw = err.message
            val lower = raw.lowercase()
            if (err.code == "DB_INDEX_REQUIRED" ||
                lower.contains("requires an index") ||
                (lower.contains("failedprecondition") && lower.contains("index"))
            ) {
                return err.copy(
                    code = "DB_INDEX_REQUIRED",
                    message = "云端数据索引正在构建或尚未就绪，请在 Cloud Shell 运行增量修复脚本（fix-indexes）后重试。"
                )
            }
            if (err.code == "DEVICE_REVOKED") {
                return err.copy(message = "此手机的访问凭证已被撤销，请使用新配对码重新绑定。")
            }
            if (err.code == "TOKEN_EXPIRED" || err.code == "REFRESH_DENIED") {
                return err.copy(message = "登录会话已失效，请检查网络后重试；若旧设备凭证已重置，请在设置中重新配对。")
            }
            if (INTERNAL_URL_REGEX.containsMatchIn(raw) ||
                PROJECT_PATH_REGEX.containsMatchIn(raw) ||
                RAW_RPC_REGEX.containsMatchIn(raw) ||
                raw.trimStart().startsWith("<!DOCTYPE html", ignoreCase = true)
            ) {
                return err.copy(
                    message = when {
                        httpCode == 403 -> "云端权限不足或尚未生效，请检查授权状态后重试。"
                        httpCode == 404 -> "请求的服务接口不存在，请确认云端控制服务已更新到最新版本。"
                        httpCode == 503 -> "云端服务暂时不可用，请稍后重试。"
                        else -> "云端查询失败，请稍后重试。"
                    }
                )
            }
            return err
        }
    }
}
