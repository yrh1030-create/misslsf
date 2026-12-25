package dev.misslsf.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import dev.misslsf.app.core.*
import dev.misslsf.app.ui.design.*
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

@Composable
fun GuestModeScreen(
    onBack: () -> Unit,
    onSubmitKeys: suspend (endpoint: String, GuestSubmitKeysRequestDto) -> GuestSubmitKeysResponseDto,
    onPollApproval: suspend (endpoint: String, requestId: String, pollToken: String) -> GuestPollResponseDto
) {
    val c = IOS.colors
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current

    var endpoint by remember { mutableStateOf("") }
    var inviteCode by remember { mutableStateOf("") }
    var nodesCsv by remember { mutableStateOf("") }
    var deviceLabel by remember { mutableStateOf("我的手机") }

    var localKeypairs by remember { mutableStateOf<Map<String, LocalWireGuardKeypair>>(emptyMap()) }
    var submittedResp by remember { mutableStateOf<GuestSubmitKeysResponseDto?>(null) }
    var approvedConfigs by remember { mutableStateOf<List<NonSecretPeerConfigDto>>(emptyList()) }
    var statusText by remember { mutableStateOf("") }
    var isWorking by remember { mutableStateOf(false) }

    val qrLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val raw = result.contents ?: return@rememberLauncherForActivityResult
        runCatching {
            val obj = Json.parseToJsonElement(raw).jsonObject
            obj["endpoint"]?.jsonPrimitive?.content?.let { endpoint = it }
            obj["inviteCode"]?.jsonPrimitive?.content?.let { inviteCode = it }
            obj["nodes"]?.jsonPrimitive?.content?.let { nodesCsv = it }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        IOSLargeHeader(
            title = "访客接入",
            subtitle = "私钥仅在本机生成与组装，绝不上传至云端",
            leading = {
                Row(
                    modifier = Modifier.clip(CircleShape).clickable(onClick = onBack).padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回", tint = c.blue, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.width(2.dp))
                    Text("返回", style = IOSType.body, color = c.blue)
                }
            }
        )

        if (submittedResp == null) {
            IOSGroupedSection(
                header = "填写机主邀请信息",
                footer = "每台设备、每个节点均会独立生成 RFC 7748 X25519 密钥对，仅向云端发送公钥用于机主核对审批。"
            ) {
                IOSRow(
                    title = "扫描机主邀请二维码",
                    icon = Icons.Rounded.QrCodeScanner,
                    iconBg = c.blue,
                    showChevron = true,
                    onClick = {
                        qrLauncher.launch(ScanOptions().apply {
                            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                            setPrompt("扫描机主 10 分钟邀请二维码")
                            setBeepEnabled(false)
                        })
                    }
                )
                IOSDivider(startIndent = 58.dp)
                IOSTextFieldRow(label = "控制服务地址 (HTTPS)", value = endpoint, onValueChange = { endpoint = it }, placeholder = "https://misslsf-control-xxxx.run.app")
                IOSDivider()
                IOSTextFieldRow(label = "单次邀请码", value = inviteCode, onValueChange = { inviteCode = it }, placeholder = "INV-XXXX")
                IOSDivider()
                IOSTextFieldRow(label = "获准节点列表（逗号分隔）", value = nodesCsv, onValueChange = { nodesCsv = it }, placeholder = "project/zone/vm1")
                IOSDivider()
                IOSTextFieldRow(label = "本设备备注名", value = deviceLabel, onValueChange = { deviceLabel = it }, placeholder = "例如 我的 iPhone / 安卓手机")
                IOSDivider()
                Box(Modifier.padding(14.dp)) {
                    IOSPrimaryButton(
                        text = if (isWorking) "正在本机生成密钥..." else "本机生成 X25519 密钥并提交公钥",
                        icon = Icons.Rounded.Key,
                        enabled = endpoint.startsWith("https://") && inviteCode.isNotBlank() && nodesCsv.isNotBlank() && !isWorking,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            scope.launch {
                                isWorking = true
                                statusText = ""
                                runCatching {
                                    val nodeKeys = nodesCsv.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                                    val kps = nodeKeys.associateWith { WireGuardLocal.generateKeypair() }
                                    localKeypairs = kps
                                    val req = GuestSubmitKeysRequestDto(
                                        inviteCode = inviteCode.trim(),
                                        deviceLabel = deviceLabel.trim().ifBlank { "Member Device" },
                                        nodeKeys = kps.map { (nk, kp) -> GuestNodeKeyEntryDto(nk, kp.publicKeyBase64) }
                                    )
                                    val resp = onSubmitKeys(endpoint.trim(), req)
                                    submittedResp = resp
                                    statusText = "已仅上传公钥，请将上方短指纹发给机主核对批准。"
                                }.onFailure { err ->
                                    statusText = "提交失败：${err.message}"
                                }
                                isWorking = false
                            }
                        }
                    )
                }
            }
        } else if (approvedConfigs.isEmpty()) {
            IOSCard {
                IOSStatusPill(text = "等待机主审批", color = c.orange)
                Spacer(Modifier.height(10.dp))
                Text("请将以下公钥短指纹告知机主核对：", style = IOSType.headline, color = c.label)
                Spacer(Modifier.height(8.dp))
                submittedResp!!.fingerprints.forEach { (nk, fp) ->
                    Text("${nk.substringAfterLast('/')}  ·  $fp", fontFamily = FontFamily.Monospace, style = IOSType.title3, color = c.blue)
                }
                Spacer(Modifier.height(8.dp))
                Text("申请编号：${submittedResp!!.requestId}", style = IOSType.caption, color = c.secondaryLabel)
                Spacer(Modifier.height(14.dp))
                IOSPrimaryButton(
                    text = if (isWorking) "查询审批状态..." else "刷新审批状态",
                    enabled = !isWorking,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        scope.launch {
                            isWorking = true
                            runCatching {
                                val poll = onPollApproval(endpoint.trim(), submittedResp!!.requestId, submittedResp!!.pollToken)
                                if (poll.status == "approved" && poll.nodeConfigs.isNotEmpty()) {
                                    approvedConfigs = poll.nodeConfigs
                                    statusText = "已批准！专属配置已在本机安全组装完成。"
                                } else {
                                    statusText = "当前状态：${poll.status}（请等机主批准后再次刷新）"
                                }
                            }.onFailure { err ->
                                statusText = "查询失败：${err.message}"
                            }
                            isWorking = false
                        }
                    }
                )
            }
        } else {
            IOSCalloutBanner(
                text = "配置已在本地组装完成（含私钥，切勿转发他人或截图上传云盘）。",
                accent = c.green
            )
            approvedConfigs.forEach { cfg ->
                val priv = localKeypairs[cfg.nodeKey]?.privateKeyBase64.orEmpty()
                val wgConf = remember(cfg, priv) { WireGuardLocal.buildWireGuardConf(priv, cfg) }
                val mihomoYaml = remember(cfg, priv) { WireGuardLocal.buildMihomoYaml(priv, cfg) }
                val qrBmp = remember(wgConf) { WireGuardLocal.renderQrBitmap(wgConf, 440) }

                IOSCard {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                        Text(cfg.nodeAlias, style = IOSType.title3, color = c.label)
                        Text("专属隧道地址 ${cfg.assignedTunnelIp}", fontFamily = FontFamily.Monospace, style = IOSType.footnote, color = c.blue)
                        Spacer(Modifier.height(12.dp))
                        qrBmp?.let {
                            Surface(shape = RoundedCornerShape(14.dp), color = Color.White, shadowElevation = 1.dp) {
                                Image(bitmap = it.asImageBitmap(), contentDescription = "WireGuard 配置二维码", modifier = Modifier.padding(10.dp).size(200.dp))
                            }
                        }
                        Spacer(Modifier.height(14.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            IOSPrimaryButton(text = "复制 WireGuard", icon = Icons.Rounded.ContentCopy, onClick = { clipboard.setText(AnnotatedString(wgConf)) }, modifier = Modifier.weight(1f))
                            IOSTintedButton(text = "复制 Mihomo", onClick = { clipboard.setText(AnnotatedString(mihomoYaml)) }, modifier = Modifier.weight(1f))
                        }
                    }
                }
            }
        }

        if (statusText.isNotBlank()) {
            IOSCalloutBanner(text = statusText, accent = c.blue)
        }
    }
}
