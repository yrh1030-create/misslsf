package dev.misslsf.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import dev.misslsf.app.core.BindNodeItemDto
import dev.misslsf.app.core.DiscoveredInstanceDto
import dev.misslsf.app.ui.AppUiState
import dev.misslsf.app.ui.design.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

@Composable
fun OnboardingScreen(
    state: AppUiState,
    onEnterDemo: () -> Unit,
    onPair: (endpoint: String, code: String, label: String) -> Unit,
    onOpenGuestMode: () -> Unit,
    onBack: (() -> Unit)? = null
) {
    val c = IOS.colors
    val clipboard = LocalClipboardManager.current
    var endpoint by remember { mutableStateOf("") }
    var pairingCode by remember { mutableStateOf("") }
    var parsedProjectId by remember { mutableStateOf("") }
    var accountLabel by remember { mutableStateOf("") }
    var showDeployGuide by remember { mutableStateOf(false) }
    var showConfirmBind by remember { mutableStateOf(false) }

    val qrLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val raw = result.contents ?: return@rememberLauncherForActivityResult
        runCatching {
            val obj = Json.parseToJsonElement(raw).jsonObject
            obj["endpoint"]?.jsonPrimitive?.content?.let { endpoint = it }
            obj["code"]?.jsonPrimitive?.content?.let { pairingCode = it }
            obj["projectId"]?.jsonPrimitive?.content?.let { parsedProjectId = it }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        if (onBack != null) {
            Text(
                "‹ 返回",
                style = IOSType.body,
                color = c.blue,
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp).clickable(onClick = onBack)
            )
        } else {
            Spacer(Modifier.height(16.dp))
        }

        // Apple Welcome Hero Block
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(72.dp)
                    .clip(RoundedCornerShape(18.dp))
                    .background(Brush.linearGradient(listOf(c.blue, c.indigo))),
                contentAlignment = Alignment.Center
            ) {
                Icon(Icons.Rounded.CloudDone, contentDescription = null, tint = Color.White, modifier = Modifier.size(38.dp))
            }
            Text("欢迎使用 misslsf", style = IOSType.title1, color = c.label)
            Text(
                "个人自建 VPN 服务器流量额度、自动关停与成员独立自托管管理端。不经由作者服务器，完全由您掌控。",
                style = IOSType.footnote,
                color = c.secondaryLabel
            )
        }

        // Quick Try Demo Section
        IOSGroupedSection(
            header = "快速体验",
            footer = "本地演示模式明确标识并禁止一切云端操作，可完整体验看板、共享池策略预览与成员管理。"
        ) {
            IOSRow(
                title = "试用本地演示数据",
                subtitle = "内置示例东京/俄勒冈节点与成员数据",
                icon = Icons.Rounded.Science,
                iconBg = c.orange,
                showChevron = true,
                onClick = onEnterDemo
            )
        }

        // Pair Self-Hosted Google Cloud Control Plane
        IOSGroupedSection(
            header = "绑定您自己的 GOOGLE CLOUD 控制服务",
            footer = "配对码 5 分钟单次有效且不含云端管理密钥；手机退出或关机后云端策略照常执行。"
        ) {
            IOSRow(
                title = "扫描 Cloud Shell 配对二维码",
                icon = Icons.Rounded.QrCodeScanner,
                iconBg = c.blue,
                showChevron = true,
                onClick = {
                    val opts = ScanOptions().apply {
                        setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                        setPrompt("扫描部署工具输出的配对二维码")
                        setBeepEnabled(false)
                    }
                    qrLauncher.launch(opts)
                }
            )
            IOSDivider(startIndent = 58.dp)
            IOSTextFieldRow(label = "控制服务 HTTPS 域名", value = endpoint, onValueChange = { endpoint = it }, placeholder = "https://misslsf-control-xxxx.run.app")
            IOSDivider()
            IOSTextFieldRow(label = "一次性配对码", value = pairingCode, onValueChange = { pairingCode = it }, placeholder = "输入或扫码填入")
            IOSDivider()
            IOSTextFieldRow(label = "账户备注名（可选）", value = accountLabel, onValueChange = { accountLabel = it }, placeholder = "例如 我的个人 GCP")
            IOSDivider()
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                IOSPrimaryButton(
                    text = if (state.isLoading) "正在绑定..." else "核对服务并绑定",
                    enabled = endpoint.startsWith("https://") && pairingCode.isNotBlank() && !state.isLoading,
                    onClick = { showConfirmBind = true },
                    modifier = Modifier.fillMaxWidth()
                )
            }
            IOSDivider()
            IOSRow(
                title = if (showDeployGuide) "收起 Cloud Shell 部署命令" else "首次使用？查看 Cloud Shell 部署引导",
                icon = Icons.Rounded.Terminal,
                iconBg = c.gray,
                onClick = { showDeployGuide = !showDeployGuide },
                trailing = { Icon(if (showDeployGuide) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown, null, tint = c.secondaryLabel) }
            )
            if (showDeployGuide) {
                val cmd = "./deploy/gcp-deploy.sh deploy && ./deploy/gcp-deploy.sh pair"
                IOSDivider()
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("在您自己登录的 Cloud Shell 审查并运行：", style = IOSType.caption, color = c.secondaryLabel)
                    Text(cmd, fontFamily = FontFamily.Monospace, style = IOSType.caption, color = c.blue)
                    IOSTintedButton(text = "复制部署命令", icon = Icons.Rounded.ContentCopy, onClick = { clipboard.setText(AnnotatedString(cmd)) })
                }
            }
        }

        // Guest / Invited Member Mode
        IOSGroupedSection(
            header = "受邀成员入口",
            footer = "受邀同学无需 Google Cloud 账号。本机生成 X25519 密钥对（私钥绝不上传），审批后本地组装 WireGuard / Mihomo 配置。"
        ) {
            IOSRow(
                title = "我是受邀成员（访客模式）",
                subtitle = "扫码或输入 10 分钟邀请码接入节点",
                icon = Icons.Rounded.GroupAdd,
                iconBg = c.green,
                showChevron = true,
                onClick = onOpenGuestMode
            )
        }
    }

    if (showConfirmBind) {
        AlertDialog(
            onDismissRequest = { showConfirmBind = false },
            containerColor = c.alertBackground,
            shape = RoundedCornerShape(16.dp),
            title = { Text("核对控制服务信息", style = IOSType.headline) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("请确认这是您本人部署的服务域名：", style = IOSType.footnote, color = c.secondaryLabel)
                    Text(endpoint, style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold), color = c.blue)
                    if (parsedProjectId.isNotBlank()) {
                        Text("目标项目：$parsedProjectId", style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold))
                    }
                    Text("应用不会读取您的既有订阅、VPN 私钥或访问历史。", style = IOSType.caption, color = c.secondaryLabel)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    showConfirmBind = false
                    onPair(endpoint, pairingCode, accountLabel)
                }) { Text("确认绑定", color = c.blue, fontWeight = FontWeight.Bold) }
            },
            dismissButton = { TextButton(onClick = { showConfirmBind = false }) { Text("取消", color = c.secondaryLabel) } }
        )
    }
}

@Composable
fun NodeDiscoveryDialog(
    instances: List<DiscoveredInstanceDto>,
    onDismiss: () -> Unit,
    onBind: (List<BindNodeItemDto>) -> Unit
) {
    val c = IOS.colors
    val selected = remember(instances) { mutableStateMapOf<String, Boolean>() }
    val aliases = remember(instances) { mutableStateMapOf<String, String>() }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = c.alertBackground,
        shape = RoundedCornerShape(16.dp),
        title = { Text("勾选要纳管的服务器（默认全不选）", style = IOSType.headline) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("仅勾选需要监控流量或限额保护的实例，无需重装 VPN 或修改防火墙。", style = IOSType.caption, color = c.secondaryLabel)
                if (instances.isEmpty()) {
                    Text("未在授权项目中发现 GCE 实例。", style = IOSType.footnote, color = c.red)
                }
                Surface(color = c.card, shape = RoundedCornerShape(12.dp)) {
                    Column {
                        instances.forEachIndexed { idx, inst ->
                            if (idx > 0) IOSDivider()
                            val key = "${inst.projectId}/${inst.zone}/${inst.name}"
                            val isChecked = selected[key] == true
                            Column {
                                IOSRow(
                                    title = inst.name,
                                    subtitle = "${inst.zone} · ${inst.state} · ${inst.networkTier}" + if (inst.isManagedInstanceGroup) " · MIG只读" else "",
                                    onClick = { selected[key] = !isChecked },
                                    trailing = {
                                        Icon(
                                            if (isChecked) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                                            contentDescription = null,
                                            tint = if (isChecked) c.blue else c.tertiaryLabel
                                        )
                                    }
                                )
                                if (isChecked) {
                                    IOSTextFieldRow(
                                        label = "节点昵称",
                                        value = aliases[key] ?: inst.name,
                                        onValueChange = { aliases[key] = it }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            val chosen = instances.filter { selected["${it.projectId}/${it.zone}/${it.name}"] == true }
            TextButton(
                enabled = chosen.isNotEmpty(),
                onClick = {
                    onBind(chosen.map {
                        val key = "${it.projectId}/${it.zone}/${it.name}"
                        BindNodeItemDto(it.projectId, it.zone, it.instanceId, it.name, aliases[key]?.ifBlank { it.name } ?: it.name)
                    })
                }
            ) { Text("纳管所选 (${chosen.size})", color = c.blue, fontWeight = FontWeight.Bold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("稍后", color = c.secondaryLabel) } }
    )
}
