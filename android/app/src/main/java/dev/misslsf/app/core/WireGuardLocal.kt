package dev.misslsf.app.core

import android.graphics.Bitmap
import android.graphics.Color
import android.util.Base64
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.security.MessageDigest
import java.security.SecureRandom

data class LocalWireGuardKeypair(
    val privateKeyBase64: String,
    val publicKeyBase64: String,
    val shortFingerprint: String
)

/**
 * Generates RFC 7748 X25519 WireGuard keys and assembles WireGuard / Mihomo configs
 * strictly on-device. Private keys are NEVER uploaded, logged, or persisted to cloud storage.
 */
object WireGuardLocal {

    fun generateKeypair(): LocalWireGuardKeypair {
        val gen = X25519KeyPairGenerator()
        gen.init(X25519KeyGenerationParameters(SecureRandom()))
        val kp = gen.generateKeyPair()
        val privBytes = (kp.private as X25519PrivateKeyParameters).encoded
        val pubBytes = (kp.public as X25519PublicKeyParameters).encoded
        val privB64 = Base64.encodeToString(privBytes, Base64.NO_WRAP)
        val pubB64 = Base64.encodeToString(pubBytes, Base64.NO_WRAP)
        return LocalWireGuardKeypair(
            privateKeyBase64 = privB64,
            publicKeyBase64 = pubB64,
            shortFingerprint = shortFingerprintFromBytes(pubBytes)
        )
    }

    fun shortFingerprintFromBytes(raw32: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(raw32)
        val hex = digest.take(4).joinToString("") { "%02X".format(it) }
        return "${hex.substring(0, 4)}-${hex.substring(4, 8)}"
    }

    fun buildWireGuardConf(
        clientPrivateKey: String,
        cfg: NonSecretPeerConfigDto
    ): String {
        val allowed = cfg.allowedIps.ifBlank { "0.0.0.0/0, ::/0" }
        val mtu = if (cfg.mtu > 0) cfg.mtu else 1420
        val keepalive = if (cfg.persistentKeepalive > 0) cfg.persistentKeepalive else 25
        return buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = $clientPrivateKey")
            appendLine("Address = ${cfg.assignedTunnelIp}")
            if (cfg.dns.isNotBlank()) appendLine("DNS = ${cfg.dns}")
            appendLine("MTU = $mtu")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${cfg.serverPublicKey}")
            appendLine("Endpoint = ${cfg.endpointHost}:${cfg.endpointPort}")
            appendLine("AllowedIPs = $allowed")
            appendLine("PersistentKeepalive = $keepalive")
        }
    }

    fun buildMihomoYaml(
        clientPrivateKey: String,
        cfg: NonSecretPeerConfigDto
    ): String {
        val ipOnly = cfg.assignedTunnelIp.substringBefore("/")
        val mtu = if (cfg.mtu > 0) cfg.mtu else 1420
        val safeName = "misslsf-${cfg.nodeAlias.ifBlank { "wg" }}"
        return buildString {
            appendLine("proxies:")
            appendLine("  - name: \"$safeName\"")
            appendLine("    type: wireguard")
            appendLine("    server: \"${cfg.endpointHost}\"")
            appendLine("    port: ${cfg.endpointPort}")
            appendLine("    ip: \"$ipOnly\"")
            appendLine("    private-key: \"$clientPrivateKey\"")
            appendLine("    public-key: \"${cfg.serverPublicKey}\"")
            appendLine("    remote-dns-resolve: true")
            appendLine("    udp: true")
            appendLine("    mtu: $mtu")
        }
    }

    fun renderQrBitmap(content: String, sizePx: Int = 512): Bitmap? = runCatching {
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.RGB_565)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                bmp.setPixel(x, y, if (matrix.get(x, y)) Color.BLACK else Color.WHITE)
            }
        }
        bmp
    }.getOrNull()
}
