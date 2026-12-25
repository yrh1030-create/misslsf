package dev.misslsf.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WireGuardLocalTest {

    @Test
    fun shortFingerprintFormatAndConfigAssembly() {
        val raw32 = ByteArray(32) { (it + 1).toByte() }
        val fp = WireGuardLocal.shortFingerprintFromBytes(raw32)
        assertEquals(9, fp.length)
        assertEquals('-', fp[4])

        val cfg = NonSecretPeerConfigDto(
            nodeKey = "p/z/tokyo",
            nodeAlias = "tokyo",
            serverPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=",
            endpointHost = "203.0.113.10",
            endpointPort = 51820,
            assignedTunnelIp = "10.66.66.4/32",
            dns = "1.1.1.1",
            mtu = 1420
        )
        val conf = WireGuardLocal.buildWireGuardConf("LOCAL_PRIV_KEY_BASE64", cfg)
        assertTrue(conf.contains("PrivateKey = LOCAL_PRIV_KEY_BASE64"))
        assertTrue(conf.contains("Endpoint = 203.0.113.10:51820"))

        val yaml = WireGuardLocal.buildMihomoYaml("LOCAL_PRIV_KEY_BASE64", cfg)
        assertTrue(yaml.contains("type: wireguard"))
        assertTrue(yaml.contains("ip: \"10.66.66.4\""))
    }
}
