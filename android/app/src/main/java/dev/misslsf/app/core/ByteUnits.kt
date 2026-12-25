package dev.misslsf.app.core

import java.math.BigInteger

enum class DisplayUnit(val label: String, val multiplier: Long) {
    GB("GB", 1_000_000_000L),
    GiB("GiB", 1_073_741_824L),
    TB("TB", 1_000_000_000_000L);

    companion object {
        fun fromString(s: String?): DisplayUnit =
            entries.firstOrNull { it.label.equals(s, ignoreCase = true) } ?: GB
    }
}

object ByteUnits {
    const val BYTES_PER_KB = 1_000L
    const val BYTES_PER_MB = 1_000_000L
    const val BYTES_PER_GB = 1_000_000_000L
    const val BYTES_PER_GIB = 1_073_741_824L
    const val BYTES_PER_TB = 1_000_000_000_000L

    // Optional quick quota presets (exact integer bytes)
    const val PRESET_100_GB_BYTES = 100L * BYTES_PER_GB
    const val PRESET_200_GB_BYTES = 200L * BYTES_PER_GB
    const val PRESET_GCP_200_GIB_BYTES = 200L * BYTES_PER_GIB

    private val MAX_INT64 = BigInteger.valueOf(Long.MAX_VALUE)

    /**
     * Parses a positive decimal quota string with up to 3 decimal places into exact Long bytes
     * using BigInteger math (never Double).
     */
    fun parseQuotaBytes(raw: String, unit: DisplayUnit, allowZero: Boolean = false): Result<Long> {
        val s = raw.trim()
        if (s.isEmpty()) return Result.failure(IllegalArgumentException("请输入额度数值"))
        if (s.startsWith("-") || s.startsWith("+")) {
            return Result.failure(IllegalArgumentException(if (allowZero) "数值不能为负数" else "额度必须大于 0"))
        }
        val parts = s.split(".")
        if (parts.size > 2) return Result.failure(IllegalArgumentException("数字格式无效"))
        val intPart = parts[0].ifEmpty { "0" }
        val fracPart = if (parts.size == 2) parts[1] else ""
        if (fracPart.length > 3) return Result.failure(IllegalArgumentException("最多支持 3 位小数"))
        if (!intPart.all { it.isDigit() } || !fracPart.all { it.isDigit() }) {
            return Result.failure(IllegalArgumentException("仅允许输入数字和小数点"))
        }

        val paddedFrac = fracPart.padEnd(3, '0')
        val scaled = BigInteger(intPart + paddedFrac)
        val mult = BigInteger.valueOf(unit.multiplier)
        val bytes = scaled.multiply(mult).add(BigInteger.valueOf(500)).divide(BigInteger.valueOf(1000))
        if (bytes > MAX_INT64) {
            return Result.failure(IllegalArgumentException("换算后字节数超过 64 位有符号整数上限"))
        }
        val v = bytes.toLong()
        if (!allowZero && v <= 0L) {
            return Result.failure(IllegalArgumentException("额度必须大于 0"))
        }
        return Result.success(v)
    }

    fun parseWireBytes(s: String?): Long = s?.trim()?.toLongOrNull() ?: 0L

    fun formatDisplay(bytes: Long, unit: DisplayUnit): String {
        val neg = bytes < 0
        val absB = if (neg) BigInteger.valueOf(bytes).abs() else BigInteger.valueOf(bytes)
        val mult = BigInteger.valueOf(unit.multiplier)
        val half = mult.shiftRight(1)
        val hundredths = absB.multiply(BigInteger.valueOf(100)).add(half).divide(mult)
        val whole = hundredths.divide(BigInteger.valueOf(100))
        val frac = hundredths.remainder(BigInteger.valueOf(100)).toInt()
        val sign = if (neg) "-" else ""
        return String.format("%s%s.%02d %s", sign, whole.toString(), frac, unit.label)
    }

    /**
     * Honest small-value formatting (V1.1 §4.1, B12):
     * Non-zero positive bytes that round to 0.00 in the selected unit render as "<0.01 GB"
     * instead of misleading "0.00 GB".
     */
    fun formatDisplayHonest(bytes: Long, unit: DisplayUnit): String {
        if (bytes == 0L) return formatDisplay(0L, unit)
        val absB = if (bytes < 0) BigInteger.valueOf(bytes).abs() else BigInteger.valueOf(bytes)
        val mult = BigInteger.valueOf(unit.multiplier)
        val half = mult.shiftRight(1)
        val hundredths = absB.multiply(BigInteger.valueOf(100)).add(half).divide(mult)
        if (hundredths == BigInteger.ZERO) {
            return if (bytes < 0) ">-0.01 ${unit.label}" else "<0.01 ${unit.label}"
        }
        return formatDisplay(bytes, unit)
    }

    fun formatInputEquivalent(bytes: Long, unit: DisplayUnit): String {
        if (bytes <= 0L) return ""
        val mult = BigInteger.valueOf(unit.multiplier)
        val half = mult.shiftRight(1)
        val thousandths = BigInteger.valueOf(bytes).multiply(BigInteger.valueOf(1000)).add(half).divide(mult)
        val whole = thousandths.divide(BigInteger.valueOf(1000))
        val frac = thousandths.remainder(BigInteger.valueOf(1000)).toInt()
        if (frac == 0) return whole.toString()
        return String.format("%s.%03d", whole.toString(), frac).trimEnd('0').trimEnd('.')
    }

    fun formatExactRemaining(limitBytes: Long, usedBytes: Long, unit: DisplayUnit): String {
        if (limitBytes <= 0L) return "不限量"
        val rem = (limitBytes - usedBytes).coerceAtLeast(0L)
        return when {
            rem == 0L -> "0 B"
            rem < BYTES_PER_KB -> "$rem B"
            rem < BYTES_PER_MB -> String.format("%.2f KB (%d B)", rem.toDouble() / BYTES_PER_KB, rem)
            rem < BYTES_PER_GB -> String.format("%.2f MB (%d B)", rem.toDouble() / BYTES_PER_MB, rem)
            else -> formatDisplay(rem, unit)
        }
    }
}
