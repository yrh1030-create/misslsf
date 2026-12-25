package dev.misslsf.app.ui.design

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** Apple Human Interface Guidelines system colors (light / dark). */
@Immutable
data class IOSPalette(
    val isDark: Boolean,
    val background: Color,
    val card: Color,
    val elevated: Color,
    val alertBackground: Color,
    val fill: Color,
    val segmentThumb: Color,
    val label: Color,
    val secondaryLabel: Color,
    val tertiaryLabel: Color,
    val separator: Color,
    val highlight: Color,
    val bar: Color,
    val switchOff: Color,
    val blue: Color,
    val green: Color,
    val orange: Color,
    val red: Color,
    val indigo: Color,
    val teal: Color,
    val purple: Color,
    val pink: Color,
    val yellow: Color,
    val gray: Color
)

val LightPalette = IOSPalette(
    isDark = false,
    background = Color(0xFFF2F2F7),
    card = Color(0xFFFFFFFF),
    elevated = Color(0xFFFFFFFF),
    alertBackground = Color(0xFFF7F7F8),
    fill = Color(0x1F767680),
    segmentThumb = Color(0xFFFFFFFF),
    label = Color(0xFF000000),
    secondaryLabel = Color(0x993C3C43),
    tertiaryLabel = Color(0x4D3C3C43),
    separator = Color(0x4A3C3C43),
    highlight = Color(0xFFD1D1D6),
    bar = Color(0xF2F9F9F9),
    switchOff = Color(0xFFE9E9EA),
    blue = Color(0xFF007AFF),
    green = Color(0xFF34C759),
    orange = Color(0xFFFF9500),
    red = Color(0xFFFF3B30),
    indigo = Color(0xFF5856D6),
    teal = Color(0xFF30B0C7),
    purple = Color(0xFFAF52DE),
    pink = Color(0xFFFF2D55),
    yellow = Color(0xFFFFCC00),
    gray = Color(0xFF8E8E93)
)

val DarkPalette = IOSPalette(
    isDark = true,
    background = Color(0xFF000000),
    card = Color(0xFF1C1C1E),
    elevated = Color(0xFF2C2C2E),
    alertBackground = Color(0xFF2C2C2E),
    fill = Color(0x3D767680),
    segmentThumb = Color(0xFF636366),
    label = Color(0xFFFFFFFF),
    secondaryLabel = Color(0x99EBEBF5),
    tertiaryLabel = Color(0x4DEBEBF5),
    separator = Color(0x99545458),
    highlight = Color(0xFF3A3A3C),
    bar = Color(0xF2161618),
    switchOff = Color(0xFF39393D),
    blue = Color(0xFF0A84FF),
    green = Color(0xFF30D158),
    orange = Color(0xFFFF9F0A),
    red = Color(0xFFFF453A),
    indigo = Color(0xFF5E5CE6),
    teal = Color(0xFF40C8E0),
    purple = Color(0xFFBF5AF2),
    pink = Color(0xFFFF375F),
    yellow = Color(0xFFFFD60A),
    gray = Color(0xFF8E8E93)
)

val LocalIOSPalette = staticCompositionLocalOf { LightPalette }

object IOS {
    val colors: IOSPalette
        @Composable
        @ReadOnlyComposable
        get() = LocalIOSPalette.current
}

/** iOS Dynamic Type scale (Large, default). */
object IOSType {
    val largeTitle = TextStyle(fontSize = 34.sp, lineHeight = 41.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.2.sp)
    val title1 = TextStyle(fontSize = 28.sp, lineHeight = 34.sp, fontWeight = FontWeight.Bold)
    val title2 = TextStyle(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.Bold)
    val title3 = TextStyle(fontSize = 20.sp, lineHeight = 25.sp, fontWeight = FontWeight.SemiBold)
    val headline = TextStyle(fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold)
    val body = TextStyle(fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.Normal)
    val callout = TextStyle(fontSize = 16.sp, lineHeight = 21.sp)
    val subheadline = TextStyle(fontSize = 15.sp, lineHeight = 20.sp)
    val footnote = TextStyle(fontSize = 13.sp, lineHeight = 18.sp)
    val caption = TextStyle(fontSize = 12.sp, lineHeight = 16.sp)
    val caption2 = TextStyle(fontSize = 11.sp, lineHeight = 13.sp)
}
