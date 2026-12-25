package dev.misslsf.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color
import dev.misslsf.app.ui.design.DarkPalette
import dev.misslsf.app.ui.design.IOSType
import dev.misslsf.app.ui.design.LightPalette
import dev.misslsf.app.ui.design.LocalIOSPalette

@Composable
fun MisslsfTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val p = if (darkTheme) DarkPalette else LightPalette
    val scheme = if (darkTheme) {
        darkColorScheme(
            primary = p.blue, onPrimary = Color.White,
            secondary = p.green, onSecondary = Color.White,
            background = p.background, onBackground = p.label,
            surface = p.card, onSurface = p.label,
            surfaceVariant = p.elevated, onSurfaceVariant = p.secondaryLabel,
            surfaceContainerLowest = p.background, surfaceContainerLow = p.card,
            surfaceContainer = p.card, surfaceContainerHigh = p.elevated, surfaceContainerHighest = p.elevated,
            outline = p.separator, error = p.red
        )
    } else {
        lightColorScheme(
            primary = p.blue, onPrimary = Color.White,
            secondary = p.green, onSecondary = Color.White,
            background = p.background, onBackground = p.label,
            surface = p.card, onSurface = p.label,
            surfaceVariant = p.elevated, onSurfaceVariant = p.secondaryLabel,
            surfaceContainerLowest = p.background, surfaceContainerLow = p.card,
            surfaceContainer = p.card, surfaceContainerHigh = p.elevated, surfaceContainerHighest = p.elevated,
            outline = p.separator, error = p.red
        )
    }
    CompositionLocalProvider(LocalIOSPalette provides p) {
        MaterialTheme(colorScheme = scheme) {
            CompositionLocalProvider(
                LocalContentColor provides p.label,
                LocalTextStyle provides IOSType.body
            ) {
                content()
            }
        }
    }
}
