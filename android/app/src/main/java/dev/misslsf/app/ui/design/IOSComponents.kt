package dev.misslsf.app.ui.design

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.misslsf.app.core.ByteUnits
import dev.misslsf.app.core.DisplayUnit
import dev.misslsf.app.core.TrendPointDto

/** iOS Large Title header with optional top utility actions. */
@Composable
fun IOSLargeHeader(
    title: String,
    subtitle: String? = null,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable RowScope.() -> Unit)? = null
) {
    val c = IOS.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp)
            .padding(top = 8.dp, bottom = 6.dp)
    ) {
        if (leading != null || trailing != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 36.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Box(contentAlignment = Alignment.CenterStart) { leading?.invoke() }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    trailing?.invoke(this)
                }
            }
            Spacer(Modifier.height(4.dp))
        }
        Text(
            text = title,
            style = IOSType.largeTitle,
            color = c.label,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        if (!subtitle.isNullOrBlank()) {
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = IOSType.footnote,
                color = c.secondaryLabel
            )
        }
    }
}

/** Apple Settings-style inset grouped card with optional header and footer caption. */
@Composable
fun IOSGroupedSection(
    header: String? = null,
    footer: String? = null,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val c = IOS.colors
    Column(modifier = modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        if (!header.isNullOrBlank()) {
            Text(
                text = header,
                style = IOSType.footnote.copy(fontWeight = FontWeight.Medium),
                color = c.secondaryLabel,
                modifier = Modifier.padding(start = 16.dp, bottom = 6.dp, top = 4.dp)
            )
        }
        Surface(
            color = c.card,
            shape = RoundedCornerShape(14.dp),
            tonalElevation = 0.dp,
            shadowElevation = if (c.isDark) 0.dp else 0.5.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth(), content = content)
        }
        if (!footer.isNullOrBlank()) {
            Text(
                text = footer,
                style = IOSType.caption,
                color = c.secondaryLabel,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 6.dp)
            )
        }
    }
}

/** Standalone padded Apple card for Hero metrics & charts. */
@Composable
fun IOSCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    containerColor: Color = IOS.colors.card,
    contentPadding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    val c = IOS.colors
    val shape = RoundedCornerShape(16.dp)
    val baseMod = modifier
        .fillMaxWidth()
        .padding(horizontal = 16.dp)
    Surface(
        color = containerColor,
        shape = shape,
        tonalElevation = 0.dp,
        shadowElevation = if (c.isDark) 0.dp else 1.dp,
        modifier = if (onClick != null) baseMod.clip(shape).clickable(onClick = onClick) else baseMod
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(contentPadding), content = content)
    }
}

/** Crisp 0.5dp iOS inset hairline separator. */
@Composable
fun IOSDivider(startIndent: Dp = 16.dp) {
    HorizontalDivider(
        modifier = Modifier.padding(start = startIndent),
        thickness = 0.5.dp,
        color = IOS.colors.separator.copy(alpha = 0.45f)
    )
}

/** Apple Settings-style 30dp rounded-square icon badge. */
@Composable
fun IOSIconBadge(
    icon: ImageVector,
    tintColor: Color,
    size: Dp = 30.dp
) {
    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(8.dp))
            .background(tintColor),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = Color.White,
            modifier = Modifier.size(size * 0.6f)
        )
    }
}

/** Standard iOS inset list row with optional icon badge, subtitle, trailing value, and chevron. */
@Composable
fun IOSRow(
    title: String,
    subtitle: String? = null,
    value: String? = null,
    valueColor: Color = IOS.colors.secondaryLabel,
    icon: ImageVector? = null,
    iconBg: Color = IOS.colors.blue,
    showChevron: Boolean = false,
    onClick: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null
) {
    val c = IOS.colors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (icon != null) {
            IOSIconBadge(icon = icon, tintColor = iconBg)
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = IOSType.body, color = c.label)
            if (!subtitle.isNullOrBlank()) {
                Text(subtitle, style = IOSType.footnote, color = c.secondaryLabel)
            }
        }
        if (!value.isNullOrBlank()) {
            Text(
                text = value,
                style = IOSType.subheadline,
                color = valueColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        trailing?.invoke()
        if (showChevron) {
            Icon(
                imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = c.tertiaryLabel,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}

/** Authentic iOS pill-track Segmented Control. */
@Composable
fun <T> IOSSegmentedControl(
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier
) {
    val c = IOS.colors
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(c.fill)
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        options.forEach { (value, label) ->
            val isSelected = value == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(32.dp)
                    .then(
                        if (isSelected) {
                            Modifier
                                .shadow(elevation = if (c.isDark) 0.dp else 1.5.dp, shape = RoundedCornerShape(8.dp))
                                .clip(RoundedCornerShape(8.dp))
                                .background(c.segmentThumb)
                        } else {
                            Modifier.clip(RoundedCornerShape(8.dp))
                        }
                    )
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null
                    ) { onSelect(value) },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    style = IOSType.footnote.copy(
                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium
                    ),
                    color = if (isSelected) c.label else c.secondaryLabel,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

/** Authentic iOS capsule toggle switch (51x31dp). */
@Composable
fun IOSSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true
) {
    val c = IOS.colors
    val trackColor by animateColorAsState(
        targetValue = if (checked) c.green else c.switchOff,
        label = "iosSwitchTrack"
    )
    val thumbOffset by animateDpAsState(
        targetValue = if (checked) 22.dp else 2.dp,
        animationSpec = spring(stiffness = 500f, dampingRatio = 0.78f),
        label = "iosSwitchThumb"
    )
    Box(
        modifier = Modifier
            .size(width = 51.dp, height = 31.dp)
            .clip(CircleShape)
            .background(if (enabled) trackColor else trackColor.copy(alpha = 0.45f))
            .clickable(
                enabled = enabled,
                interactionSource = remember { MutableInteractionSource() },
                indication = null
            ) { onCheckedChange(!checked) },
        contentAlignment = Alignment.CenterStart
    ) {
        Box(
            modifier = Modifier
                .offset(x = thumbOffset)
                .size(27.dp)
                .shadow(2.dp, CircleShape)
                .clip(CircleShape)
                .background(Color.White)
        )
    }
}

/** iOS Status Pill with leading dot + high-contrast text (text primary, color auxiliary). */
@Composable
fun IOSStatusPill(
    text: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .clip(CircleShape)
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(color)
        )
        Text(
            text = text,
            style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold),
            color = color
        )
    }
}

/** iOS Primary Filled Button (12dp rounded, 50dp height). */
@Composable
fun IOSPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    color: Color = IOS.colors.blue,
    icon: ImageVector? = null
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = color,
            contentColor = Color.White,
            disabledContainerColor = color.copy(alpha = 0.35f),
            disabledContentColor = Color.White.copy(alpha = 0.7f)
        ),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 13.dp),
        modifier = modifier.heightIn(min = 48.dp)
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(text, style = IOSType.headline.copy(fontSize = 16.sp))
    }
}

/** iOS Soft Tinted Secondary Button (14% tint fill, bold tinted text). */
@Composable
fun IOSTintedButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    tint: Color = IOS.colors.blue,
    icon: ImageVector? = null
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = tint.copy(alpha = 0.13f),
            contentColor = tint,
            disabledContainerColor = IOS.colors.fill,
            disabledContentColor = IOS.colors.tertiaryLabel
        ),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 11.dp),
        modifier = modifier.heightIn(min = 44.dp)
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(17.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(text, style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold))
    }
}

/** Clean iOS inline input field inside a grouped card (no noisy Material outlined borders). */
@Composable
fun IOSTextFieldRow(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String = "",
    visualTransformation: VisualTransformation = VisualTransformation.None,
    singleLine: Boolean = true
) {
    val c = IOS.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(label, style = IOSType.caption.copy(fontWeight = FontWeight.Medium), color = c.secondaryLabel)
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = singleLine,
            visualTransformation = visualTransformation,
            textStyle = TextStyle(color = c.label, fontSize = 16.sp, lineHeight = 22.sp),
            cursorBrush = SolidColor(c.blue),
            decorationBox = { inner ->
                Box(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                    if (value.isEmpty() && placeholder.isNotEmpty()) {
                        Text(placeholder, style = IOSType.callout, color = c.tertiaryLabel)
                    }
                    inner()
                }
            }
        )
    }
}

/** Apple Battery / Storage style capsule progress bar with optional reserve trigger marker. */
@Composable
fun IOSQuotaBar(
    progress: Float,
    triggerRatio: Float? = null,
    barColor: Color = IOS.colors.blue,
    modifier: Modifier = Modifier
) {
    val c = IOS.colors
    val clamped = progress.coerceIn(0f, 1f)
    Canvas(modifier = modifier.fillMaxWidth().height(10.dp)) {
        val radius = size.height / 2f
        drawRoundRect(
            color = c.fill,
            size = size,
            cornerRadius = CornerRadius(radius, radius)
        )
        if (clamped > 0f) {
            // Draw real proportion (V1.1 §4.1: e.g. 0.4% renders a true crisp sliver, never an inflated wide pill)
            val fillW = (size.width * clamped).coerceAtLeast(3.dp.toPx()).coerceAtMost(size.width)
            drawRoundRect(
                color = barColor,
                size = Size(fillW, size.height),
                cornerRadius = CornerRadius(radius, radius)
            )
        }
        if (triggerRatio != null && triggerRatio in 0.05f..0.99f) {
            val x = size.width * triggerRatio
            drawLine(
                color = c.orange,
                start = Offset(x, -2.dp.toPx()),
                end = Offset(x, size.height + 2.dp.toPx()),
                strokeWidth = 2.dp.toPx()
            )
        }
    }
}

/** Apple Screen Time / Health style rounded-capsule bar chart with soft gridlines. */
@Composable
fun IOSBarChart(
    points: List<TrendPointDto>,
    unit: DisplayUnit,
    modifier: Modifier = Modifier
) {
    val c = IOS.colors
    val values = points.map { ByteUnits.parseWireBytes(it.egressBytes) }
    val maxBytes = (values.maxOrNull() ?: 1L).coerceAtLeast(1L)

    // V1.1 §4.1: When only 1 sample bucket exists, render a crisp single-bucket summary with exact window instead of one giant bar
    if (points.size == 1) {
        val pt = points.first()
        val eg = ByteUnits.parseWireBytes(pt.egressBytes)
        val ig = ByteUnits.parseWireBytes(pt.ingressBytes)
        Column(
            modifier = modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(c.background)
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text("当前仅有 1 个采样区间（持续采集中）", style = IOSType.caption.copy(fontWeight = FontWeight.SemiBold), color = c.blue)
            Text(
                "出站 ${ByteUnits.formatDisplayHonest(eg, unit)} · 入站 ${ByteUnits.formatDisplayHonest(ig, unit)}",
                style = IOSType.subheadline.copy(fontWeight = FontWeight.SemiBold),
                color = c.label
            )
            Text(
                "区间：${shortUtcIOS(pt.bucketStartUtc)} ~ ${shortUtcIOS(pt.bucketEndUtc)}",
                style = IOSType.caption2,
                color = c.secondaryLabel
            )
        }
        return
    }

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text("峰值 ${ByteUnits.formatDisplayHonest(maxBytes, unit)}", style = IOSType.caption2, color = c.secondaryLabel)
            Text("近 ${points.size} 个统计区间", style = IOSType.caption2, color = c.secondaryLabel)
        }
        Canvas(modifier = Modifier.fillMaxWidth().height(116.dp)) {
            val gridColor = c.separator.copy(alpha = 0.35f)
            val dash = PathEffect.dashPathEffect(floatArrayOf(8f, 8f), 0f)
            // 3 subtle horizontal gridlines (top, mid, bottom)
            listOf(0f, 0.5f, 1f).forEach { frac ->
                val y = size.height * frac
                drawLine(
                    color = gridColor,
                    start = Offset(0f, y),
                    end = Offset(size.width, y),
                    strokeWidth = 1f,
                    pathEffect = if (frac < 1f) dash else null
                )
            }
            if (values.isEmpty()) return@Canvas
            val count = values.size
            val gap = if (count > 16) 4.dp.toPx() else 7.dp.toPx()
            val barW = ((size.width - gap * (count - 1)) / count).coerceAtLeast(4f)
            val corner = (barW / 2f).coerceAtMost(6.dp.toPx())
            val brush = Brush.verticalGradient(listOf(c.blue, c.teal))
            values.forEachIndexed { idx, v ->
                val frac = (v.toDouble() / maxBytes.toDouble()).toFloat().coerceIn(0f, 1f)
                val barH = (frac * (size.height - 4.dp.toPx())).coerceAtLeast(if (v > 0L) 4.dp.toPx() else 0f)
                if (barH > 0f) {
                    drawRoundRect(
                        brush = brush,
                        topLeft = Offset(idx * (barW + gap), size.height - barH),
                        size = Size(barW, barH),
                        cornerRadius = CornerRadius(corner, corner)
                    )
                }
            }
        }
    }
}

/** Apple translucent-style bottom Tab Bar with thin top hairline. */
@Composable
fun IOSTabBar(
    items: List<Triple<String, ImageVector, Boolean>>,
    onSelectIndex: (Int) -> Unit
) {
    val c = IOS.colors
    Surface(color = c.bar, tonalElevation = 0.dp) {
        Column(modifier = Modifier.fillMaxWidth().navigationBarsPadding()) {
            HorizontalDivider(thickness = 0.5.dp, color = c.separator.copy(alpha = 0.5f))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp)
                    .padding(horizontal = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                items.forEachIndexed { idx, (label, icon, selected) ->
                    val tint = if (selected) c.blue else c.gray
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null
                            ) { onSelectIndex(idx) },
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        Icon(icon, contentDescription = label, tint = tint, modifier = Modifier.size(24.dp))
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = label,
                            fontSize = 10.sp,
                            lineHeight = 12.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            color = tint,
                            maxLines = 1
                        )
                    }
                }
            }
        }
    }
}

/** Soft Apple-style callout banner (warning / info / error). */
@Composable
fun IOSCalloutBanner(
    text: String,
    accent: Color,
    icon: ImageVector? = null,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(accent.copy(alpha = 0.12f))
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
        }
        Text(
            text = text,
            style = IOSType.footnote,
            color = IOS.colors.label
        )
    }
}

fun shortUtcIOS(iso: String?): String {
    if (iso.isNullOrBlank()) return "暂无数据"
    return iso.replace("T", " ").removeSuffix("Z").take(16) + " UTC"
}
