package unshield.suvo.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.shrinkVertically
import androidx.compose.ui.draw.scale
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

/**
 * Reusable dialog shell with Fortify's editorial serif title, optional monospace
 * section tag, 1dp hairline border, and consistent footer action bar.
 */
@Composable
fun FortifyDialogFrame(
    title: String,
    onDismiss: () -> Unit,
    tag: String? = null,
    subtitle: String? = null,
    scrollable: Boolean = false,
    maxContentHeight: Dp = 440.dp,
    cancelable: Boolean = true,
    actions: @Composable RowScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit
) {
    Dialog(
        onDismissRequest = { if (cancelable) onDismiss() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = cancelable,
            dismissOnClickOutside = cancelable
        )
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp),
            shape = RoundedCornerShape(FortifyUi.rXl),
            color = FortifyUi.cSurface
        ) {
            Column(Modifier.fillMaxWidth()) {
                // Header
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 16.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = title,
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        if (!tag.isNullOrBlank()) {
                            Spacer(Modifier.width(10.dp))
                            FortifyBadge(tag, FortifyUi.cTextDim)
                        }
                    }
                    if (!subtitle.isNullOrBlank()) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = subtitle,
                            color = FortifyUi.cTextDim,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }

                // Body
                val bodyMod = if (scrollable) {
                    Modifier
                        .fillMaxWidth()
                        .heightIn(max = maxContentHeight)
                        .verticalFadingEdge(14.dp)
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp, vertical = 8.dp)
                } else {
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 8.dp)
                }
                Column(modifier = bodyMod, content = content)

                // Footer actions
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalAlignment = Alignment.CenterVertically,
                    content = actions
                )
            }
        }
    }
}

/**
 * Reusable single-line or multi-line input dialog with optional validation,
 * monospace toggle, and clear helper/error feedback.
 */
@Composable
fun FortifyInputDialog(
    title: String,
    initialValue: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
    tag: String? = null,
    subtitle: String? = null,
    label: String? = null,
    placeholder: String? = null,
    confirmLabel: String = "Save",
    cancelLabel: String = "Cancel",
    singleLine: Boolean = true,
    monospace: Boolean = true,
    minHeight: Dp = Dp.Unspecified,
    validator: ((String) -> String?)? = null
) {
    var value by remember(initialValue) { mutableStateOf(initialValue) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    FortifyDialogFrame(
        title = title,
        tag = tag,
        subtitle = subtitle,
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = cancelLabel, onClick = onDismiss)
            FortifyPrimaryBtn(
                label = confirmLabel,
                height = 36.dp,
                onClick = {
                    val err = validator?.invoke(value)
                    if (err != null) {
                        errorMsg = err
                    } else {
                        onConfirm(value)
                    }
                }
            )
        }
    ) {
        FortifyTextField(
            value = value,
            onValueChange = {
                value = it
                if (errorMsg != null) errorMsg = null
            },
            label = label,
            placeholder = placeholder,
            singleLine = singleLine,
            monospace = monospace,
            isError = errorMsg != null,
            minHeight = minHeight
        )
        if (!errorMsg.isNullOrBlank()) {
            Spacer(Modifier.height(8.dp))
            FortifyStatusBanner(text = errorMsg!!, tone = FortifyBannerTone.ERROR)
        }
    }
}

/**
 * Reusable confirmation / destructive-action dialog.
 */
@Composable
fun FortifyConfirmDialog(
    title: String,
    message: String,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
    tag: String? = null,
    confirmLabel: String = "Confirm",
    cancelLabel: String = "Cancel",
    destructive: Boolean = false
) {
    FortifyDialogFrame(
        title = title,
        tag = tag,
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = cancelLabel, onClick = onDismiss)
            if (destructive) {
                FortifyDangerBtn(
                    label = confirmLabel,
                    height = 36.dp,
                    onClick = onConfirm
                )
            } else {
                FortifyPrimaryBtn(
                    label = confirmLabel,
                    height = 36.dp,
                    onClick = onConfirm
                )
            }
        }
    ) {
        Text(
            text = message,
            color = FortifyUi.cTextDim,
            style = MaterialTheme.typography.bodyMedium
        )
    }
}

data class FortifyActionItem(
    val title: String,
    val subtitle: String = "",
    val icon: ImageVector? = null,
    val destructive: Boolean = false,
    val onClick: () -> Unit
)

/**
 * Reusable action-menu dialog for context actions (copy, rename, delete, export).
 */
@Composable
fun FortifyActionDialog(
    title: String,
    items: List<FortifyActionItem>,
    onDismiss: () -> Unit,
    tag: String? = null,
    subtitle: String? = null
) {
    FortifyDialogFrame(
        title = title,
        tag = tag,
        subtitle = subtitle,
        scrollable = true,
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "Close", onClick = onDismiss)
        }
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            items.forEach { item ->
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(
                            if (item.destructive) FortifyUi.cDangerContainer.copy(alpha = 0.45f)
                            else Color.Transparent
                        )
                        .clickable(onClick = item.onClick)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        if (item.icon != null) {
                            Icon(
                                imageVector = item.icon,
                                contentDescription = null,
                                tint = if (item.destructive) FortifyUi.cDanger else FortifyUi.cTextDim,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(12.dp))
                        }
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = item.title,
                                color = if (item.destructive) FortifyUi.cDanger else FortifyUi.cBone,
                                style = MaterialTheme.typography.titleSmall
                            )
                            if (item.subtitle.isNotEmpty()) {
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = item.subtitle,
                                    color = FortifyUi.cTextDim,
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

/**
 * Reusable scrollable informational dialog (e.g. Module Guide, MCP setup).
 */
@Composable
fun FortifyInfoDialog(
    title: String,
    onDismiss: () -> Unit,
    tag: String? = null,
    subtitle: String? = null,
    closeLabel: String = "Close",
    content: @Composable ColumnScope.() -> Unit
) {
    FortifyDialogFrame(
        title = title,
        tag = tag,
        subtitle = subtitle,
        scrollable = true,
        onDismiss = onDismiss,
        actions = {
            FortifyPrimaryBtn(label = closeLabel, height = 36.dp, onClick = onDismiss)
        },
        content = content
    )
}

/**
 * Quiet tertiary text button with consistent height and typography.
 */
@Composable
fun FortifyGhostBtn(
    label: String,
    color: Color = FortifyUi.cTextDim,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    TextButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(36.dp),
        shape = RoundedCornerShape(FortifyUi.rPill),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp)
    ) {
        Text(
            text = label,
            color = if (enabled) color else FortifyUi.cTextMuted,
            style = MaterialTheme.typography.labelLarge
        )
    }
}

/**
 * Architectural section container with editorial title, monospace index tag,
 * and crisp 1dp bordered surface.
 */
@Composable
fun FortifySectionPanel(
    title: String,
    modifier: Modifier = Modifier,
    tag: String? = null,
    padded: Boolean = true,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 8.dp, start = 2.dp, end = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = title,
                color = FortifyUi.cBone,
                style = MaterialTheme.typography.titleMedium
            )
            if (!tag.isNullOrBlank()) {
                FortifyBadge(tag, FortifyUi.cTextDim)
            }
        }

        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(FortifyUi.rLg),
            color = FortifyUi.cSurface
        ) {
            Column(
                modifier = if (padded) Modifier.padding(FortifyUi.cardPad) else Modifier,
                content = content
            )
        }
    }
}

/**
 * Protection module row with a 3dp left-edge armed indicator bar so active
 * state is never communicated by color alone.
 */
@Composable
fun FortifyModuleTile(
    title: String,
    subtitle: String,
    icon: ImageVector,
    checked: Boolean,
    onToggle: (Boolean) -> Unit,
    expandedContent: (@Composable ColumnScope.() -> Unit)? = null
) {
    val rowBg by animateColorAsState(
        targetValue = if (checked) FortifyUi.cAccentContainer.copy(alpha = 0.24f) else Color.Transparent,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
        label = "moduleRowBg"
    )
    val iconScale by animateFloatAsState(
        targetValue = if (checked) 1.08f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMediumLow),
        label = "moduleIconScale"
    )
    val iconBg by animateColorAsState(
        targetValue = if (checked) FortifyUi.cAccentContainer else FortifyUi.cSurfaceAlt,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
        label = "moduleIconBg"
    )
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(rowBg)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { onToggle(!checked) }
                .padding(horizontal = FortifyUi.cardPad, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .scale(iconScale)
                    .clip(if (checked) FortifyScallopShape() else CircleShape)
                    .background(iconBg),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (checked) FortifyUi.cOnAccentContainer else FortifyUi.cTextDim,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(Modifier.width(14.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    text = title,
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.titleSmall
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.bodySmall
                )
            }

            Spacer(Modifier.width(10.dp))

            Switch(
                checked = checked,
                onCheckedChange = onToggle,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = FortifyUi.cOnAccent,
                    checkedTrackColor = FortifyUi.cAccent,
                    checkedBorderColor = Color.Transparent,
                    uncheckedThumbColor = FortifyUi.cTextDim,
                    uncheckedTrackColor = FortifyUi.cSurfaceAlt,
                    uncheckedBorderColor = FortifyUi.cBorderHi
                )
            )
        }

        if (expandedContent != null) {
            AnimatedVisibility(
                visible = checked,
                enter = expandVertically(spring(stiffness = Spring.StiffnessMediumLow)) + fadeIn(),
                exit = shrinkVertically(spring(stiffness = Spring.StiffnessMediumLow)) + fadeOut()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(FortifyUi.cSurfaceAlt.copy(alpha = 0.55f))
                        .padding(horizontal = FortifyUi.cardPad, vertical = 12.dp),
                    content = expandedContent
                )
            }
        }
    }
}

enum class FortifyBannerTone { INFO, SUCCESS, WARNING, ERROR }

/**
 * Semantic status strip with icon + hairline border + tone-matched foreground.
 */
@Composable
fun FortifyStatusBanner(
    text: String,
    tone: FortifyBannerTone = FortifyBannerTone.INFO,
    modifier: Modifier = Modifier
) {
    val bg: Color
    val fg: Color
    val border: Color
    val icon: ImageVector
    when (tone) {
        FortifyBannerTone.ERROR -> {
            bg = FortifyUi.cDangerContainer
            fg = FortifyUi.cOnDangerContainer
            border = FortifyUi.cDanger.copy(alpha = 0.45f)
            icon = Icons.Filled.ErrorOutline
        }
        FortifyBannerTone.WARNING -> {
            bg = FortifyUi.cWarningContainer
            fg = FortifyUi.cWarning
            border = FortifyUi.cWarning.copy(alpha = 0.45f)
            icon = Icons.Filled.Warning
        }
        FortifyBannerTone.SUCCESS -> {
            bg = FortifyUi.cGreenContainer
            fg = FortifyUi.cOnGreenContainer
            border = FortifyUi.cGreen.copy(alpha = 0.45f)
            icon = Icons.Filled.CheckCircle
        }
        FortifyBannerTone.INFO -> {
            bg = FortifyUi.cSurfaceAlt
            fg = FortifyUi.cBone
            border = FortifyUi.cBorderHi
            icon = Icons.Filled.Info
        }
    }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(FortifyUi.rMd),
        color = bg
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.Top
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = fg,
                modifier = Modifier
                    .padding(top = 1.dp)
                    .size(FortifyUi.iconSizeSm)
            )
            Spacer(Modifier.width(10.dp))
            Text(
                text = text,
                color = fg,
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

/**
 * Designed empty state with framed icon, editorial heading, and optional CTA.
 */
@Composable
fun FortifyEmptyState(
    title: String,
    description: String,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 24.dp, vertical = 32.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Surface(
            modifier = Modifier.size(48.dp),
            shape = RoundedCornerShape(FortifyUi.rMd),
            color = FortifyUi.cSurfaceAlt
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = FortifyUi.cTextDim,
                    modifier = Modifier.size(22.dp)
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        Text(
            text = title,
            color = FortifyUi.cBone,
            style = MaterialTheme.typography.titleLarge
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = description,
            color = FortifyUi.cTextDim,
            style = MaterialTheme.typography.bodyMedium
        )
        if (!actionLabel.isNullOrBlank() && onAction != null) {
            Spacer(Modifier.height(16.dp))
            FortifyPrimaryBtn(label = actionLabel, onClick = onAction)
        }
    }
}

/**
 * Tabular key-value telemetry row (humanist label + monospace value).
 */
@Composable
fun FortifyKeyValueRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    valueColor: Color = FortifyUi.cBone
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = FortifyUi.cTextDim,
            style = MaterialTheme.typography.bodySmall
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            color = valueColor,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Normal,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Monospace build/event console with semantic line tinting and quick actions.
 */
@Composable
fun FortifyConsoleView(
    busy: Boolean,
    lines: List<String>,
    emptyTitle: String,
    emptyHint: String,
    onCopy: () -> Unit,
    onClear: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier.fillMaxSize(),
        shape = RoundedCornerShape(FortifyUi.rLg),
        color = FortifyUi.cSurface
    ) {
        Column(Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = FortifyUi.cardPad, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (busy) FortifyUi.cAccent else FortifyUi.cGreen)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (busy) "BUILD STREAM · RUNNING" else "BUILD STREAM · IDLE",
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.weight(1f)
                )
                FortifyGhostBtn(label = "Copy", color = FortifyUi.cAccent, onClick = onCopy)
                FortifyGhostBtn(label = "Clear", color = FortifyUi.cTextDim, onClick = onClear)
            }
            FortifyDivider()
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .background(FortifyUi.cConsoleBg)
                    .verticalFadingEdge(14.dp)
                        .verticalScroll(rememberScrollState())
                    .padding(FortifyUi.cardPad)
            ) {
                if (lines.isEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = emptyTitle,
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = emptyHint,
                            color = FortifyUi.cTextMuted,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                } else {
                    SelectionContainer {
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            lines.forEach { line ->
                                val lineColor = when {
                                    line.startsWith("Failed:") || line.startsWith("Error:") -> FortifyUi.cDanger
                                    line.startsWith("[warn]") || line.startsWith("[cancel]") -> FortifyUi.cWarning
                                    line.startsWith("Done") || line.startsWith("Saved") -> FortifyUi.cGreen
                                    line.startsWith("Step ") -> FortifyUi.cAccent
                                    else -> FortifyUi.cBone
                                }
                                Text(
                                    text = line,
                                    color = lineColor,
                                    fontFamily = FortifyMonoFont,
                                    fontSize = 12.sp,
                                    lineHeight = 18.sp
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
