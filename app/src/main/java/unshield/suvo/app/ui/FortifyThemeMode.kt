package unshield.suvo.app.ui

import android.app.Activity
import android.app.UiModeManager
import android.content.Context
import android.os.Build
import android.content.ContextWrapper
import android.content.res.Configuration
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.shape.GenericShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.BrightnessAuto
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import unshield.suvo.app.R

enum class FortifyThemeMode(val prefValue: String, val label: String) {
    SYSTEM("system", "System"),
    LIGHT("light", "Day"),
    DARK("dark", "Night");

    fun next(): FortifyThemeMode = when (this) {
        SYSTEM -> LIGHT
        LIGHT -> DARK
        DARK -> SYSTEM
    }

    companion object {
        fun fromPref(value: String?): FortifyThemeMode =
            values().firstOrNull { it.prefValue == value } ?: SYSTEM
    }
}

object FortifyThemeState {
    private const val PREFS = "fortify_theme_prefs"
    private const val KEY_MODE = "theme_mode"

    var mode by mutableStateOf(FortifyThemeMode.SYSTEM)
        private set

    private var initialized = false

    fun ensureLoaded(context: Context) {
        if (initialized) return
        val saved = context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_MODE, FortifyThemeMode.SYSTEM.prefValue)
        mode = FortifyThemeMode.fromPref(saved)
        initialized = true
    }

    fun setMode(context: Context, newMode: FortifyThemeMode) {
        mode = newMode
        initialized = true
        context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_MODE, newMode.prefValue)
            .apply()
    }

    /**
     * Syncs Android 12+ persisted application night mode so the OS system splash screen
     * matches the user's saved theme on next cold launch. Call only at cold start or onStop()
     * so live theme switching in MainActivity has zero black-screen flicker.
     */
    fun syncPlatformNightMode(context: Context) {
        ensureLoaded(context)
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                val umm = context.applicationContext.getSystemService(UiModeManager::class.java)
                if (umm != null) {
                    val platMode = when (mode) {
                        FortifyThemeMode.DARK -> UiModeManager.MODE_NIGHT_YES
                        FortifyThemeMode.LIGHT -> UiModeManager.MODE_NIGHT_NO
                        FortifyThemeMode.SYSTEM -> UiModeManager.MODE_NIGHT_AUTO
                    }
                    umm.setApplicationNightMode(platMode)
                }
            } catch (_: Throwable) {}
        }
    }

    fun cycle(context: Context): FortifyThemeMode {
        val next = mode.next()
        setMode(context, next)
        return next
    }

    fun isDark(context: Context): Boolean {
        ensureLoaded(context)
        return when (mode) {
            FortifyThemeMode.DARK -> true
            FortifyThemeMode.LIGHT -> false
            FortifyThemeMode.SYSTEM -> {
                val nightMask = context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
                nightMask == Configuration.UI_MODE_NIGHT_YES
            }
        }
    }
}

object FortifyExitPrefs {
    private const val PREFS = "fortify_editor_prefs"
    private const val KEY_UNSAVED_ACTION = "unsaved_exit_action"

    const val ACTION_ASK = "ask"
    const val ACTION_SAVE = "save"
    const val ACTION_DISCARD = "discard"

    fun getAction(context: Context): String =
        context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_UNSAVED_ACTION, ACTION_ASK) ?: ACTION_ASK

    fun setAction(context: Context, action: String) {
        context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_UNSAVED_ACTION, action)
            .apply()
    }

    fun clear(context: Context) {
        setAction(context, ACTION_ASK)
    }
}

@Immutable
data class FortifyColors(
    val isDark: Boolean,
    val bg: Color,
    val surface: Color,
    val surfaceAlt: Color,
    val surfaceHigh: Color,
    val consoleBg: Color,
    val border: Color,
    val borderHi: Color,
    val bone: Color,
    val accent: Color,
    val onAccent: Color,
    val accentContainer: Color,
    val onAccentContainer: Color,
    val secondaryContainer: Color,
    val onSecondaryContainer: Color,
    val textDim: Color,
    val textMuted: Color,
    val green: Color,
    val greenContainer: Color,
    val onGreenContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val danger: Color,
    val onDanger: Color,
    val dangerContainer: Color,
    val onDangerContainer: Color,
    val blue: Color,
    val teal: Color,
    val purple: Color
)

// Warm paper + ink + deep vermilion light palette (never pure #000 on #FFF)
private val FortifyLightColorScheme = lightColorScheme(
    primary = Color(0xFFB82B00),
    onPrimary = Color(0xFFFFFBF9),
    primaryContainer = Color(0xFFFFDFD5),
    onPrimaryContainer = Color(0xFF3E0900),
    secondary = Color(0xFF524945),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE7E2DC),
    onSecondaryContainer = Color(0xFF1F1C19),
    tertiary = Color(0xFF0E6F67),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFCDEEE9),
    onTertiaryContainer = Color(0xFF00201C),
    background = Color(0xFFF8F6F2),
    onBackground = Color(0xFF1B1A18),
    surface = Color(0xFFF1EDE7),
    onSurface = Color(0xFF1B1A18),
    surfaceVariant = Color(0xFFE6E1DA),
    onSurfaceVariant = Color(0xFF544D48),
    outline = Color(0xFFABA19B),
    outlineVariant = Color(0xFFD5CEC8),
    error = Color(0xFFB3261E),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFCE0DC),
    onErrorContainer = Color(0xFF410002)
)

// Obsidian + warm slate + bone + signal vermilion dark palette
private val FortifyDarkColorScheme = darkColorScheme(
    primary = Color(0xFFFF5A32),
    onPrimary = Color(0xFF210500),
    primaryContainer = Color(0xFF4C1508),
    onPrimaryContainer = Color(0xFFFFDDD4),
    secondary = Color(0xFFA7A39E),
    onSecondary = Color(0xFF1C1D20),
    secondaryContainer = Color(0xFF25272C),
    onSecondaryContainer = Color(0xFFE5E1DC),
    tertiary = Color(0xFF2DD4BF),
    onTertiary = Color(0xFF003731),
    tertiaryContainer = Color(0xFF0A443E),
    onTertiaryContainer = Color(0xFFA2F3E7),
    background = Color(0xFF0F1012),
    onBackground = Color(0xFFECE8E2),
    surface = Color(0xFF16181B),
    onSurface = Color(0xFFECE8E2),
    surfaceVariant = Color(0xFF1F2227),
    onSurfaceVariant = Color(0xFFA5A19C),
    outline = Color(0xFF464A52),
    outlineVariant = Color(0xFF2B2E34),
    error = Color(0xFFFF9E94),
    onError = Color(0xFF5C0606),
    errorContainer = Color(0xFF4A1216),
    onErrorContainer = Color(0xFFFFDAD6)
)

private fun buildFortifyPalette(scheme: ColorScheme, darkTheme: Boolean): FortifyColors {
    val elevatedSurface = lerp(scheme.surface, scheme.surfaceVariant, if (darkTheme) 0.35f else 0.42f)
    val highSurface = lerp(scheme.surface, scheme.surfaceVariant, if (darkTheme) 0.72f else 0.78f)
    val consoleBg = if (darkTheme) lerp(scheme.background, Color.Black, 0.28f) else lerp(scheme.surfaceVariant, scheme.background, 0.35f)
    val textMuted = lerp(scheme.onSurfaceVariant, scheme.surface, 0.24f)

    return FortifyColors(
        isDark = darkTheme,
        bg = scheme.background,
        surface = elevatedSurface,
        surfaceAlt = scheme.surfaceVariant,
        surfaceHigh = highSurface,
        consoleBg = consoleBg,
        border = scheme.outlineVariant,
        borderHi = scheme.outline,
        bone = scheme.onBackground,
        accent = scheme.primary,
        onAccent = scheme.onPrimary,
        accentContainer = scheme.primaryContainer,
        onAccentContainer = scheme.onPrimaryContainer,
        secondaryContainer = scheme.secondaryContainer,
        onSecondaryContainer = scheme.onSecondaryContainer,
        textDim = scheme.onSurfaceVariant,
        textMuted = textMuted,
        green = if (darkTheme) Color(0xFF4ADE80) else Color(0xFF157A3E),
        greenContainer = if (darkTheme) Color(0xFF10301E) else Color(0xFFD6F2E0),
        onGreenContainer = if (darkTheme) Color(0xFFBBF7D0) else Color(0xFF06381A),
        warning = if (darkTheme) Color(0xFFF5B82E) else Color(0xFFA84C06),
        warningContainer = if (darkTheme) Color(0xFF35260A) else Color(0xFFFDF0D2),
        danger = scheme.error,
        onDanger = scheme.onError,
        dangerContainer = scheme.errorContainer,
        onDangerContainer = scheme.onErrorContainer,
        blue = if (darkTheme) Color(0xFF60A5FA) else Color(0xFF1D5EB8),
        teal = scheme.tertiary,
        purple = if (darkTheme) Color(0xFFC084FC) else Color(0xFF7435D6)
    )
}

val LocalFortifyColors = staticCompositionLocalOf {
    buildFortifyPalette(FortifyDarkColorScheme, darkTheme = true)
}

// 3-font intentional pairing:
// 1. Caladea (editorial serif) -> brand, screen titles, dialog headers
// 2. Carlito (humanist sans) -> UI body, labels, controls
// 3. Liberation Mono (technical monospace) -> scopes, paths, hex, console, telemetry
val FortifyDisplayFont = FontFamily(
    Font(R.font.caladea_regular, FontWeight.Normal),
    Font(R.font.caladea_bold, FontWeight.Bold)
)

val FortifyBodyFont = FontFamily(
    Font(R.font.carlito_regular, FontWeight.Normal),
    Font(R.font.carlito_bold, FontWeight.Bold),
    Font(R.font.carlito_italic, FontWeight.Normal, FontStyle.Italic)
)

val FortifyMonoFont = FontFamily(
    Font(R.font.liberation_mono_regular, FontWeight.Normal),
    Font(R.font.liberation_mono_bold, FontWeight.Bold)
)

internal val FortifyFont = FortifyBodyFont

object FortifyUi {
    val isDark: Boolean @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.isDark
    val cBg: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.bg
    val cSurface: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.surface
    val cSurfaceAlt: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.surfaceAlt
    val cSurfaceHigh: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.surfaceHigh
    val cConsoleBg: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.consoleBg
    val cBorder: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.border
    val cBorderHi: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.borderHi
    val cBone: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.bone
    val cAccent: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.accent
    val cOnAccent: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.onAccent
    val cAccentContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.accentContainer
    val cOnAccentContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.onAccentContainer
    val cSecondaryContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.secondaryContainer
    val cOnSecondaryContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.onSecondaryContainer
    val cTextDim: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.textDim
    val cTextMuted: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.textMuted
    val cGreen: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.green
    val cGreenContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.greenContainer
    val cOnGreenContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.onGreenContainer
    val cWarning: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.warning
    val cWarningContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.warningContainer
    val cDanger: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.danger
    val cOnDanger: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.onDanger
    val cDangerContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.dangerContainer
    val cOnDangerContainer: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.onDangerContainer
    val cBlue: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.blue
    val cTeal: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.teal
    val cPurple: Color @Composable @ReadOnlyComposable get() = LocalFortifyColors.current.purple

    // Material 3 Expressive soft & pill radius scale
    val rXs = 14.dp
    val rSm = 20.dp
    val rMd = 24.dp
    val rLg = 28.dp
    val rXl = 32.dp
    val rPill = 80.dp
    val rFull = 80.dp

    val headerHeight = 60.dp
    val tabBarHeight = 46.dp
    val iconBtnSize = 40.dp
    val iconSizeSm = 16.dp
    val iconSizeMd = 20.dp
    val iconSizeLg = 24.dp
    val chipH = 38.dp
    val actionBtnH = 40.dp
    val primaryBtnH = 44.dp
    val dockBtnH = 48.dp
    val fabSize = 54.dp
    val padH = 16.dp
    val cardPad = 14.dp
    val rowPadV = 12.dp
    val sectionGap = 16.dp
    val itemGap = 8.dp
}

internal val FortifyTypography = Typography(
    displayLarge = TextStyle(
        fontFamily = FortifyDisplayFont,
        fontWeight = FontWeight.Bold,
        fontSize = 36.sp,
        lineHeight = 42.sp,
        letterSpacing = (-0.5).sp
    ),
    displayMedium = TextStyle(
        fontFamily = FortifyDisplayFont,
        fontWeight = FontWeight.Bold,
        fontSize = 30.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.4).sp
    ),
    displaySmall = TextStyle(
        fontFamily = FortifyDisplayFont,
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.25).sp
    ),
    headlineLarge = TextStyle(
        fontFamily = FortifyDisplayFont,
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.3).sp
    ),
    headlineMedium = TextStyle(
        fontFamily = FortifyDisplayFont,
        fontWeight = FontWeight.Bold,
        fontSize = 23.sp,
        lineHeight = 29.sp,
        letterSpacing = (-0.2).sp
    ),
    headlineSmall = TextStyle(
        fontFamily = FortifyDisplayFont,
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
        lineHeight = 25.sp,
        letterSpacing = (-0.15).sp
    ),
    titleLarge = TextStyle(
        fontFamily = FortifyDisplayFont,
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
        lineHeight = 25.sp,
        letterSpacing = (-0.1).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FortifyBodyFont,
        fontWeight = FontWeight.Bold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
        letterSpacing = 0.sp
    ),
    titleSmall = TextStyle(
        fontFamily = FortifyBodyFont,
        fontWeight = FontWeight.Bold,
        fontSize = 14.5.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FortifyBodyFont,
        fontWeight = FontWeight.Normal,
        fontSize = 15.5.sp,
        lineHeight = 23.sp,
        letterSpacing = 0.1.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FortifyBodyFont,
        fontWeight = FontWeight.Normal,
        fontSize = 14.5.sp,
        lineHeight = 21.sp,
        letterSpacing = 0.1.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FortifyBodyFont,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 18.sp,
        letterSpacing = 0.15.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FortifyBodyFont,
        fontWeight = FontWeight.Bold,
        fontSize = 14.sp,
        lineHeight = 18.sp,
        letterSpacing = 0.15.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FortifyBodyFont,
        fontWeight = FontWeight.Bold,
        fontSize = 12.5.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.2.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FortifyMonoFont,
        fontWeight = FontWeight.Bold,
        fontSize = 10.5.sp,
        lineHeight = 14.sp,
        letterSpacing = 0.4.sp,
        fontFeatureSettings = "tnum"
    )
)

internal val FortifyShapes = Shapes(
    extraSmall = RoundedCornerShape(FortifyUi.rXs),
    small = RoundedCornerShape(FortifyUi.rSm),
    medium = RoundedCornerShape(FortifyUi.rMd),
    large = RoundedCornerShape(FortifyUi.rLg),
    extraLarge = RoundedCornerShape(FortifyUi.rXl)
)

private fun Context.findActivity(): Activity? {
    var ctx: Context? = this
    while (ctx is ContextWrapper) {
        if (ctx is Activity) return ctx
        ctx = ctx.baseContext
    }
    return null
}

@Composable
fun FortifyTheme(
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    FortifyThemeState.ensureLoaded(context)

    val systemDark = isSystemInDarkTheme()
    val darkTheme = when (FortifyThemeState.mode) {
        FortifyThemeMode.DARK -> true
        FortifyThemeMode.LIGHT -> false
        FortifyThemeMode.SYSTEM -> systemDark
    }

    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> FortifyDarkColorScheme
        else -> FortifyLightColorScheme
    }

    val palette = remember(colorScheme, darkTheme) {
        buildFortifyPalette(colorScheme, darkTheme)
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            context.findActivity()?.window?.let { window ->
                WindowCompat.setDecorFitsSystemWindows(window, false)
                @Suppress("DEPRECATION")
                window.statusBarColor = android.graphics.Color.TRANSPARENT
                @Suppress("DEPRECATION")
                window.navigationBarColor = android.graphics.Color.TRANSPARENT
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    window.isNavigationBarContrastEnforced = false
                }
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = !darkTheme
                controller.isAppearanceLightNavigationBars = !darkTheme
            }
        }
    }

    CompositionLocalProvider(LocalFortifyColors provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = FortifyTypography,
            shapes = FortifyShapes,
            content = content
        )
    }
}

@Composable
fun FortifyThemeToggleBtn(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val mode = FortifyThemeState.mode
    val icon = when (mode) {
        FortifyThemeMode.SYSTEM -> Icons.Filled.BrightnessAuto
        FortifyThemeMode.LIGHT -> Icons.Filled.LightMode
        FortifyThemeMode.DARK -> Icons.Filled.DarkMode
    }
    FortifyIconBtn(
        icon = icon,
        desc = "Theme: ${mode.label}",
        highlight = mode != FortifyThemeMode.SYSTEM,
        modifier = modifier
    ) {
        FortifyThemeState.cycle(context)
    }
}

@Composable
fun FortifyUnsavedChangesDialog(
    onDismiss: () -> Unit,
    onDiscard: (remember: Boolean) -> Unit,
    onSave: (remember: Boolean) -> Unit
) {
    var rememberChoice by remember { mutableStateOf(false) }

    FortifyDialogFrame(
        title = "Unsaved changes",
        tag = "EDITOR",
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "Cancel", onClick = onDismiss)
            FortifyGhostBtn(
                label = "Discard",
                color = FortifyUi.cDanger,
                onClick = { onDiscard(rememberChoice) }
            )
            FortifyPrimaryBtn(
                label = "Save",
                height = 36.dp,
                onClick = { onSave(rememberChoice) }
            )
        }
    ) {
        Text(
            text = "You have modified this file. Save your changes before leaving?",
            color = FortifyUi.cTextDim,
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(Modifier.height(10.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(FortifyUi.rSm))
                .clickable { rememberChoice = !rememberChoice }
                .padding(vertical = 4.dp)
        ) {
            Checkbox(
                checked = rememberChoice,
                onCheckedChange = { rememberChoice = it },
                colors = CheckboxDefaults.colors(
                    checkedColor = FortifyUi.cAccent,
                    checkmarkColor = FortifyUi.cOnAccent,
                    uncheckedColor = FortifyUi.cTextMuted
                )
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = "Remember my choice",
                color = FortifyUi.cBone,
                style = MaterialTheme.typography.bodyMedium
            )
        }
    }
}

/** Smooth vertical fading edge for scrollable containers. */
fun Modifier.verticalFadingEdge(edgeLength: Dp = 20.dp): Modifier =
    this
        .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
        .drawWithContent {
            drawContent()
            val edgePx = edgeLength.toPx().coerceAtMost(size.height / 2f)
            if (edgePx > 1f) {
                drawRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(Color.Transparent, Color.Black),
                        startY = 0f,
                        endY = edgePx
                    ),
                    blendMode = BlendMode.DstIn
                )
                drawRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(Color.Black, Color.Transparent),
                        startY = size.height - edgePx,
                        endY = size.height
                    ),
                    blendMode = BlendMode.DstIn
                )
            }
        }

/** Smooth horizontal fading edge for scrollable rows/tabs. */
fun Modifier.horizontalFadingEdge(edgeLength: Dp = 18.dp): Modifier =
    this
        .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
        .drawWithContent {
            drawContent()
            val edgePx = edgeLength.toPx().coerceAtMost(size.width / 2f)
            if (edgePx > 1f) {
                drawRect(
                    brush = Brush.horizontalGradient(
                        colors = listOf(Color.Transparent, Color.Black),
                        startX = 0f,
                        endX = edgePx
                    ),
                    blendMode = BlendMode.DstIn
                )
                drawRect(
                    brush = Brush.horizontalGradient(
                        colors = listOf(Color.Black, Color.Transparent),
                        startX = size.width - edgePx,
                        endX = size.width
                    ),
                    blendMode = BlendMode.DstIn
                )
            }
        }

@Composable
fun FortifyDivider(alpha: Float = 1f) {
    // Flat borderless aesthetic: no divider lines
}

/** Material 3 Expressive scalloped / cookie shape for active badges & brand accents. */
fun FortifyScallopShape(lobes: Int = 8, depth: Float = 0.085f): Shape = GenericShape { size, _ ->
    val cx = size.width / 2f
    val cy = size.height / 2f
    val maxR = minOf(cx, cy)
    val steps = lobes * 12
    for (i in 0..steps) {
        val theta = (2.0 * PI * i) / steps
        val wave = cos(lobes * theta).toFloat()
        val r = maxR * (1f - depth + depth * wave)
        val x = cx + r * cos(theta).toFloat()
        val y = cy + r * sin(theta).toFloat()
        if (i == 0) moveTo(x, y) else lineTo(x, y)
    }
    close()
}

@Composable
fun FortifyHeaderBar(
    title: String,
    subtitle: String = "",
    onBack: (() -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {}
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(FortifyUi.cBg)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(FortifyUi.headerHeight)
                .padding(horizontal = FortifyUi.padH),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (onBack != null) {
                FortifyIconBtn(Icons.AutoMirrored.Filled.ArrowBack, "Back", onClick = onBack)
                Spacer(Modifier.width(12.dp))
            }
            Column(Modifier.weight(1f)) {
                Text(
                    text = title,
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (subtitle.isNotEmpty()) {
                    Text(
                        text = subtitle,
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap),
                content = actions
            )
        }
        FortifyDivider()
    }
}

@Composable
fun FortifyIconBtn(
    icon: ImageVector,
    desc: String,
    tint: Color = FortifyUi.cBone,
    highlight: Boolean = false,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val scale by animateFloatAsState(
        targetValue = if (highlight) 1.06f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMediumLow),
        label = "iconBtnScale"
    )
    if (highlight) {
        FilledTonalIconButton(
            onClick = onClick,
            modifier = modifier
                .size(FortifyUi.iconBtnSize)
                .scale(scale),
            shape = FortifyScallopShape(),
            colors = IconButtonDefaults.filledTonalIconButtonColors(
                containerColor = FortifyUi.cAccentContainer,
                contentColor = FortifyUi.cOnAccentContainer
            )
        ) {
            Icon(
                imageVector = icon,
                contentDescription = desc,
                modifier = Modifier.size(FortifyUi.iconSizeMd)
            )
        }
    } else {
        IconButton(
            onClick = onClick,
            modifier = modifier
                .size(FortifyUi.iconBtnSize)
                .scale(scale),
            colors = IconButtonDefaults.iconButtonColors(
                containerColor = Color.Transparent,
                contentColor = tint
            )
        ) {
            Icon(
                imageVector = icon,
                contentDescription = desc,
                modifier = Modifier.size(FortifyUi.iconSizeMd)
            )
        }
    }
}

@Composable
fun FortifyPrimaryBtn(
    label: String,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    height: Dp = FortifyUi.actionBtnH,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(height),
        shape = RoundedCornerShape(FortifyUi.rPill),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = FortifyUi.cAccent,
            contentColor = FortifyUi.cOnAccent,
            disabledContainerColor = FortifyUi.cSurfaceAlt,
            disabledContentColor = FortifyUi.cTextMuted
        )
    ) {
        if (icon != null) {
            Icon(icon, null, modifier = Modifier.size(FortifyUi.iconSizeSm))
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun FortifySecondaryBtn(
    label: String,
    icon: ImageVector? = null,
    highlight: Boolean = false,
    enabled: Boolean = true,
    height: Dp = FortifyUi.dockBtnH,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    if (highlight) {
        Button(
            onClick = onClick,
            enabled = enabled,
            modifier = modifier
                .fillMaxWidth()
                .height(height),
            shape = RoundedCornerShape(FortifyUi.rPill),
            contentPadding = PaddingValues(horizontal = 18.dp, vertical = 0.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = FortifyUi.cAccent,
                contentColor = FortifyUi.cOnAccent,
                disabledContainerColor = FortifyUi.cSurfaceAlt,
                disabledContentColor = FortifyUi.cTextMuted
            )
        ) {
            if (icon != null) {
                Icon(icon, null, modifier = Modifier.size(FortifyUi.iconSizeMd))
                Spacer(Modifier.width(8.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    } else {
        OutlinedButton(
            onClick = onClick,
            enabled = enabled,
            modifier = modifier
                .fillMaxWidth()
                .height(height),
            shape = RoundedCornerShape(FortifyUi.rPill),
            contentPadding = PaddingValues(horizontal = 18.dp, vertical = 0.dp),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = FortifyUi.cSurfaceAlt,
                contentColor = FortifyUi.cBone,
                disabledContainerColor = FortifyUi.cSurfaceAlt,
                disabledContentColor = FortifyUi.cTextMuted
            )
        ) {
            if (icon != null) {
                Icon(icon, null, modifier = Modifier.size(FortifyUi.iconSizeMd))
                Spacer(Modifier.width(8.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun FortifyDangerBtn(
    label: String,
    icon: ImageVector? = null,
    height: Dp = FortifyUi.primaryBtnH,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        modifier = modifier.height(height),
        shape = RoundedCornerShape(FortifyUi.rPill),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = FortifyUi.cDangerContainer,
            contentColor = FortifyUi.cOnDangerContainer
        )
    ) {
        if (icon != null) {
            Icon(icon, null, modifier = Modifier.size(FortifyUi.iconSizeSm))
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun FortifyTabBar(
    labels: List<String>,
    selectedIndex: Int,
    pageProgress: Float? = null,
    scrollable: Boolean = labels.size > 4,
    onSelect: (Int) -> Unit
) {
    val count = labels.size.coerceAtLeast(1)
    val gap = 6.dp
    if (scrollable) {
        val scrollState = rememberScrollState()
        val density = LocalDensity.current
        val tabBounds = remember(labels) { mutableStateMapOf<Int, Pair<Float, Int>>() }
        val safeSelected = selectedIndex.coerceIn(0, count - 1)

        LaunchedEffect(safeSelected, tabBounds[safeSelected]) {
            val b = tabBounds[safeSelected]
            if (b != null) {
                val center = (b.first + b.second / 2f).toInt()
                val vp = scrollState.viewportSize
                if (vp > 0) {
                    val targetScroll = (center - vp / 2).coerceIn(0, scrollState.maxValue)
                    scrollState.animateScrollTo(targetScroll)
                }
            }
        }

        val clamped = (pageProgress ?: safeSelected.toFloat()).coerceIn(0f, (count - 1).toFloat())
        val leftIdx = kotlin.math.floor(clamped.toDouble()).toInt().coerceIn(0, count - 1)
        val rightIdx = kotlin.math.ceil(clamped.toDouble()).toInt().coerceIn(0, count - 1)
        val frac = clamped - leftIdx
        val bLeft = tabBounds[leftIdx]
        val bRight = tabBounds[rightIdx]
        val curBound = bLeft ?: tabBounds[safeSelected]
        val interpX = if (bLeft != null && bRight != null) {
            bLeft.first + (bRight.first - bLeft.first) * frac
        } else {
            curBound?.first ?: 0f
        }
        val interpW = if (bLeft != null && bRight != null) {
            bLeft.second + (bRight.second - bLeft.second) * frac
        } else {
            (curBound?.second ?: 0).toFloat()
        }
        val slideX = with(density) { interpX.toDp() }
        val slideW = with(density) { interpW.toDp() }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(FortifyUi.cBg)
                .horizontalScroll(scrollState)
                .padding(horizontal = FortifyUi.padH, vertical = 6.dp)
        ) {
            Box(modifier = Modifier.wrapContentWidth()) {
                if (curBound != null) {
                    Box(
                        modifier = Modifier
                            .offset(x = slideX)
                            .width(slideW)
                            .height(36.dp)
                            .clip(RoundedCornerShape(FortifyUi.rPill))
                            .background(FortifyUi.cAccentContainer)
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(gap),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    labels.forEachIndexed { idx, label ->
                        val sel = idx == safeSelected
                        Box(
                            modifier = Modifier
                                .height(36.dp)
                                .onGloballyPositioned { coords ->
                                    tabBounds[idx] = coords.positionInParent().x to coords.size.width
                                }
                                .clip(RoundedCornerShape(FortifyUi.rPill))
                                .clickable { onSelect(idx) }
                                .padding(horizontal = 14.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = label,
                                color = if (sel) FortifyUi.cOnAccentContainer else FortifyUi.cTextDim,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }
            }
        }
        return
    }
    BoxWithConstraints(
        modifier = Modifier
            .fillMaxWidth()
            .background(FortifyUi.cBg)
            .padding(horizontal = FortifyUi.padH, vertical = 6.dp)
    ) {
        val tabWidth = ((maxWidth - gap * (count - 1)) / count).coerceAtLeast(0.dp)
        val slideOffset = if (pageProgress != null) {
            (tabWidth + gap) * pageProgress.coerceIn(0f, (count - 1).toFloat())
        } else {
            val anim by androidx.compose.animation.core.animateDpAsState(
                targetValue = (tabWidth + gap) * selectedIndex.coerceIn(0, count - 1),
                animationSpec = androidx.compose.animation.core.tween(
                    durationMillis = 200,
                    easing = androidx.compose.animation.core.FastOutSlowInEasing
                ),
                label = "tabSlide"
            )
            anim
        }
        Box(
            modifier = Modifier
                .offset(x = slideOffset)
                .width(tabWidth)
                .height(36.dp)
                .clip(RoundedCornerShape(FortifyUi.rPill))
                .background(FortifyUi.cAccentContainer)
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(gap),
            verticalAlignment = Alignment.CenterVertically
        ) {
            labels.forEachIndexed { idx, label ->
                val sel = idx == selectedIndex
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(36.dp)
                        .clip(RoundedCornerShape(FortifyUi.rPill))
                        .clickable { onSelect(idx) }
                        .padding(horizontal = 6.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        color = if (sel) FortifyUi.cOnAccentContainer else FortifyUi.cTextDim,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
fun FortifySearchField(
    value: String,
    placeholder: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        modifier = modifier.fillMaxWidth(),
        placeholder = {
            Text(
                placeholder,
                color = FortifyUi.cTextMuted,
                style = MaterialTheme.typography.bodyMedium
            )
        },
        leadingIcon = {
            Icon(
                Icons.Filled.Search,
                null,
                tint = FortifyUi.cTextDim,
                modifier = Modifier.size(FortifyUi.iconSizeMd)
            )
        },
        trailingIcon = if (value.isNotEmpty()) {
            {
                IconButton(onClick = { onValueChange("") }) {
                    Icon(
                        Icons.Filled.Close,
                        "Clear",
                        tint = FortifyUi.cTextDim,
                        modifier = Modifier.size(FortifyUi.iconSizeSm)
                    )
                }
            }
        } else null,
        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FortifyMonoFont),
        shape = RoundedCornerShape(FortifyUi.rPill),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = FortifyUi.cAccent,
            unfocusedBorderColor = FortifyUi.cBorder,
            focusedContainerColor = FortifyUi.cSurface,
            unfocusedContainerColor = FortifyUi.cSurface,
            focusedTextColor = FortifyUi.cBone,
            unfocusedTextColor = FortifyUi.cBone,
            cursorColor = FortifyUi.cAccent
        )
    )
}

@Composable
fun FortifyTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    singleLine: Boolean = true,
    maxLines: Int = if (singleLine) 1 else 5,
    enabled: Boolean = true,
    monospace: Boolean = true,
    isError: Boolean = false,
    isPassword: Boolean = false,
    minHeight: Dp = Dp.Unspecified
) {
    var passwordVisible by remember { mutableStateOf(false) }
    val fieldMod = if (minHeight != Dp.Unspecified) {
        modifier
            .fillMaxWidth()
            .heightIn(min = minHeight, max = 148.dp)
    } else {
        modifier.fillMaxWidth()
    }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = singleLine,
        maxLines = maxLines,
        enabled = enabled,
        isError = isError,
        modifier = fieldMod,
        visualTransformation = if (isPassword && !passwordVisible) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = if (isPassword) KeyboardOptions(keyboardType = KeyboardType.Password) else KeyboardOptions.Default,
        trailingIcon = if (isPassword) {
            {
                IconButton(onClick = { passwordVisible = !passwordVisible }) {
                    Icon(
                        imageVector = if (passwordVisible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = if (passwordVisible) "Hide password" else "Show password",
                        tint = FortifyUi.cTextDim
                    )
                }
            }
        } else null,
        label = label?.let {
            { Text(it, style = MaterialTheme.typography.bodySmall) }
        },
        placeholder = placeholder?.let {
            {
                Text(
                    it,
                    color = FortifyUi.cTextMuted,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = if (monospace) FortifyMonoFont else FortifyBodyFont
                )
            }
        },
        textStyle = MaterialTheme.typography.bodyMedium.copy(
            fontFamily = if (monospace) FortifyMonoFont else FortifyBodyFont
        ),
        shape = RoundedCornerShape(FortifyUi.rMd),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = FortifyUi.cAccent,
            unfocusedBorderColor = FortifyUi.cBorder,
            errorBorderColor = FortifyUi.cDanger,
            focusedLabelColor = FortifyUi.cAccent,
            unfocusedLabelColor = FortifyUi.cTextDim,
            focusedContainerColor = FortifyUi.cBg,
            unfocusedContainerColor = FortifyUi.cBg,
            disabledContainerColor = FortifyUi.cSurfaceAlt,
            focusedTextColor = FortifyUi.cBone,
            unfocusedTextColor = FortifyUi.cBone,
            cursorColor = FortifyUi.cAccent
        )
    )
}

@Composable
fun FortifySegmentChip(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    badge: String? = null,
    badgeColor: Color = FortifyUi.cWarning,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        modifier = modifier.height(FortifyUi.chipH),
        shape = RoundedCornerShape(FortifyUi.rPill),
        color = if (selected) FortifyUi.cAccentContainer else FortifyUi.cSurface
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            if (selected) {
                Icon(
                    Icons.Filled.Check,
                    null,
                    tint = FortifyUi.cOnAccentContainer,
                    modifier = Modifier.size(14.dp)
                )
                Spacer(Modifier.width(6.dp))
            }
            Text(
                text = label,
                color = if (selected) FortifyUi.cOnAccentContainer else FortifyUi.cTextDim,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (badge != null) {
                Spacer(Modifier.width(6.dp))
                Text(
                    text = badge,
                    color = if (selected) FortifyUi.cAccent else badgeColor,
                    fontSize = 9.5.sp,
                    fontFamily = FortifyMonoFont,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}

@Composable
fun FortifyCheckToggle(
    label: String,
    checked: Boolean,
    modifier: Modifier = Modifier,
    onChange: (Boolean) -> Unit
) {
    Surface(
        onClick = { onChange(!checked) },
        modifier = modifier.height(FortifyUi.chipH),
        shape = RoundedCornerShape(FortifyUi.rPill),
        color = if (checked) FortifyUi.cAccentContainer else FortifyUi.cBg
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            if (checked) {
                Icon(
                    Icons.Filled.Check,
                    null,
                    tint = FortifyUi.cOnAccentContainer,
                    modifier = Modifier.size(14.dp)
                )
                Spacer(Modifier.width(5.dp))
            }
            Text(
                text = label,
                color = if (checked) FortifyUi.cOnAccentContainer else FortifyUi.cTextDim,
                style = MaterialTheme.typography.labelSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun FortifyBadge(
    text: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    Text(
        text = text,
        color = color,
        fontSize = 10.sp,
        fontFamily = FortifyMonoFont,
        fontWeight = FontWeight.Bold,
        letterSpacing = 0.4.sp,
        modifier = modifier
            .clip(RoundedCornerShape(FortifyUi.rPill))
            .background(color.copy(alpha = 0.13f))
            .padding(horizontal = 7.dp, vertical = 2.dp)
    )
}

@Composable
fun FortifyOptionRow(
    title: String,
    subtitle: String = "",
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(FortifyUi.cSurfaceAlt.copy(alpha = 0.55f))
            .clickable(onClick = onClick)
    ) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp)) {
            Text(
                text = title,
                color = FortifyUi.cBone,
                style = MaterialTheme.typography.titleSmall
            )
            if (subtitle.isNotEmpty()) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
fun FortifyAlertStrip(text: String, modifier: Modifier = Modifier) {
    FortifyStatusBanner(text = text, tone = FortifyBannerTone.ERROR, modifier = modifier)
}

@Composable
fun FortifyMcpStatusBar(
    port: Int,
    status: String,
    callCount: Int,
    onClick: () -> Unit
) {
    Column(Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(FortifyUi.cGreenContainer)
                .clickable { onClick() }
                .padding(horizontal = FortifyUi.padH, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(FortifyUi.cGreen)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = "MCP :$port",
                color = FortifyUi.cOnGreenContainer,
                style = MaterialTheme.typography.labelSmall
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = status,
                color = FortifyUi.cOnGreenContainer,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Normal,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = "$callCount CALLS",
                color = FortifyUi.cOnGreenContainer.copy(alpha = 0.85f),
                style = MaterialTheme.typography.labelSmall
            )
        }
        FortifyDivider()
    }
}