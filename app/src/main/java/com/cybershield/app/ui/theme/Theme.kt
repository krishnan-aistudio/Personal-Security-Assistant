package com.cybershield.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import com.cybershield.domain.model.RiskLevel

enum class ThemeMode { SYSTEM, LIGHT, DARK }

private val LightColors = lightColorScheme(
    primary = CsColors.Teal600,
    onPrimary = CsColors.White,
    primaryContainer = CsColors.Teal50,
    onPrimaryContainer = CsColors.Navy800,
    secondary = CsColors.Navy600,
    onSecondary = CsColors.White,
    secondaryContainer = CsColors.Navy100,
    onSecondaryContainer = CsColors.Navy800,
    tertiary = CsColors.Navy500,
    onTertiary = CsColors.White,
    background = CsColors.Navy50,
    onBackground = CsColors.Navy900,
    surface = CsColors.White,
    onSurface = CsColors.Navy900,
    surfaceVariant = CsColors.Navy100,
    onSurfaceVariant = Color(0xFF3F5373),
    surfaceContainerLowest = CsColors.White,
    surfaceContainerLow = Color(0xFFF7F9FD),
    surfaceContainer = Color(0xFFEEF3FA),
    surfaceContainerHigh = Color(0xFFE6EDF7),
    surfaceContainerHighest = Color(0xFFDDE6F3),
    outline = Color(0xFF8A9BB8),
    outlineVariant = Color(0xFFD3DDEC),
    error = CsColors.ErrorLight,
    onError = CsColors.White,
    inverseSurface = CsColors.Navy800,
    inverseOnSurface = CsColors.White,
)

private val DarkColors = darkColorScheme(
    primary = CsColors.Teal400,
    onPrimary = CsColors.Navy900,
    primaryContainer = Color(0xFF0E3B44),
    onPrimaryContainer = CsColors.Teal200,
    secondary = CsColors.Navy100,
    onSecondary = CsColors.Navy800,
    secondaryContainer = CsColors.Navy600,
    onSecondaryContainer = CsColors.Navy50,
    tertiary = CsColors.Navy300,
    onTertiary = CsColors.Navy900,
    background = CsColors.Navy900,
    onBackground = CsColors.Navy50,
    surface = CsColors.Navy800,
    onSurface = CsColors.Navy50,
    surfaceVariant = CsColors.Navy700,
    onSurfaceVariant = Color(0xFFB4C3DC),
    surfaceContainerLowest = CsColors.Navy950,
    surfaceContainerLow = Color(0xFF0A1830),
    surfaceContainer = CsColors.Navy800,
    surfaceContainerHigh = CsColors.Navy700,
    surfaceContainerHighest = CsColors.Navy600,
    outline = Color(0xFF5A6F93),
    outlineVariant = Color(0xFF233B63),
    error = CsColors.ErrorDark,
    onError = Color(0xFF690005),
    inverseSurface = CsColors.Navy50,
    inverseOnSurface = CsColors.Navy900,
)

/** Semantic colours that Material's scheme does not cover. */
@Immutable
data class CsExtendedColors(
    val riskLow: Color,
    val riskMedium: Color,
    val riskHigh: Color,
    val riskVeryHigh: Color,
    val heroStart: Color,
    val heroEnd: Color,
    val onHero: Color,
    val isDark: Boolean,
) {
    fun forRisk(level: RiskLevel): Color = when (level) {
        RiskLevel.LOW -> riskLow
        RiskLevel.MEDIUM -> riskMedium
        RiskLevel.HIGH -> riskHigh
        RiskLevel.VERY_HIGH -> riskVeryHigh
    }
}

private val LightExtended = CsExtendedColors(
    riskLow = CsColors.RiskLow,
    riskMedium = CsColors.RiskMedium,
    riskHigh = CsColors.RiskHigh,
    riskVeryHigh = CsColors.RiskVeryHigh,
    heroStart = CsColors.Navy700,
    heroEnd = CsColors.Navy900,
    onHero = CsColors.White,
    isDark = false,
)

private val DarkExtended = CsExtendedColors(
    riskLow = CsColors.RiskLowDark,
    riskMedium = CsColors.RiskMediumDark,
    riskHigh = CsColors.RiskHighDark,
    riskVeryHigh = CsColors.RiskVeryHighDark,
    heroStart = CsColors.Navy600,
    heroEnd = CsColors.Navy800,
    onHero = CsColors.White,
    isDark = true,
)

val LocalCsColors = staticCompositionLocalOf { LightExtended }

@Composable
fun CyberShieldTheme(
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    content: @Composable () -> Unit,
) {
    val dark = when (themeMode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    val scheme: ColorScheme = if (dark) DarkColors else LightColors
    CompositionLocalProvider(LocalCsColors provides if (dark) DarkExtended else LightExtended) {
        MaterialTheme(
            colorScheme = scheme,
            typography = CsTypography,
            shapes = CsShapes,
            content = content,
        )
    }
}

/** Convenient accessor: `CsTheme.colors.forRisk(level)`. */
object CsTheme {
    val colors: CsExtendedColors
        @Composable get() = LocalCsColors.current
}
