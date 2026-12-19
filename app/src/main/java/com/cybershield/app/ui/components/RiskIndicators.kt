package com.cybershield.app.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dangerous
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.ReportProblem
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.Severity

val RiskLevel.label: String
    get() = when (this) {
        RiskLevel.LOW -> "Low risk"
        RiskLevel.MEDIUM -> "Medium risk"
        RiskLevel.HIGH -> "High risk"
        RiskLevel.VERY_HIGH -> "Very high risk"
    }

val RiskLevel.icon: ImageVector
    get() = when (this) {
        RiskLevel.LOW -> Icons.Rounded.Shield
        RiskLevel.MEDIUM -> Icons.Rounded.Info
        RiskLevel.HIGH -> Icons.Rounded.Warning
        RiskLevel.VERY_HIGH -> Icons.Rounded.Dangerous
    }

val Severity.label: String
    get() = when (this) {
        Severity.INFO -> "Info"
        Severity.LOW -> "Low"
        Severity.MEDIUM -> "Medium"
        Severity.HIGH -> "High"
        Severity.CRITICAL -> "Critical"
    }

@Composable
fun severityColor(severity: Severity): Color {
    val colors = CsTheme.colors
    return when (severity) {
        Severity.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
        Severity.LOW -> colors.riskLow
        Severity.MEDIUM -> colors.riskMedium
        Severity.HIGH -> colors.riskHigh
        Severity.CRITICAL -> colors.riskVeryHigh
    }
}

fun severityIcon(severity: Severity): ImageVector = when (severity) {
    Severity.INFO, Severity.LOW -> Icons.Rounded.Info
    Severity.MEDIUM -> Icons.Rounded.ErrorOutline
    Severity.HIGH -> Icons.Rounded.ReportProblem
    Severity.CRITICAL -> Icons.Rounded.Dangerous
}

/** Pill showing the risk category with icon and colour (never colour alone, for accessibility). */
@Composable
fun RiskBadge(level: RiskLevel, modifier: Modifier = Modifier) {
    val color = CsTheme.colors.forRisk(level)
    Row(
        modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.15f))
            .padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(level.icon, contentDescription = null, tint = color, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(level.label, style = MaterialTheme.typography.labelMedium, color = color, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
fun SeverityChip(severity: Severity, modifier: Modifier = Modifier) {
    val color = severityColor(severity)
    Text(
        severity.label,
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 8.dp, vertical = 2.dp),
        style = MaterialTheme.typography.labelSmall,
        color = color,
    )
}

/** Animated circular gauge for a 0–100 value. */
@Composable
fun ScoreGauge(
    score: Int,
    color: Color,
    modifier: Modifier = Modifier,
    size: Dp = 140.dp,
    strokeWidth: Dp = 12.dp,
    caption: String? = null,
    trackColor: Color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f),
    textColor: Color = MaterialTheme.colorScheme.onSurface,
) {
    val progress = remember { Animatable(0f) }
    LaunchedEffect(score) {
        progress.animateTo(score.coerceIn(0, 100) / 100f, tween(durationMillis = 900, easing = FastOutSlowInEasing))
    }
    Box(
        modifier.size(size).semantics { contentDescription = "Score $score out of 100" },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(size)) {
            val stroke = Stroke(width = strokeWidth.toPx(), cap = StrokeCap.Round)
            val inset = strokeWidth.toPx() / 2
            val arcSize = androidx.compose.ui.geometry.Size(this.size.width - inset * 2, this.size.height - inset * 2)
            val topLeft = androidx.compose.ui.geometry.Offset(inset, inset)
            drawArc(trackColor, startAngle = 135f, sweepAngle = 270f, useCenter = false, topLeft = topLeft, size = arcSize, style = stroke)
            drawArc(color, startAngle = 135f, sweepAngle = 270f * progress.value, useCenter = false, topLeft = topLeft, size = arcSize, style = stroke)
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
            Text(
                "${(progress.value * 100).toInt()}",
                style = if (size >= 120.dp) MaterialTheme.typography.displaySmall else MaterialTheme.typography.headlineSmall,
                color = textColor,
                fontWeight = FontWeight.Bold,
            )
            if (caption != null) {
                Text(caption, style = MaterialTheme.typography.labelSmall, color = textColor.copy(alpha = 0.7f))
            }
        }
    }
}

/** Gauge preset for risk scores. */
@Composable
fun RiskGauge(score: Int, level: RiskLevel, modifier: Modifier = Modifier, size: Dp = 150.dp) {
    ScoreGauge(score = score, color = CsTheme.colors.forRisk(level), modifier = modifier, size = size, caption = "RISK SCORE")
}

/** Small coloured dot used in compact lists. */
@Composable
fun RiskDot(level: RiskLevel, modifier: Modifier = Modifier) {
    Box(modifier.size(10.dp).clip(CircleShape).background(CsTheme.colors.forRisk(level)))
}
