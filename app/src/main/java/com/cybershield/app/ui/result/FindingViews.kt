package com.cybershield.app.ui.result

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.unit.dp
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.RiskBadge
import com.cybershield.app.ui.components.RiskGauge
import com.cybershield.app.ui.components.SeverityChip
import com.cybershield.app.ui.components.severityColor
import com.cybershield.app.ui.components.severityIcon
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.Recommendation
import com.cybershield.domain.model.RiskLevel

@Composable
fun RiskSummaryCard(score: Int, level: RiskLevel, headline: String, subtitle: String) {
    CsCard {
        Column(Modifier.padding(vertical = Spacing.sm), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(Spacing.md)) {
            RiskGauge(score = score, level = level)
            RiskBadge(level)
            Text(headline, style = MaterialTheme.typography.titleLarge, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            )
        }
    }
}

@Composable
fun FindingsCard(findings: List<Finding>, level: RiskLevel) {
    CsCard {
        Text("Why this score", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.size(Spacing.sm))
        val scored = findings.filter { it.points > 0 }
        if (scored.isEmpty()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = CsTheme.colors.riskLow)
                Spacer(Modifier.width(Spacing.sm))
                Text(
                    if (level == RiskLevel.LOW) "None of CyberShield's offline rules matched. That does not prove it is safe."
                    else "No individual warning signs to show.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        scored.forEachIndexed { index, finding ->
            if (index > 0) HorizontalDivider(Modifier.padding(vertical = Spacing.md), color = MaterialTheme.colorScheme.outlineVariant)
            FindingRow(finding, index)
        }
        findings.filter { it.points == 0 }.forEach {
            Spacer(Modifier.size(Spacing.sm))
            Text("ⓘ ${it.title}: ${it.description}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun FindingRow(finding: Finding, index: Int) {
    var visible by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        kotlinx.coroutines.delay(60L * index)
        visible = true
    }
    AnimatedVisibility(visible, enter = fadeIn() + expandVertically()) {
        Row(verticalAlignment = Alignment.Top) {
            Icon(
                severityIcon(finding.severity),
                contentDescription = null,
                tint = severityColor(finding.severity),
                modifier = Modifier.size(22.dp),
            )
            Spacer(Modifier.width(Spacing.md))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Spacing.xs)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(finding.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                    Spacer(Modifier.width(Spacing.sm))
                    SeverityChip(finding.severity)
                }
                Text(finding.description, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                finding.evidence?.let {
                    Text("Found: $it", style = MaterialTheme.typography.bodySmall, fontStyle = FontStyle.Italic, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text("+${finding.points} points", style = MaterialTheme.typography.labelSmall, color = severityColor(finding.severity))
            }
        }
    }
}

@Composable
fun RecommendationCard(recommendation: Recommendation) {
    CsCard(containerColor = MaterialTheme.colorScheme.primaryContainer) {
        Text("What you should do", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
        Spacer(Modifier.size(Spacing.sm))
        recommendation.steps.forEachIndexed { i, step ->
            Row(Modifier.padding(vertical = Spacing.xs)) {
                Text("${i + 1}.", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onPrimaryContainer)
                Spacer(Modifier.width(Spacing.sm))
                Text(step, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
            }
        }
    }
}
