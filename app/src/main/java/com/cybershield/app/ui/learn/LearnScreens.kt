package com.cybershield.app.ui.learn

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material.icons.rounded.TaskAlt
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.data.learn.ArticleCategory
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsTextField
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.ErrorState
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing

@Composable
fun LearnScreen(
    onOpenArticle: (String) -> Unit,
    onOpenTips: () -> Unit,
    viewModel: LearnViewModel = hiltViewModel(),
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    CsScreen(title = "Learn") {
        item {
            CsCard {
                Text("Your progress", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.size(Spacing.sm))
                val read = state.readIds.size.coerceAtMost(state.totalArticles)
                LinearProgressIndicator(
                    progress = { if (state.totalArticles == 0) 0f else read / state.totalArticles.toFloat() },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.size(Spacing.xs))
                Text(
                    "$read of ${state.totalArticles} guides read",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            CsTextField(
                value = state.query,
                onValueChange = viewModel::onQueryChange,
                label = "Search guides",
                placeholder = "e.g. UPI, OTP, Wi-Fi",
                leadingIcon = Icons.Rounded.Search,
            )
        }
        item {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                FilterChip(selected = state.category == null, onClick = { viewModel.onCategory(null) }, label = { Text("All") })
                ArticleCategory.entries.forEach { category ->
                    FilterChip(
                        selected = state.category == category,
                        onClick = { viewModel.onCategory(category) },
                        label = { Text(category.title) },
                    )
                }
            }
        }
        item {
            CsListItem(
                "Quick security tips",
                subtitle = "Short, practical habits that stop most scams",
                icon = Icons.Rounded.Lightbulb,
                iconTint = CsTheme.colors.riskMedium,
                onClick = onOpenTips,
            )
        }
        if (state.articles.isEmpty()) {
            item {
                EmptyState(
                    icon = Icons.Rounded.SearchOff,
                    title = "No guides found",
                    message = "Try another word, or clear the category filter.",
                )
            }
        } else {
            item { SectionHeader("Guides") }
            items(state.articles, key = { it.id }) { article ->
                val read = article.id in state.readIds
                CsListItem(
                    title = article.title,
                    subtitle = "${article.category.title} • ${article.readMinutes} min read",
                    icon = Icons.AutoMirrored.Rounded.MenuBook,
                    trailing = if (read) {
                        { Icon(Icons.Rounded.CheckCircle, contentDescription = "Read", tint = CsTheme.colors.riskLow) }
                    } else null,
                    onClick = { onOpenArticle(article.id) },
                )
            }
        }
    }
}

@Composable
fun ArticleScreen(
    articleId: String,
    onBack: () -> Unit,
    onOpenArticle: (String) -> Unit,
    viewModel: LearnViewModel = hiltViewModel(),
) {
    val article = viewModel.article(articleId)
    LaunchedEffect(articleId) { if (article != null) viewModel.markRead(articleId) }

    CsScreen(title = article?.category?.title ?: "Guide", onBack = onBack) {
        if (article == null) {
            item { ErrorState("Guide not found", "This guide is not available.", onRetry = onBack, retryLabel = "Go back") }
            return@CsScreen
        }
        item {
            Text(article.title, style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.size(Spacing.xs))
            Text(
                "${article.readMinutes} min read",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(Spacing.sm))
            Text(article.summary, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        items(article.sections) { section ->
            CsCard {
                Text(section.heading, style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.size(Spacing.sm))
                Text(section.body, style = MaterialTheme.typography.bodyLarge)
                section.bullets.forEach { bullet ->
                    Spacer(Modifier.size(Spacing.xs))
                    Row {
                        Text("•", style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(Spacing.sm))
                        Text(bullet, style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }
        }
        item {
            CsCard(containerColor = MaterialTheme.colorScheme.primaryContainer) {
                Text("Key takeaways", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
                article.takeaways.forEach { takeaway ->
                    Spacer(Modifier.size(Spacing.sm))
                    Row(verticalAlignment = Alignment.Top) {
                        Icon(Icons.Rounded.TaskAlt, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(Spacing.sm))
                        Text(takeaway, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
                    }
                }
            }
        }
        val related = viewModel.related(article)
        if (related.isNotEmpty()) {
            item { SectionHeader("Related guides") }
            items(related, key = { "rel-" + it.id }) { other ->
                CsListItem(other.title, subtitle = "${other.readMinutes} min read", icon = Icons.AutoMirrored.Rounded.MenuBook, onClick = { onOpenArticle(other.id) })
            }
        }
    }
}

@Composable
fun SecurityTipsScreen(
    onBack: () -> Unit,
    onOpenArticle: (String) -> Unit,
    viewModel: LearnViewModel = hiltViewModel(),
) {
    CsScreen(title = "Security tips", onBack = onBack) {
        items(viewModel.tips(), key = { it.id }) { tip ->
            CsListItem(
                title = tip.title,
                subtitle = tip.body,
                icon = Icons.Rounded.Lightbulb,
                iconTint = CsTheme.colors.riskMedium,
                onClick = tip.articleId?.let { id -> { onOpenArticle(id) } },
            )
        }
    }
}
