package com.cybershield.app.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.cybershield.app.ui.theme.CsColors
import com.cybershield.app.ui.theme.Spacing

/**
 * Standard screen scaffold: top bar with optional back navigation and a centred,
 * width-limited lazy column, so layouts adapt from small phones to tablets.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CsScreen(
    title: String,
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {},
    snackbarHostState: SnackbarHostState = remember { SnackbarHostState() },
    bottomBar: @Composable () -> Unit = {},
    content: LazyListScope.() -> Unit,
) {
    Scaffold(
        modifier = modifier,
        topBar = {
            TopAppBar(
                title = { Text(title, style = MaterialTheme.typography.titleLarge) },
                navigationIcon = {
                    if (onBack != null) {
                        IconButton(onClick = onBack) {
                            Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                        }
                    }
                },
                actions = actions,
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
            )
        },
        bottomBar = bottomBar,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        CenteredLazyColumn(contentPadding = padding, content = content)
    }
}

@Composable
fun CenteredLazyColumn(
    contentPadding: PaddingValues,
    modifier: Modifier = Modifier,
    content: LazyListScope.() -> Unit,
) {
    Box(modifier.fillMaxSize().padding(contentPadding), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            modifier = Modifier.widthIn(max = Spacing.maxContentWidth).fillMaxSize(),
            contentPadding = PaddingValues(horizontal = Spacing.lg, vertical = Spacing.sm),
            verticalArrangement = Arrangement.spacedBy(Spacing.md),
            content = content,
        )
    }
}

/**
 * Lays out [items] in as many columns as fit (minimum [minItemWidth] each).
 * Used for quick actions so they form 2 columns on phones and 4 on tablets.
 */
@Composable
fun <T> AdaptiveGrid(
    items: List<T>,
    modifier: Modifier = Modifier,
    minItemWidth: Dp = 150.dp,
    spacing: Dp = Spacing.md,
    itemContent: @Composable (T) -> Unit,
) {
    BoxWithConstraints(modifier.fillMaxWidth()) {
        val columns = ((maxWidth + spacing) / (minItemWidth + spacing)).toInt().coerceIn(1, 4)
        Column(verticalArrangement = Arrangement.spacedBy(spacing)) {
            items.chunked(columns).forEach { row ->
                Row(horizontalArrangement = Arrangement.spacedBy(spacing)) {
                    row.forEach { item -> Box(Modifier.weight(1f)) { itemContent(item) } }
                    repeat(columns - row.size) { Spacer(Modifier.weight(1f)) }
                }
            }
        }
    }
}

/** The CyberShield shield-and-check mark, drawn as vector graphics so it is crisp at any size. */
@Composable
fun ShieldLogo(
    modifier: Modifier = Modifier,
    size: Dp = 40.dp,
    shieldColor: Color = CsColors.Teal400,
    innerColor: Color = CsColors.Navy800,
) {
    Canvas(modifier.size(size).semantics { contentDescription = "CyberShield logo" }) {
        val w = this.size.width
        val h = this.size.height
        fun shield(insetX: Float, insetTop: Float): Path = Path().apply {
            moveTo(w / 2, h * 0.04f + insetTop)
            lineTo(w * 0.92f - insetX, h * 0.20f + insetTop)
            lineTo(w * 0.92f - insetX, h * 0.48f)
            cubicTo(w * 0.92f - insetX, h * 0.74f, w * 0.72f, h * 0.92f - insetTop, w / 2, h * 0.98f - insetTop)
            cubicTo(w * 0.28f, h * 0.92f - insetTop, w * 0.08f + insetX, h * 0.74f, w * 0.08f + insetX, h * 0.48f)
            lineTo(w * 0.08f + insetX, h * 0.20f + insetTop)
            close()
        }
        drawPath(shield(0f, 0f), shieldColor)
        drawPath(shield(w * 0.09f, h * 0.08f), innerColor)
        val check = Path().apply {
            moveTo(w * 0.32f, h * 0.50f)
            lineTo(w * 0.45f, h * 0.63f)
            lineTo(w * 0.69f, h * 0.38f)
        }
        drawPath(check, shieldColor, style = Stroke(width = w * 0.09f, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}
