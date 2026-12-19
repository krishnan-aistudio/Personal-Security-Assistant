package com.cybershield.app.ui.qr

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.FlashlightOff
import androidx.compose.material.icons.rounded.FlashlightOn
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.NoPhotography
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.TouchApp
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.app.ui.util.openAppSettings
import com.google.mlkit.vision.common.InputImage

@Composable
fun QrScanScreen(
    onBack: () -> Unit,
    onResult: (String) -> Unit,
    viewModel: QrScanViewModel = hiltViewModel(),
) {
    val context = LocalContext.current
    val state by viewModel.state.collectAsStateWithLifecycle()
    LaunchedEffect(viewModel) { viewModel.results.collect(onResult) }

    var hasRequested by rememberSaveable { mutableStateOf(false) }
    var permission by remember { mutableStateOf(context.cameraStatus(hasRequested)) }
    var torch by rememberSaveable { mutableStateOf(false) }
    var hasFlash by remember { mutableStateOf(false) }

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        hasRequested = true
        permission = context.cameraStatus(true)
    }
    // Re-check when returning from system settings.
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { permission = context.cameraStatus(hasRequested) }

    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val image = runCatching { InputImage.fromFilePath(context, uri) }.getOrNull()
        if (image == null) {
            viewModel.onImageHadNoCode()
            return@rememberLauncherForActivityResult
        }
        val scanner = createQrScanner()
        scanner.process(image)
            .addOnSuccessListener { codes ->
                val value = codes.firstNotNullOfOrNull { it.rawValue?.takeIf(String::isNotBlank) }
                if (value != null) viewModel.onCodeDetected(value) else viewModel.onImageHadNoCode()
            }
            .addOnFailureListener { viewModel.onImageHadNoCode() }
            .addOnCompleteListener { scanner.close() }
    }
    val pickImage = { imagePicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }

    CsScreen(
        title = "Scan QR code",
        onBack = onBack,
        actions = {
            if (permission == CameraPermissionStatus.GRANTED && hasFlash) {
                IconButton(onClick = { torch = !torch }) {
                    Icon(
                        if (torch) Icons.Rounded.FlashlightOff else Icons.Rounded.FlashlightOn,
                        contentDescription = if (torch) "Turn torch off" else "Turn torch on",
                    )
                }
            }
        },
    ) {
        when (permission) {
            CameraPermissionStatus.GRANTED -> {
                item {
                    Box(
                        Modifier.fillMaxWidth().aspectRatio(1f).clip(MaterialTheme.shapes.extraLarge)
                            .border(BorderStroke(3.dp, MaterialTheme.colorScheme.primary), MaterialTheme.shapes.extraLarge),
                        contentAlignment = Alignment.Center,
                    ) {
                        QrCameraPreview(
                            paused = state.processing,
                            torchEnabled = torch,
                            onCodeDetected = viewModel::onCodeDetected,
                            onError = viewModel::onScannerError,
                            onCameraReady = { hasFlash = it.cameraInfo.hasFlashUnit() },
                            modifier = Modifier.fillMaxSize(),
                        )
                        if (state.processing) {
                            CsCard(modifier = Modifier.padding(Spacing.xl)) { LoadingState("Checking the destination…") }
                        }
                    }
                }
                item {
                    Text(
                        "Point your camera at a QR code. CyberShield shows where it leads before anything opens.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            CameraPermissionStatus.NOT_REQUESTED -> item {
                CsCard {
                    EmptyState(
                        icon = Icons.Rounded.CameraAlt,
                        title = "Camera access needed",
                        message = "CyberShield uses the camera only while this screen is open, to read QR codes. Images are processed on your phone and never saved.",
                        actionLabel = "Allow camera",
                        onAction = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                    )
                }
            }
            CameraPermissionStatus.DENIED -> item {
                CsCard {
                    EmptyState(
                        icon = Icons.Rounded.NoPhotography,
                        title = "Camera permission was declined",
                        message = "You can still check a QR code from a screenshot or photo, or allow the camera to scan live.",
                        actionLabel = "Ask again",
                        onAction = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                    )
                }
            }
            CameraPermissionStatus.PERMANENTLY_DENIED -> item {
                CsCard {
                    EmptyState(
                        icon = Icons.Rounded.NoPhotography,
                        title = "Camera is turned off for CyberShield",
                        message = "To scan live, open Settings > Permissions > Camera and choose \"Allow only while using the app\". Or check a screenshot instead.",
                        actionLabel = "Open settings",
                        onAction = { context.openAppSettings(context.packageName) },
                    )
                }
            }
        }

        state.message?.let { message ->
            item { InfoBanner(message, icon = Icons.Rounded.Image, tint = MaterialTheme.colorScheme.error) }
        }
        item {
            CsSecondaryButton("Scan from an image", onClick = pickImage, icon = Icons.Rounded.Image)
        }
        item {
            InfoBanner(
                "CyberShield never opens a QR code automatically. Suspicious destinations stay blocked until you choose.",
                icon = Icons.Rounded.TouchApp,
            )
        }
    }
}

private fun Context.cameraStatus(hasRequested: Boolean): CameraPermissionStatus {
    val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
    val rationale = findActivity()?.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) == true
    return CameraPermissionResolver.resolve(granted, rationale, hasRequested)
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
