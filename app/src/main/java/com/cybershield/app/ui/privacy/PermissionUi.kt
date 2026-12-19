package com.cybershield.app.ui.privacy

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bluetooth
import androidx.compose.material.icons.rounded.CalendarMonth
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.Contacts
import androidx.compose.material.icons.automirrored.rounded.DirectionsRun
import androidx.compose.material.icons.rounded.GetApp
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.PhoneInTalk
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.domain.engine.permission.PermissionGroup
import com.cybershield.domain.engine.permission.ReviewPriority

val PermissionGroup.icon: ImageVector
    get() = when (this) {
        PermissionGroup.CAMERA -> Icons.Rounded.CameraAlt
        PermissionGroup.MICROPHONE -> Icons.Rounded.Mic
        PermissionGroup.LOCATION -> Icons.Rounded.LocationOn
        PermissionGroup.CONTACTS -> Icons.Rounded.Contacts
        PermissionGroup.SMS -> Icons.Rounded.Sms
        PermissionGroup.CALL_LOG -> Icons.Rounded.PhoneInTalk
        PermissionGroup.PHONE -> Icons.Rounded.Call
        PermissionGroup.CALENDAR -> Icons.Rounded.CalendarMonth
        PermissionGroup.STORAGE -> Icons.Rounded.PhotoLibrary
        PermissionGroup.BODY_SENSORS -> Icons.Rounded.MonitorHeart
        PermissionGroup.NEARBY_DEVICES -> Icons.Rounded.Bluetooth
        PermissionGroup.PHYSICAL_ACTIVITY -> Icons.AutoMirrored.Rounded.DirectionsRun
        PermissionGroup.INSTALL_APPS -> Icons.Rounded.GetApp
        PermissionGroup.DISPLAY_OVER_APPS -> Icons.Rounded.Layers
    }

/** The groups highlighted in the Privacy summary, as requested in the product spec. */
val SummaryGroups = listOf(
    PermissionGroup.CAMERA,
    PermissionGroup.MICROPHONE,
    PermissionGroup.LOCATION,
    PermissionGroup.CONTACTS,
    PermissionGroup.SMS,
)

@Composable
fun ReviewPriority.color(): Color {
    val colors = CsTheme.colors
    return when (this) {
        ReviewPriority.NONE -> colors.riskLow
        ReviewPriority.LOW -> colors.riskLow
        ReviewPriority.REVIEW -> colors.riskMedium
        ReviewPriority.HIGH -> colors.riskHigh
    }
}
