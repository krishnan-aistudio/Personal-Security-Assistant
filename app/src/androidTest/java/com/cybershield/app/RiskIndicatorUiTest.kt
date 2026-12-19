package com.cybershield.app

import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.assertIsDisplayed
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.RiskBadge
import com.cybershield.app.ui.theme.CyberShieldTheme
import com.cybershield.domain.model.RiskLevel
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.NoPhotography
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** On-device UI checks for the design system (run with ./gradlew connectedDebugAndroidTest). */
@RunWith(AndroidJUnit4::class)
class RiskIndicatorUiTest {

    @get:Rule val compose = createComposeRule()

    @Test fun riskBadgeShowsTextNotOnlyColour() {
        compose.setContent { CyberShieldTheme { RiskBadge(RiskLevel.VERY_HIGH) } }
        compose.onNodeWithText("Very high risk").assertIsDisplayed()
    }

    @Test fun cameraDeniedStateOffersAnAction() {
        compose.setContent {
            CyberShieldTheme {
                EmptyState(Icons.Rounded.NoPhotography, "Camera is turned off for CyberShield", "Open settings to allow it.", actionLabel = "Open settings", onAction = {})
            }
        }
        compose.onNodeWithText("Open settings").assertIsDisplayed()
    }
}
