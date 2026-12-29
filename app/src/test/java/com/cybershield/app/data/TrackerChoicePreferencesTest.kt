package com.cybershield.app.data

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The user's block and allow choices for trackers, and that a block can always be undone. */
class TrackerChoicePreferencesTest {

    @get:Rule val folder = TemporaryFolder()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val prefs by lazy {
        UserPreferencesRepository(PreferenceDataStoreFactory.create(scope = scope) { folder.newFile("t.preferences_pb").also { it.delete() } })
    }

    @After fun tearDown() = scope.cancel()

    @Test fun `asking before blocking trackers is on by default`() = runTest {
        assertThat(prefs.current().webShieldAskTrackers).isTrue()
        prefs.setWebShieldAskTrackers(false)
        assertThat(prefs.current().webShieldAskTrackers).isFalse()
    }

    @Test fun `a blocked domain can be allowed again and blocked again`() = runTest {
        prefs.setWebShieldBlocked("doubleclick.net", true)
        assertThat(prefs.current().webShieldBlocked).containsExactly("doubleclick.net")

        prefs.setWebShieldAllowed("doubleclick.net", true)
        assertThat(prefs.current().webShieldBlocked).isEmpty()
        assertThat(prefs.current().webShieldAllowed).containsExactly("doubleclick.net")

        prefs.setWebShieldBlocked("doubleclick.net", true)
        assertThat(prefs.current().webShieldAllowed).isEmpty()
        assertThat(prefs.current().webShieldBlocked).containsExactly("doubleclick.net")
    }
}
