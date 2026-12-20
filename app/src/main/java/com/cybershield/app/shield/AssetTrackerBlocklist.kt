package com.cybershield.app.shield

import android.content.Context
import com.cybershield.domain.engine.url.DomainBlocklist
import com.cybershield.domain.engine.url.InMemoryDomainBlocklist
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

/** Tracker and ad domains bundled with the app, used only by the web shield. Fully offline. */
@Singleton
class AssetTrackerBlocklist @Inject constructor(
    @ApplicationContext private val context: Context,
) : DomainBlocklist {

    private val delegate: InMemoryDomainBlocklist by lazy {
        runCatching {
            context.assets.open(ASSET_PATH).bufferedReader().useLines { InMemoryDomainBlocklist.parse(it) }
        }.getOrElse { InMemoryDomainBlocklist(emptySet()) }
    }

    override fun match(host: String): String? = delegate.match(host)
    override val size: Int get() = delegate.size

    private companion object {
        const val ASSET_PATH = "blocklist/trackers.txt"
    }
}
