package com.cybershield.app.shield

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.cybershield.app.MainActivity
import com.cybershield.app.R
import com.cybershield.app.data.prefs.UserPreferences
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.domain.engine.dns.DnsFilter
import com.cybershield.domain.engine.dns.DnsFilterSettings
import com.cybershield.domain.engine.dns.DnsMessage
import com.cybershield.domain.engine.dns.DnsVerdict
import com.cybershield.domain.engine.dns.Ipv4Udp
import com.cybershield.domain.engine.firewall.AppFirewall
import com.cybershield.domain.engine.firewall.TunnelPlan
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import javax.inject.Inject

/**
 * CyberShield's local VPN. It does one of two jobs, because Android lets an app run only one VPN at a time:
 *
 * - Web shield: an on-device DNS firewall. The VPN routes exactly one private address, the shield's own DNS
 *   server, into the app. Apps send their DNS lookups there; CyberShield answers "no such domain" for scam
 *   and user-blocked names (and trackers, unless the user wants to be asked first) and forwards the rest to
 *   the phone's normal resolver. Each lookup is matched to the app that made it. All other traffic
 *   keeps flowing over Wi-Fi or mobile data untouched.
 * - App firewall: only the apps the user blocked are put inside the VPN, with every IPv4 and IPv6 route.
 *   Their packets arrive here and are dropped, so they have no internet at all. Every other app doesn't
 *   touch the VPN. Nothing is forwarded in this mode.
 *
 * Which job runs comes from the user's settings ([AppFirewall.plan]); the service follows them live and
 * swaps the VPN interface when they change. Nothing is sent to a CyberShield server.
 */
@AndroidEntryPoint
class WebShieldVpnService : VpnService() {

    @Inject lateinit var filter: DnsFilter
    @Inject lateinit var monitor: WebShieldMonitor
    @Inject lateinit var preferences: UserPreferencesRepository
    @Inject lateinit var prompts: TrackerPromptNotifier
    private val apps by lazy { LookupAppResolver(this) }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @OptIn(ExperimentalCoroutinesApi::class)
    private val lookups = Dispatchers.IO.limitedParallelism(MAX_PARALLEL_LOOKUPS)
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var loop: Job? = null
    private var upstream: UpstreamDns? = null
    private var planner: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutDown(userRequested = true)
            return START_NOT_STICKY
        }
        if (planner == null) startPlanner(startedByAlwaysOn = intent?.action == VpnService.SERVICE_INTERFACE)
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN took over, or the user turned CyberShield's VPN off in system settings.
        shutDown(userRequested = true)
    }

    override fun onDestroy() {
        shutDown(userRequested = false)
        scope.cancel()
        super.onDestroy()
    }

    /** Follows the user's settings and brings the VPN into the matching shape whenever they change. */
    @Synchronized
    private fun startPlanner(startedByAlwaysOn: Boolean) {
        planner = scope.launch {
            launch {
                preferences.preferences
                    .map {
                        DnsFilterSettings(
                            blockScams = it.webShieldBlockScams,
                            blockTrackers = it.webShieldBlockTrackers,
                            allowedDomains = it.webShieldAllowed,
                            blockedDomains = it.webShieldBlocked,
                            askBeforeBlockingTrackers = it.webShieldAskTrackers,
                        )
                    }
                    .distinctUntilChanged()
                    .collect { filter.update(it) }
            }
            // Always-on VPN starts the service without the app. If nothing is switched on yet, that means
            // the user wants the web shield.
            if (startedByAlwaysOn && plan(preferences.current()) == TunnelPlan.Off) preferences.setWebShieldWanted(true)
            preferences.preferences
                .map(::plan)
                .distinctUntilChanged()
                .collect { apply(it) }
        }
    }

    private fun plan(prefs: UserPreferences): TunnelPlan =
        AppFirewall.plan(prefs.webShieldWanted, prefs.firewallEnabled, prefs.firewallBlockedApps, packageName)

    @Synchronized
    private fun apply(plan: TunnelPlan) {
        when (plan) {
            TunnelPlan.Off -> {
                closeTunnel()
                monitor.stopped()
                planner?.cancel()
                planner = null
                stopSelf()
            }
            TunnelPlan.WebShield -> startWebShield()
            is TunnelPlan.Firewall -> startFirewall(plan.blockedPackages)
        }
    }

    private fun configureIntent(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    private fun startWebShield() {
        val dns = upstream ?: UpstreamDns(this, protect = { protect(it) }, onPrivateDnsBypass = monitor::privateDnsBypass)
            .also { it.start(); upstream = it }

        val pfd = runCatching {
            Builder()
                .setSession(getString(R.string.web_shield_session))
                .addAddress(TUN_ADDRESS, 32)
                .addDnsServer(DNS_ADDRESS)
                .addRoute(DNS_ADDRESS, 32)
                // Only the DNS address is routed here; IPv6 and every other destination use the normal network.
                .allowFamily(OsConstants.AF_INET6)
                .setMtu(MTU)
                .setBlocking(false)
                .setConfigureIntent(configureIntent())
                .also { builder -> runCatching { builder.addDisallowedApplication(packageName) } }
                .establish()
        }.getOrNull()

        if (pfd == null) {
            failed("Android didn't allow the web shield to start. Check that no other VPN is set to always-on.")
            return
        }
        swapTunnel(pfd) { runWebShieldLoop(pfd, dns) }
        monitor.started(System.currentTimeMillis(), ShieldMode.WEB_SHIELD)
    }

    private fun startFirewall(blockedPackages: Set<String>) {
        upstream?.stop()
        upstream = null

        val builder = Builder()
            .setSession(getString(R.string.app_firewall_session))
            .addAddress(TUN_ADDRESS, 32)
            .addAddress(TUN_ADDRESS_V6, 128)
            .addDnsServer(DNS_ADDRESS)
            // Every destination, so a blocked app can't reach anything, including by IP address or private DNS.
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .setMtu(MTU)
            .setBlocking(false)
            .setConfigureIntent(configureIntent())
        // Only these apps use this VPN. An uninstalled app is skipped.
        val added = blockedPackages.count { runCatching { builder.addAllowedApplication(it) }.isSuccess }
        if (added == 0) {
            // With an empty app list Android would route every app into the VPN, cutting off the whole phone.
            closeTunnel()
            monitor.stopped(error = "None of the apps you blocked are installed any more.")
            return
        }
        val pfd = runCatching { builder.establish() }.getOrNull()
        if (pfd == null) {
            failed("Android didn't allow the app firewall to start. Check that no other VPN is set to always-on.")
            return
        }
        swapTunnel(pfd) { runFirewallLoop(pfd) }
        monitor.started(System.currentTimeMillis(), ShieldMode.FIREWALL, firewallApps = added)
    }

    @Synchronized
    private fun failed(message: String) {
        // Permission was withdrawn, or another always-on VPN is locked in.
        closeTunnel()
        monitor.stopped(error = message)
        planner?.cancel()
        planner = null
        stopSelf()
    }

    /**
     * Makes [pfd] the live interface. Android moves traffic to a newly established interface at once,
     * so the old one is closed only after the new one is up, and apps never slip out unprotected.
     */
    @Synchronized
    private fun swapTunnel(pfd: ParcelFileDescriptor, body: suspend () -> Unit) {
        val old = tunnel
        loop?.cancel()
        tunnel = pfd
        runCatching { old?.close() }
        loop = scope.launch { body() }
    }

    @Synchronized
    private fun closeTunnel() {
        loop?.cancel()
        loop = null
        upstream?.stop()
        upstream = null
        val closing = tunnel
        tunnel = null
        runCatching { closing?.close() }
    }

    /** Reads packets from [pfd] until it closes, passing each to [handle]. [onIdle] runs about once a second. */
    private suspend fun readPackets(pfd: ParcelFileDescriptor, onIdle: () -> Unit = {}, handle: (ByteArray, Int, FileOutputStream) -> Unit) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(MTU)
        val poll = StructPollfd().apply {
            fd = pfd.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        try {
            while (currentCoroutineContext().isActive && tunnel === pfd) {
                poll.revents = 0
                val ready = try {
                    Os.poll(arrayOf(poll), POLL_TIMEOUT_MS)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) 0 else throw e
                }
                if (ready <= 0) {
                    onIdle()
                    continue
                }
                val length = input.read(buffer)
                if (length <= 0) continue
                handle(buffer, length, output)
            }
        } catch (e: Exception) {
            if (scope.isActive && tunnel === pfd) monitor.stopped(error = "CyberShield's VPN stopped unexpectedly: ${e.javaClass.simpleName}")
        } finally {
            onIdle()
        }
    }

    private suspend fun runWebShieldLoop(pfd: ParcelFileDescriptor, dns: UpstreamDns) = readPackets(pfd) { buffer, length, output ->
        val datagram = Ipv4Udp.parse(buffer, length) ?: return@readPackets
        if (datagram.destinationPort != DNS_PORT) return@readPackets
        val question = DnsMessage.parseQuery(datagram.payload) ?: return@readPackets

        val forward = {
            scope.launch(lookups) {
                val answer = dns.resolve(datagram.payload)?.let(::fitToMtu)
                    ?: DnsMessage.serverFailure(datagram.payload)
                    ?: return@launch
                write(output, Ipv4Udp.buildReply(datagram, answer))
            }
        }
        when (val verdict = filter.check(question.name)) {
            is DnsVerdict.Block -> {
                // Work out the app while its socket is still open, then answer straight away.
                val app = apps.appFor(datagram)
                DnsMessage.blockedResponse(datagram.payload)?.let { write(output, Ipv4Udp.buildReply(datagram, it)) }
                monitor.blocked(BlockedQuery(question.name, verdict.category, verdict.matchedRule, System.currentTimeMillis(), app))
            }
            is DnsVerdict.Ask -> {
                // Let it through this time and ask the user whether to block it from now on.
                val app = apps.appFor(datagram)
                forward()
                val (pending, isNew) = monitor.asked(verdict.matchedRule, question.name, app, System.currentTimeMillis())
                if (isNew) prompts.ask(pending)
            }
            DnsVerdict.Allow -> {
                val app = apps.appFor(datagram)
                forward()
                monitor.allowed(question.name, app, System.currentTimeMillis())
            }
        }
    }

    /** Drops every packet from blocked apps. DNS lookups get an instant "no such site" so apps fail fast. */
    private suspend fun runFirewallLoop(pfd: ParcelFileDescriptor) {
        var dropped = 0L
        val flush = {
            if (dropped > 0) {
                monitor.dropped(dropped)
                dropped = 0
            }
        }
        readPackets(pfd, onIdle = flush) { buffer, length, output ->
            AppFirewall.respond(buffer, length, DNS_ADDRESS_BYTES)?.let { write(output, it) }
            if (++dropped >= FLUSH_EVERY) flush()
        }
    }

    private fun write(output: FileOutputStream, packet: ByteArray) {
        synchronized(output) { runCatching { output.write(packet) } }
    }

    /** Answers that don't fit in one packet are marked truncated, as DNS over UDP requires. */
    private fun fitToMtu(answer: ByteArray): ByteArray =
        if (answer.size + IP_UDP_HEADERS <= MTU) answer else DnsMessage.truncated(answer) ?: answer

    @Synchronized
    private fun shutDown(userRequested: Boolean) {
        planner?.cancel()
        planner = null
        val wasRunning = tunnel != null
        closeTunnel()
        if (wasRunning || userRequested) monitor.stopped()
        if (userRequested) {
            scope.launch {
                preferences.turnOffVpnFeatures()
                stopSelf()
            }
        }
    }

    companion object {
        const val ACTION_STOP = "com.cybershield.app.shield.STOP"
        private const val TUN_ADDRESS = "10.111.222.1"
        private const val DNS_ADDRESS = "10.111.222.2"
        private val DNS_ADDRESS_BYTES = byteArrayOf(10, 111, 222.toByte(), 2)
        private const val TUN_ADDRESS_V6 = "fd00:c5:5e1d::1"
        private const val FLUSH_EVERY = 64L
        private const val DNS_PORT = 53
        private const val MTU = 1500
        private const val IP_UDP_HEADERS = 28
        private const val POLL_TIMEOUT_MS = 1_000
        private const val MAX_PARALLEL_LOOKUPS = 32

        fun start(context: Context) {
            context.startService(Intent(context, WebShieldVpnService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, WebShieldVpnService::class.java).setAction(ACTION_STOP))
        }
    }
}
