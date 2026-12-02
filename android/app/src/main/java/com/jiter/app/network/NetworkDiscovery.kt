package com.jiter.app.network

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.LinkProperties
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Discovers all available physical internet networks without changing the active
 * default network or touching the VPN/TUN data path.
 *
 * This is observation-only groundwork for Network Route Intelligence. It does not
 * bind application sockets, perform failover, or alter Relay behavior.
 */
class NetworkDiscovery(
    private val connectivityManager: ConnectivityManager,
) {
    private val started = AtomicBoolean(false)
    private val inventory = NetworkInventory()
    private val networkByHandle = ConcurrentHashMap<Long, Network>()

    @Volatile
    private var callback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var listener: ((List<NetworkCandidate>) -> Unit)? = null

    @Synchronized
    fun start(onSnapshot: (List<NetworkCandidate>) -> Unit) {
        if (!started.compareAndSet(false, true)) {
            listener = onSnapshot
            onSnapshot(inventory.snapshot())
            return
        }

        listener = onSnapshot
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .build()

        val networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                refresh(network)
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                refresh(network, networkCapabilities)
            }

            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) {
                refresh(network)
            }

            override fun onLost(network: Network) {
                networkByHandle.remove(network.networkHandle)
                publish(inventory.remove(network.networkHandle))
            }
        }

        callback = networkCallback
        try {
            connectivityManager.registerNetworkCallback(request, networkCallback)
            // Seed the inventory to cover networks already present when registration starts.
            connectivityManager.allNetworks.forEach { network -> refresh(network) }
        } catch (error: RuntimeException) {
            callback = null
            started.set(false)
            listener = null
            throw error
        }
    }

    @Synchronized
    fun stop() {
        val oldCallback = callback
        callback = null
        if (oldCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(oldCallback)
            } catch (_: IllegalArgumentException) {
                // Already unregistered by Android.
            } catch (_: RuntimeException) {
                // Teardown must remain best-effort and must not affect the VPN service.
            }
        }
        started.set(false)
        listener = null
        networkByHandle.clear()
        publish(inventory.clear())
    }

    fun snapshot(): List<NetworkCandidate> = inventory.snapshot()

    /** Returns the Android Network object for a discovered handle, for later bindSocket use. */
    fun getNetwork(networkHandle: Long): Network? = networkByHandle[networkHandle]

    private fun refresh(
        network: Network,
        suppliedCapabilities: NetworkCapabilities? = null,
    ) {
        val capabilities = suppliedCapabilities
            ?: connectivityManager.getNetworkCapabilities(network)
            ?: return
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return

        val handle = network.networkHandle
        val linkProperties = connectivityManager.getLinkProperties(network)
        networkByHandle[handle] = network

        val candidate = NetworkCandidate(
            networkHandle = handle,
            transport = transportOf(capabilities),
            hasInternetCapability = capabilities.hasCapability(
                NetworkCapabilities.NET_CAPABILITY_INTERNET,
            ),
            isValidated = capabilities.hasCapability(
                NetworkCapabilities.NET_CAPABILITY_VALIDATED,
            ),
            isVpn = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
            isMetered = !capabilities.hasCapability(
                NetworkCapabilities.NET_CAPABILITY_NOT_METERED,
            ),
            isRoaming = capabilities.hasCapability(
                NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING,
            ).not(),
            interfaceName = linkProperties?.interfaceName,
            downstreamKbps = capabilities.linkDownstreamBandwidthKbps
                .takeIf { it > 0 },
            upstreamKbps = capabilities.linkUpstreamBandwidthKbps
                .takeIf { it > 0 },
        )
        publish(inventory.upsert(candidate))
    }

    private fun transportOf(caps: NetworkCapabilities): NetworkTransport = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkTransport.WIFI
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkTransport.CELLULAR
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkTransport.ETHERNET
        else -> NetworkTransport.OTHER
    }

    private fun publish(snapshot: List<NetworkCandidate>) {
        listener?.invoke(snapshot)
    }
}
