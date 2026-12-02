package com.jiter.app.network

/**
 * Physical transport discovered by Android ConnectivityManager.
 * VPN transports are deliberately excluded from route candidates.
 */
enum class NetworkTransport {
    WIFI,
    CELLULAR,
    ETHERNET,
    OTHER,
}

data class NetworkCandidate(
    val networkHandle: Long,
    val transport: NetworkTransport,
    val hasInternetCapability: Boolean,
    val isValidated: Boolean,
    val isVpn: Boolean,
    val isMetered: Boolean,
    val isRoaming: Boolean,
    val interfaceName: String?,
    val downstreamKbps: Int?,
    val upstreamKbps: Int?,
) {
    /** Candidate worth probing. Validation may be temporarily false during network startup. */
    val isPotentialRoute: Boolean
        get() = hasInternetCapability && !isVpn

    /** Safe for route selection only after Android validates internet connectivity. */
    val isEligibleForRouting: Boolean
        get() = isPotentialRoute && isValidated
}

/**
 * Thread-safe inventory of physical networks. This class contains no Android APIs,
 * so its update/removal and eligibility behavior can be tested on the JVM.
 */
class NetworkInventory {
    private val lock = Any()
    private val networks = LinkedHashMap<Long, NetworkCandidate>()

    fun upsert(candidate: NetworkCandidate): List<NetworkCandidate> = synchronized(lock) {
        networks[candidate.networkHandle] = candidate
        networks.values.toList()
    }

    fun remove(networkHandle: Long): List<NetworkCandidate> = synchronized(lock) {
        networks.remove(networkHandle)
        networks.values.toList()
    }

    fun snapshot(): List<NetworkCandidate> = synchronized(lock) {
        networks.values.toList()
    }

    fun potentialRoutes(): List<NetworkCandidate> = synchronized(lock) {
        networks.values.filter { it.isPotentialRoute }
    }

    fun eligibleRoutes(): List<NetworkCandidate> = synchronized(lock) {
        networks.values.filter { it.isEligibleForRouting }
    }

    fun clear(): List<NetworkCandidate> = synchronized(lock) {
        networks.clear()
        emptyList()
    }
}
