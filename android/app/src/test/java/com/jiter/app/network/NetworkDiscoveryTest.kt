package com.jiter.app.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkDiscoveryTest {

    private fun candidate(
        handle: Long,
        transport: NetworkTransport = NetworkTransport.WIFI,
        internet: Boolean = true,
        validated: Boolean = true,
        vpn: Boolean = false,
    ) = NetworkCandidate(
        networkHandle = handle,
        transport = transport,
        hasInternetCapability = internet,
        isValidated = validated,
        isVpn = vpn,
        isMetered = transport == NetworkTransport.CELLULAR,
        isRoaming = false,
        interfaceName = null,
        downstreamKbps = 100_000,
        upstreamKbps = 20_000,
    )

    @Test
    fun inventoryTracksWifiAndCellularIndependently() {
        val inventory = NetworkInventory()
        inventory.upsert(candidate(101, NetworkTransport.WIFI))
        inventory.upsert(candidate(202, NetworkTransport.CELLULAR))

        assertEquals(2, inventory.snapshot().size)
        assertEquals(
            setOf(NetworkTransport.WIFI, NetworkTransport.CELLULAR),
            inventory.eligibleRoutes().map { it.transport }.toSet(),
        )
    }

    @Test
    fun unvalidatedNetworkIsPotentialButNotYetEligible() {
        val inventory = NetworkInventory()
        inventory.upsert(candidate(101, validated = false))

        assertEquals(1, inventory.potentialRoutes().size)
        assertTrue(inventory.eligibleRoutes().isEmpty())
        assertFalse(inventory.snapshot().single().isEligibleForRouting)
    }

    @Test
    fun networkWithoutInternetIsNotARouteCandidate() {
        val inventory = NetworkInventory()
        inventory.upsert(candidate(101, internet = false))

        assertTrue(inventory.potentialRoutes().isEmpty())
        assertTrue(inventory.eligibleRoutes().isEmpty())
    }

    @Test
    fun vpnNetworkIsNeverEligibleAsPhysicalUplink() {
        val inventory = NetworkInventory()
        inventory.upsert(candidate(101, vpn = true))

        assertTrue(inventory.potentialRoutes().isEmpty())
        assertTrue(inventory.eligibleRoutes().isEmpty())
    }

    @Test
    fun lostNetworkIsRemovedWithoutRemovingOtherNetworks() {
        val inventory = NetworkInventory()
        inventory.upsert(candidate(101, NetworkTransport.WIFI))
        inventory.upsert(candidate(202, NetworkTransport.CELLULAR))

        val afterLoss = inventory.remove(101)

        assertEquals(1, afterLoss.size)
        assertEquals(202L, afterLoss.single().networkHandle)
    }

    @Test
    fun updateReplacesMetadataForSameNetworkHandle() {
        val inventory = NetworkInventory()
        inventory.upsert(candidate(101, validated = false))
        inventory.upsert(candidate(101, validated = true))

        assertEquals(1, inventory.snapshot().size)
        assertTrue(inventory.eligibleRoutes().single().isValidated)
    }
}
