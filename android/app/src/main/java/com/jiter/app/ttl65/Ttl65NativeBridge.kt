package com.jiter.app.ttl65

/**
 * JNI bridge for the isolated, read-only TTL65 C11 validator.
 *
 * nativeInspect returns nine integers in this order:
 *   0 status, 1 IP version, 2 TTL/Hop Limit, 3 header length,
 *   4 IP total length, 5 IP payload length, 6 TTL65 match,
 *   7 checksum state, 8 trailing byte count.
 */
object Ttl65NativeBridge {
    const val ARRAY_SIZE = 9

    const val INDEX_STATUS = 0
    const val INDEX_IP_VERSION = 1
    const val INDEX_TTL = 2
    const val INDEX_HEADER_LEN = 3
    const val INDEX_TOTAL_LEN = 4
    const val INDEX_PAYLOAD_LEN = 5
    const val INDEX_TTL65_MATCH = 6
    const val INDEX_CHECKSUM = 7
    const val INDEX_TRAILING = 8

    const val STATUS_OK = 0
    const val STATUS_SKIPPED_OFF = 1
    const val STATUS_ERR_ARG = -1
    const val STATUS_ERR_BOUNDS = -2
    const val STATUS_ERR_VERSION = -3
    const val STATUS_ERR_IHL = -4
    const val STATUS_ERR_LENGTH = -5
    const val STATUS_ERR_CHECKSUM = -6
    const val STATUS_ERR_JUMBO = -7

    const val CHECKSUM_INVALID = 0
    const val CHECKSUM_VALID = 1
    const val CHECKSUM_NOT_EVALUATED = 2

    private val libraryLoaded: Boolean = try {
        System.loadLibrary("jiter_native")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    } catch (_: SecurityException) {
        false
    }

    external fun nativeInspect(pkt: ByteArray, enabled: Boolean): IntArray

    /** Returns null when the native library or JNI entry point is unavailable. */
    fun inspect(pkt: ByteArray, enabled: Boolean): IntArray? {
        if (!libraryLoaded) return null
        return try {
            nativeInspect(pkt, enabled)
        } catch (_: UnsatisfiedLinkError) {
            null
        } catch (_: RuntimeException) {
            null
        }
    }
}
