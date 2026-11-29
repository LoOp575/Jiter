package com.jiter.app.relay

import com.jiter.app.bridge.NativeEngineBridge

/**
 * Stage 6.5 JNI bridge into `libjiter_native.so`'s Rust RFC 8439 ChaCha20-Poly1305 AEAD
 * and 2048-packet Anti-Replay Window (LLVM -O3 / ARM64 NEON, zero heap allocation per packet).
 *
 * Gracefully reports `isSupported() == false` in JVM unit tests where `libjiter_native.so`
 * is absent so `SessionCipher` falls back cleanly to JCA `ChaCha20-Poly1305`.
 */
object NativeAeadBridge {

    fun isSupported(): Boolean {
        if (!NativeEngineBridge.hasRustMathEngine) return false
        return try {
            nativeIsSupported()
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    fun create(
        txKey: ByteArray,
        rxKey: ByteArray,
        txIv: ByteArray,
        rxIv: ByteArray,
    ): Long {
        if (!isSupported()) return 0L
        if (txKey.size != 32 || rxKey.size != 32 || txIv.size != 4 || rxIv.size != 4) return 0L
        return try {
            nativeCreate(txKey, rxKey, txIv, rxIv)
        } catch (_: UnsatisfiedLinkError) {
            0L
        }
    }

    fun destroy(handle: Long) {
        if (handle == 0L) return
        try {
            nativeDestroy(handle)
        } catch (_: UnsatisfiedLinkError) {
            // Safe no-op in JVM tests
        }
    }

    fun encryptInto(
        handle: Long,
        sessionId: Int,
        sequence: Int,
        aad: ByteArray,
        aadOff: Int,
        aadLen: Int,
        plain: ByteArray,
        plainOff: Int,
        plainLen: Int,
        out: ByteArray,
        outOff: Int,
    ): Int {
        if (handle == 0L) return -1
        return try {
            nativeEncryptInto(
                handle,
                sessionId,
                sequence,
                aad,
                aadOff,
                aadLen,
                plain,
                plainOff,
                plainLen,
                out,
                outOff,
            )
        } catch (_: UnsatisfiedLinkError) {
            -1
        }
    }

    fun decryptInto(
        handle: Long,
        sessionId: Int,
        sequence: Int,
        aad: ByteArray,
        aadOff: Int,
        aadLen: Int,
        ct: ByteArray,
        ctOff: Int,
        ctLen: Int,
        out: ByteArray,
        outOff: Int,
    ): Int {
        if (handle == 0L) return -1
        return try {
            nativeDecryptInto(
                handle,
                sessionId,
                sequence,
                aad,
                aadOff,
                aadLen,
                ct,
                ctOff,
                ctLen,
                out,
                outOff,
            )
        } catch (_: UnsatisfiedLinkError) {
            -1
        }
    }

    @JvmStatic
    private external fun nativeIsSupported(): Boolean

    @JvmStatic
    private external fun nativeCreate(
        txKey: ByteArray,
        rxKey: ByteArray,
        txIv: ByteArray,
        rxIv: ByteArray,
    ): Long

    @JvmStatic
    private external fun nativeDestroy(handle: Long)

    @JvmStatic
    private external fun nativeEncryptInto(
        handle: Long,
        sessionId: Int,
        sequence: Int,
        aad: ByteArray,
        aadOff: Int,
        aadLen: Int,
        plain: ByteArray,
        plainOff: Int,
        plainLen: Int,
        out: ByteArray,
        outOff: Int,
    ): Int

    @JvmStatic
    private external fun nativeDecryptInto(
        handle: Long,
        sessionId: Int,
        sequence: Int,
        aad: ByteArray,
        aadOff: Int,
        aadLen: Int,
        ct: ByteArray,
        ctOff: Int,
        ctLen: Int,
        out: ByteArray,
        outOff: Int,
    ): Int
}
