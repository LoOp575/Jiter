package com.jiter.app.relay

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Stage 4 Standard Transport Cryptography (Android API 29-35 & JDK 17 native JCA — zero custom crypto):
 *   - ECDHE over NIST P-256 (`secp256r1`) for per-session Perfect Forward Secrecy
 *   - Mutual PSK authentication via HMAC-SHA256 + constant-time `MessageDigest.isEqual`
 *   - RFC 5869 HKDF-SHA256 directional key derivation
 *   - RFC 8439 ChaCha20-Poly1305 AEAD binding the 16-byte WireHeader as AAD
 *   - 64-packet sliding Anti-Replay Window (updated strictly post-AEAD)
 */
object RelayCrypto {
    const val AEAD_TAG_BYTES = 16
    const val P256_UNCOMPRESSED_PUB_BYTES = 65
    const val HANDSHAKE_NONCE_BYTES = 16
    const val HANDSHAKE_TAG_BYTES = 16

    // Exact 26-byte ASN.1 DER SubjectPublicKeyInfo header for EC secp256r1 uncompressed 65B point
    internal val P256_SPKI_PREFIX: ByteArray = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86.toByte(),
        0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
        0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
    )

    private val secureRandom = SecureRandom()

    fun derivePskKey(psk: String): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("jiter-psk-v1:".toByteArray(Charsets.UTF_8))
        md.update(psk.trim().toByteArray(Charsets.UTF_8))
        return md.digest()
    }

    fun randomNonce16(): ByteArray {
        val out = ByteArray(HANDSHAKE_NONCE_BYTES)
        secureRandom.nextBytes(out)
        return out
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        for (p in parts) {
            mac.update(p)
        }
        return mac.doFinal()
    }

    fun computeHelloReqTag(
        pskKey: ByteArray,
        sessionId: Int,
        bodyBeforeTag: ByteArray,
    ): ByteArray {
        val sid = ByteArray(4)
        RelayProtocol.putU32(sid, 0, sessionId)
        val full = hmacSha256(
            pskKey,
            "jiter-hello-req-v1".toByteArray(Charsets.UTF_8),
            sid,
            bodyBeforeTag,
        )
        return full.copyOf(HANDSHAKE_TAG_BYTES)
    }

    fun computeHelloAckTag(
        pskKey: ByteArray,
        sessionId: Int,
        clientNonce: ByteArray,
        bodyBeforeTag: ByteArray,
    ): ByteArray {
        val sid = ByteArray(4)
        RelayProtocol.putU32(sid, 0, sessionId)
        val full = hmacSha256(
            pskKey,
            "jiter-hello-ack-v1".toByteArray(Charsets.UTF_8),
            sid,
            clientNonce,
            bodyBeforeTag,
        )
        return full.copyOf(HANDSHAKE_TAG_BYTES)
    }

    /** RFC 5869 HKDF-Extract(salt, IKM) using HMAC-SHA256. */
    fun hkdfExtract(salt: ByteArray?, ikm: ByteArray): ByteArray {
        val actualSalt = if (salt == null || salt.isEmpty()) ByteArray(32) else salt
        return hmacSha256(actualSalt, ikm)
    }

    /** RFC 5869 HKDF-Expand(PRK, info, length) using HMAC-SHA256. */
    fun hkdfExpand(prk: ByteArray, info: ByteArray, outLen: Int): ByteArray {
        require(outLen in 1..(255 * 32)) { "Invalid HKDF outLen: $outLen" }
        val out = ByteArray(outLen)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < outLen) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val take = minOf(t.size, outLen - offset)
            System.arraycopy(t, 0, out, offset, take)
            offset += take
            counter += 1
        }
        return out
    }

    fun deriveSessionKeys(
        ecdhShared: ByteArray,
        pskKey: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
        sessionId: Int,
    ): SessionKeyMaterial {
        require(ecdhShared.size == 32 && pskKey.size == 32)
        require(clientNonce.size == 16 && serverNonce.size == 16)

        val ikm = ByteArray(64)
        System.arraycopy(ecdhShared, 0, ikm, 0, 32)
        System.arraycopy(pskKey, 0, ikm, 32, 32)

        val salt = ByteArray(36)
        System.arraycopy(clientNonce, 0, salt, 0, 16)
        System.arraycopy(serverNonce, 0, salt, 16, 16)
        RelayProtocol.putU32(salt, 32, sessionId)

        val prk = hkdfExtract(salt, ikm)
        return SessionKeyMaterial(
            c2sKey = hkdfExpand(prk, "jiter-v1-c2s-key".toByteArray(Charsets.UTF_8), 32),
            s2cKey = hkdfExpand(prk, "jiter-v1-s2c-key".toByteArray(Charsets.UTF_8), 32),
            c2sIv = hkdfExpand(prk, "jiter-v1-c2s-iv".toByteArray(Charsets.UTF_8), 4),
            s2cIv = hkdfExpand(prk, "jiter-v1-s2c-iv".toByteArray(Charsets.UTF_8), 4),
        )
    }

    internal fun bigIntToFixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        when {
            raw.size == 32 -> System.arraycopy(raw, 0, out, 0, 32)
            raw.size == 33 && raw[0] == 0.toByte() -> System.arraycopy(raw, 1, out, 0, 32)
            raw.size < 32 -> System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
            else -> System.arraycopy(raw, raw.size - 32, out, 0, 32)
        }
        return out
    }
}

class EphemeralP256KeyPair private constructor(
    private val privateKey: PrivateKey,
    val publicUncompressed: ByteArray,
) {
    fun diffieHellman(peerPubUncompressed65: ByteArray): ByteArray? {
        if (peerPubUncompressed65.size != RelayCrypto.P256_UNCOMPRESSED_PUB_BYTES ||
            peerPubUncompressed65[0] != 0x04.toByte()
        ) {
            return null
        }
        return try {
            val spki = ByteArray(RelayCrypto.P256_SPKI_PREFIX.size + peerPubUncompressed65.size)
            System.arraycopy(RelayCrypto.P256_SPKI_PREFIX, 0, spki, 0, RelayCrypto.P256_SPKI_PREFIX.size)
            System.arraycopy(
                peerPubUncompressed65,
                0,
                spki,
                RelayCrypto.P256_SPKI_PREFIX.size,
                peerPubUncompressed65.size,
            )
            val peerPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
            val ka = KeyAgreement.getInstance("ECDH")
            ka.init(privateKey)
            ka.doPhase(peerPub, true)
            val raw = ka.generateSecret()
            if (raw.size == 32) raw else null
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        fun generate(): EphemeralP256KeyPair {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            val kp = kpg.generateKeyPair()
            val pub = kp.public as ECPublicKey
            val x = RelayCrypto.bigIntToFixed32(pub.w.affineX)
            val y = RelayCrypto.bigIntToFixed32(pub.w.affineY)
            val sec1 = ByteArray(RelayCrypto.P256_UNCOMPRESSED_PUB_BYTES)
            sec1[0] = 0x04
            System.arraycopy(x, 0, sec1, 1, 32)
            System.arraycopy(y, 0, sec1, 33, 32)
            return EphemeralP256KeyPair(kp.private, sec1)
        }
    }
}

class SessionKeyMaterial(
    val c2sKey: ByteArray,
    val s2cKey: ByteArray,
    val c2sIv: ByteArray,
    val s2cIv: ByteArray,
)

/**
 * 2048-packet sliding Anti-Replay Window (RFC 6479 / WireGuard standard).
 * Matches Rust `relay::crypto::ReplayWindow` and `engine_rust::aead::ReplayWindow2048`
 * using unsigned 32-bit sequence comparison so Wi-Fi/4G reordering bursts never drop packets.
 */
class ReplayWindow {
    private var initialized: Boolean = false
    private var highest: Long = 0L
    private val bitmap = LongArray(WINDOW_WORDS)

    fun wouldAccept(sequence: Int): Boolean {
        val seq = sequence.toLong() and 0xFFFF_FFFFL
        if (seq == 0L) return false
        if (!initialized) return true
        if (seq > highest) return true
        val diff = highest - seq
        if (diff >= WINDOW_SIZE_LONG) return false
        val word = (diff ushr 6).toInt()
        val bit = (diff and 63L).toInt()
        return (bitmap[word] and (1L shl bit)) == 0L
    }

    fun markAccepted(sequence: Int) {
        val seq = sequence.toLong() and 0xFFFF_FFFFL
        if (seq == 0L) return
        if (!initialized) {
            initialized = true
            highest = seq
            bitmap.fill(0L)
            bitmap[0] = 1L
            return
        }
        if (seq > highest) {
            val shift = seq - highest
            if (shift >= WINDOW_SIZE_LONG) {
                bitmap.fill(0L)
                bitmap[0] = 1L
            } else {
                val wordShift = (shift ushr 6).toInt()
                val bitShift = (shift and 63L).toInt()
                for (i in WINDOW_WORDS - 1 downTo 0) {
                    var v = 0L
                    if (i >= wordShift) {
                        v = bitmap[i - wordShift] shl bitShift
                        if (bitShift > 0 && i > wordShift) {
                            v = v or (bitmap[i - wordShift - 1] ushr (64 - bitShift))
                        }
                    }
                    bitmap[i] = v
                }
                bitmap[0] = bitmap[0] or 1L
            }
            highest = seq
        } else {
            val diff = highest - seq
            if (diff < WINDOW_SIZE_LONG) {
                val word = (diff ushr 6).toInt()
                val bit = (diff and 63L).toInt()
                bitmap[word] = bitmap[word] or (1L shl bit)
            }
        }
    }

    companion object {
        private const val WINDOW_WORDS = 32
        const val WINDOW_SIZE = WINDOW_WORDS * 64 // 2048 packets
        private const val WINDOW_SIZE_LONG = WINDOW_SIZE.toLong()
    }
}

/**
 * Directional RFC 8439 ChaCha20-Poly1305 AEAD session cipher with 2048-packet Anti-Replay Window.
 *
 * Fast path (Stage 6.5): uses native Rust ChaCha20-Poly1305 inside `libjiter_native.so`
 * (zero heap allocations per packet, LLVM -O3 / ARM64 NEON, separate TX/RX locks).
 * Fallback (JVM unit tests / non-native): reuses one JCA `Cipher` + 12-byte nonce per direction.
 */
class SessionCipher private constructor(
    txKeyBytes: ByteArray,
    rxKeyBytes: ByteArray,
    private val txIv: ByteArray,
    private val rxIv: ByteArray,
) : AutoCloseable {
    private val txKeySpec = SecretKeySpec(txKeyBytes, "ChaCha20")
    private val rxKeySpec = SecretKeySpec(rxKeyBytes, "ChaCha20")
    private val txLock = Any()
    private val rxLock = Any()
    private val txNonce = ByteArray(12)
    private val rxNonce = ByteArray(12)
    private var txCipher: Cipher? = null
    private var rxCipher: Cipher? = null
    private val replayWindow = ReplayWindow()

    @Volatile
    private var nativeHandle: Long = NativeAeadBridge.create(txKeyBytes, rxKeyBytes, txIv, rxIv)

    val isNativeBacked: Boolean
        get() = nativeHandle != 0L

    override fun close() {
        synchronized(txLock) {
            synchronized(rxLock) {
                val h = nativeHandle
                nativeHandle = 0L
                if (h != 0L) {
                    NativeAeadBridge.destroy(h)
                }
            }
        }
    }

    /**
     * Zero-allocation hot-path encrypt directly into caller-provided `outBuf[outOff..]`.
     * Returns ciphertext+tag length (`plainLen + 16`), or `-1` on failure.
     */
    fun encryptInto(
        sessionId: Int,
        sequence: Int,
        aadBuf: ByteArray,
        aadOff: Int,
        aadLen: Int,
        plaintext: ByteArray,
        plainOff: Int,
        plainLen: Int,
        outBuf: ByteArray,
        outOff: Int,
    ): Int = synchronized(txLock) {
        val h = nativeHandle
        if (h != 0L) {
            return@synchronized NativeAeadBridge.encryptInto(
                handle = h,
                sessionId = sessionId,
                sequence = sequence,
                aad = aadBuf,
                aadOff = aadOff,
                aadLen = aadLen,
                plain = plaintext,
                plainOff = plainOff,
                plainLen = plainLen,
                out = outBuf,
                outOff = outOff,
            )
        }
        fillNonce(txNonce, txIv, sessionId, sequence)
        val cached = txCipher
        if (cached != null) {
            try {
                cached.init(Cipher.ENCRYPT_MODE, txKeySpec, IvParameterSpec(txNonce))
                cached.updateAAD(aadBuf, aadOff, aadLen)
                return@synchronized cached.doFinal(plaintext, plainOff, plainLen, outBuf, outOff)
            } catch (_: Exception) {
                txCipher = null
            }
        }
        try {
            val fresh = Cipher.getInstance("ChaCha20-Poly1305")
            fresh.init(Cipher.ENCRYPT_MODE, txKeySpec, IvParameterSpec(txNonce))
            fresh.updateAAD(aadBuf, aadOff, aadLen)
            val written = fresh.doFinal(plaintext, plainOff, plainLen, outBuf, outOff)
            txCipher = fresh
            written
        } catch (_: Exception) {
            txCipher = null
            -1
        }
    }

    /**
     * Zero-allocation hot-path decrypt + 2048-packet anti-replay check directly into `outBuf[outOff..]`.
     * Returns plaintext length (`>= 0`), or `-1` on replay / Poly1305 tag mismatch / error.
     */
    fun decryptIntoAndCheckReplay(
        sessionId: Int,
        sequence: Int,
        aadBuf: ByteArray,
        aadOff: Int,
        aadLen: Int,
        ciphertext: ByteArray,
        ctOff: Int,
        ctLen: Int,
        outBuf: ByteArray,
        outOff: Int,
    ): Int = synchronized(rxLock) {
        if (ctLen < RelayCrypto.AEAD_TAG_BYTES) return@synchronized -1
        val h = nativeHandle
        if (h != 0L) {
            return@synchronized NativeAeadBridge.decryptInto(
                handle = h,
                sessionId = sessionId,
                sequence = sequence,
                aad = aadBuf,
                aadOff = aadOff,
                aadLen = aadLen,
                ct = ciphertext,
                ctOff = ctOff,
                ctLen = ctLen,
                out = outBuf,
                outOff = outOff,
            )
        }
        if (!replayWindow.wouldAccept(sequence)) return@synchronized -1
        fillNonce(rxNonce, rxIv, sessionId, sequence)
        val cached = rxCipher
        if (cached != null) {
            try {
                cached.init(Cipher.DECRYPT_MODE, rxKeySpec, IvParameterSpec(rxNonce))
                cached.updateAAD(aadBuf, aadOff, aadLen)
                val written = cached.doFinal(ciphertext, ctOff, ctLen, outBuf, outOff)
                replayWindow.markAccepted(sequence)
                return@synchronized written
            } catch (_: java.security.InvalidAlgorithmParameterException) {
                rxCipher = null
            } catch (_: Exception) {
                rxCipher = null
                return@synchronized -1
            }
        }
        try {
            val fresh = Cipher.getInstance("ChaCha20-Poly1305")
            fresh.init(Cipher.DECRYPT_MODE, rxKeySpec, IvParameterSpec(rxNonce))
            fresh.updateAAD(aadBuf, aadOff, aadLen)
            val written = fresh.doFinal(ciphertext, ctOff, ctLen, outBuf, outOff)
            replayWindow.markAccepted(sequence)
            rxCipher = fresh
            written
        } catch (_: Exception) {
            rxCipher = null
            -1
        }
    }

    fun encrypt(
        sessionId: Int,
        sequence: Int,
        aadHeader: ByteArray,
        plaintext: ByteArray,
        plainLen: Int = plaintext.size,
    ): ByteArray? {
        val out = ByteArray(plainLen + RelayCrypto.AEAD_TAG_BYTES)
        val n = encryptInto(
            sessionId = sessionId,
            sequence = sequence,
            aadBuf = aadHeader,
            aadOff = 0,
            aadLen = aadHeader.size,
            plaintext = plaintext,
            plainOff = 0,
            plainLen = plainLen,
            outBuf = out,
            outOff = 0,
        )
        return if (n == out.size) out else if (n > 0) out.copyOf(n) else null
    }

    fun decryptAndCheckReplay(
        sessionId: Int,
        sequence: Int,
        aadHeader: ByteArray,
        ciphertext: ByteArray,
        offset: Int = 0,
        length: Int = ciphertext.size - offset,
    ): ByteArray? {
        if (length < RelayCrypto.AEAD_TAG_BYTES) return null
        val out = ByteArray(length - RelayCrypto.AEAD_TAG_BYTES)
        val n = decryptIntoAndCheckReplay(
            sessionId = sessionId,
            sequence = sequence,
            aadBuf = aadHeader,
            aadOff = 0,
            aadLen = aadHeader.size,
            ciphertext = ciphertext,
            ctOff = offset,
            ctLen = length,
            outBuf = out,
            outOff = 0,
        )
        return if (n == out.size) out else if (n >= 0) out.copyOf(n) else null
    }

    private fun fillNonce(out: ByteArray, iv: ByteArray, sessionId: Int, sequence: Int) {
        System.arraycopy(iv, 0, out, 0, 4)
        RelayProtocol.putU32(out, 4, sessionId)
        RelayProtocol.putU32(out, 8, sequence)
    }

    companion object {
        fun forClient(keys: SessionKeyMaterial): SessionCipher = SessionCipher(
            txKeyBytes = keys.c2sKey,
            rxKeyBytes = keys.s2cKey,
            txIv = keys.c2sIv,
            rxIv = keys.s2cIv,
        )

        fun forServer(keys: SessionKeyMaterial): SessionCipher = SessionCipher(
            txKeyBytes = keys.s2cKey,
            rxKeyBytes = keys.c2sKey,
            txIv = keys.s2cIv,
            rxIv = keys.c2sIv,
        )
    }
}
