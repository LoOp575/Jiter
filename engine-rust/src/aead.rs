//! Stage 6.5 Native RFC 8439 ChaCha20-Poly1305 AEAD & 2048-packet Anti-Replay Window (C-ABI FFI).
//!
//! Eliminates Java JCA per-packet `Cipher.init()` / `IvParameterSpec` / `ByteArray` allocations
//! on Android Mode A by running zero-allocation in-place ChaCha20-Poly1305 directly inside
//! `libjiter_native.so` (LLVM -O3 / ARM64 NEON).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

pub const AEAD_TAG_BYTES: usize = 16;
const REPLAY_WORDS: usize = 32; // 32 * 64 = 2048-packet sliding window (WireGuard / RFC 6479)
pub const REPLAY_WINDOW_SIZE: u32 = (REPLAY_WORDS * 64) as u32;

/// 2048-packet sliding Anti-Replay Window (RFC 6479).
/// Prevents false reordering drops on jittery Wi-Fi / 4G links under high throughput.
#[derive(Debug, Clone)]
pub struct ReplayWindow2048 {
    initialized: bool,
    highest: u32,
    bitmap: [u64; REPLAY_WORDS],
}

impl Default for ReplayWindow2048 {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow2048 {
    pub fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; REPLAY_WORDS],
        }
    }

    pub fn would_accept(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if !self.initialized || seq > self.highest {
            return true;
        }
        let diff = self.highest - seq;
        if diff >= REPLAY_WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    pub fn mark_accepted(&mut self, seq: u32) {
        if seq == 0 {
            return;
        }
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = [0u64; REPLAY_WORDS];
            self.bitmap[0] = 1u64;
            return;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= REPLAY_WINDOW_SIZE {
                self.bitmap = [0u64; REPLAY_WORDS];
                self.bitmap[0] = 1u64;
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = shift % 64;
                for i in (0..REPLAY_WORDS).rev() {
                    let mut v = 0u64;
                    if i >= word_shift {
                        v = self.bitmap[i - word_shift] << bit_shift;
                        if bit_shift > 0 && i > word_shift {
                            v |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
                        }
                    }
                    self.bitmap[i] = v;
                }
                self.bitmap[0] |= 1u64;
            }
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            if diff < REPLAY_WINDOW_SIZE {
                let word = (diff / 64) as usize;
                let bit = diff % 64;
                self.bitmap[word] |= 1u64 << bit;
            }
        }
    }
}

pub struct JiterAeadHandle {
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_iv: [u8; 4],
    rx_iv: [u8; 4],
    replay_window: ReplayWindow2048,
}

impl JiterAeadHandle {
    pub fn new(tx_key: &[u8; 32], rx_key: &[u8; 32], tx_iv: [u8; 4], rx_iv: [u8; 4]) -> Self {
        Self {
            tx_cipher: <ChaCha20Poly1305 as KeyInit>::new_from_slice(tx_key)
                .expect("32-byte ChaCha20 key"),
            rx_cipher: <ChaCha20Poly1305 as KeyInit>::new_from_slice(rx_key)
                .expect("32-byte ChaCha20 key"),
            tx_iv,
            rx_iv,
            replay_window: ReplayWindow2048::new(),
        }
    }

    #[inline]
    fn build_nonce(iv: &[u8; 4], session_id: u32, sequence: u32) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(iv);
        nonce[4..8].copy_from_slice(&session_id.to_be_bytes());
        nonce[8..12].copy_from_slice(&sequence.to_be_bytes());
        nonce
    }

    pub fn encrypt_into(
        &self,
        session_id: u32,
        sequence: u32,
        aad: &[u8],
        plain: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let total_len = plain.len().checked_add(AEAD_TAG_BYTES)?;
        if out.len() < total_len {
            return None;
        }
        out[..plain.len()].copy_from_slice(plain);
        let nonce_bytes = Self::build_nonce(&self.tx_iv, session_id, sequence);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = self
            .tx_cipher
            .encrypt_in_place_detached(nonce, aad, &mut out[..plain.len()])
            .ok()?;
        out[plain.len()..total_len].copy_from_slice(tag.as_slice());
        Some(total_len)
    }

    pub fn decrypt_into(
        &mut self,
        session_id: u32,
        sequence: u32,
        aad: &[u8],
        ct: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        if ct.len() < AEAD_TAG_BYTES {
            return None;
        }
        if !self.replay_window.would_accept(sequence) {
            return None;
        }
        let plain_len = ct.len() - AEAD_TAG_BYTES;
        if out.len() < plain_len {
            return None;
        }
        out[..plain_len].copy_from_slice(&ct[..plain_len]);
        let tag = Tag::from_slice(&ct[plain_len..]);
        let nonce_bytes = Self::build_nonce(&self.rx_iv, session_id, sequence);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.rx_cipher
            .decrypt_in_place_detached(nonce, aad, &mut out[..plain_len], tag)
            .ok()?;
        self.replay_window.mark_accepted(sequence);
        Some(plain_len)
    }
}

#[no_mangle]
pub unsafe extern "C" fn jiter_aead_create(
    tx_key_32: *const u8,
    rx_key_32: *const u8,
    tx_iv_4: *const u8,
    rx_iv_4: *const u8,
) -> *mut JiterAeadHandle {
    if tx_key_32.is_null() || rx_key_32.is_null() || tx_iv_4.is_null() || rx_iv_4.is_null() {
        return std::ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut tx_key = [0u8; 32];
        let mut rx_key = [0u8; 32];
        let mut tx_iv = [0u8; 4];
        let mut rx_iv = [0u8; 4];
        tx_key.copy_from_slice(slice::from_raw_parts(tx_key_32, 32));
        rx_key.copy_from_slice(slice::from_raw_parts(rx_key_32, 32));
        tx_iv.copy_from_slice(slice::from_raw_parts(tx_iv_4, 4));
        rx_iv.copy_from_slice(slice::from_raw_parts(rx_iv_4, 4));
        Box::into_raw(Box::new(JiterAeadHandle::new(&tx_key, &rx_key, tx_iv, rx_iv)))
    }));
    res.unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn jiter_aead_destroy(handle: *mut JiterAeadHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(handle));
    }));
}

#[no_mangle]
pub unsafe extern "C" fn jiter_aead_encrypt(
    handle: *const JiterAeadHandle,
    session_id: u32,
    sequence: u32,
    aad_ptr: *const u8,
    aad_len: usize,
    plain_ptr: *const u8,
    plain_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if handle.is_null() || out_ptr.is_null() {
        return -1;
    }
    if (aad_len > 0 && aad_ptr.is_null()) || (plain_len > 0 && plain_ptr.is_null()) {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let ctx = &*handle;
        let aad = if aad_len == 0 {
            &[][..]
        } else {
            slice::from_raw_parts(aad_ptr, aad_len)
        };
        let plain = if plain_len == 0 {
            &[][..]
        } else {
            slice::from_raw_parts(plain_ptr, plain_len)
        };
        let out = slice::from_raw_parts_mut(out_ptr, out_cap);
        match ctx.encrypt_into(session_id, sequence, aad, plain, out) {
            Some(n) if n <= i32::MAX as usize => n as i32,
            _ => -1,
        }
    }));
    res.unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn jiter_aead_decrypt(
    handle: *mut JiterAeadHandle,
    session_id: u32,
    sequence: u32,
    aad_ptr: *const u8,
    aad_len: usize,
    ct_ptr: *const u8,
    ct_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if handle.is_null() || ct_ptr.is_null() || ct_len < AEAD_TAG_BYTES {
        return -1;
    }
    if aad_len > 0 && aad_ptr.is_null() {
        return -1;
    }
    let plain_len = ct_len - AEAD_TAG_BYTES;
    if plain_len > 0 && out_ptr.is_null() {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let ctx = &mut *handle;
        let aad = if aad_len == 0 {
            &[][..]
        } else {
            slice::from_raw_parts(aad_ptr, aad_len)
        };
        let ct = slice::from_raw_parts(ct_ptr, ct_len);
        let out = if plain_len == 0 {
            &mut [][..]
        } else {
            slice::from_raw_parts_mut(out_ptr, out_cap)
        };
        match ctx.decrypt_into(session_id, sequence, aad, ct, out) {
            Some(n) if n <= i32::MAX as usize => n as i32,
            _ => -1,
        }
    }));
    res.unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_2048_exact_boundaries_and_reordering() {
        let mut rw = ReplayWindow2048::new();
        assert!(!rw.would_accept(0));
        assert!(rw.would_accept(1));
        rw.mark_accepted(10);
        assert!(!rw.would_accept(10));
        assert!(rw.would_accept(5));
        rw.mark_accepted(5);
        assert!(!rw.would_accept(5));

        // Jump to 100: 36 (diff 64) MUST be accepted under 2048 window (fixes high-rate jitter drops)
        rw.mark_accepted(100);
        assert!(rw.would_accept(36));
        rw.mark_accepted(36);
        assert!(!rw.would_accept(36));

        // Jump to 2100: 53 (diff 2047) accepted, 52 (diff 2048) rejected
        rw.mark_accepted(2100);
        assert!(rw.would_accept(53));
        assert!(!rw.would_accept(52));
        assert!(!rw.would_accept(100));
        assert!(rw.would_accept(101));
        rw.mark_accepted(53);
        assert!(!rw.would_accept(53));

        // Huge forward jump (>= 2048) clears stale bitmap cleanly
        rw.mark_accepted(6000);
        assert!(!rw.would_accept(2100));
        assert!(rw.would_accept(4000));
    }

    #[test]
    fn aead_ffi_roundtrip_tamper_and_replay_rejection() {
        let tx_key = [0x11u8; 32];
        let rx_key = [0x22u8; 32];
        let tx_iv = [0xAA, 0xBB, 0xCC, 0xDD];
        let rx_iv = [0x12, 0x34, 0x56, 0x78];

        unsafe {
            let client = jiter_aead_create(
                tx_key.as_ptr(),
                rx_key.as_ptr(),
                tx_iv.as_ptr(),
                rx_iv.as_ptr(),
            );
            let server = jiter_aead_create(
                rx_key.as_ptr(),
                tx_key.as_ptr(),
                rx_iv.as_ptr(),
                tx_iv.as_ptr(),
            );
            assert!(!client.is_null() && !server.is_null());

            let sid = 0x5566_7788u32;
            let aad = [1u8; 16];
            let plain = b"JITER_NATIVE_CHACHA20_STAGE65";
            let mut ct = [0u8; 128];
            let mut out = [0u8; 128];

            let ct_len = jiter_aead_encrypt(
                client,
                sid,
                42,
                aad.as_ptr(),
                aad.len(),
                plain.as_ptr(),
                plain.len(),
                ct.as_mut_ptr(),
                ct.len(),
            );
            assert_eq!(ct_len as usize, plain.len() + AEAD_TAG_BYTES);

            // Tampered AAD must fail WITHOUT advancing replay window
            let mut bad_aad = aad;
            bad_aad[3] ^= 0xFF;
            let bad_rc = jiter_aead_decrypt(
                server,
                sid,
                42,
                bad_aad.as_ptr(),
                bad_aad.len(),
                ct.as_ptr(),
                ct_len as usize,
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(bad_rc, -1);

            // Legitimate packet for seq=42 still succeeds
            let ok_rc = jiter_aead_decrypt(
                server,
                sid,
                42,
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                ct_len as usize,
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(ok_rc as usize, plain.len());
            assert_eq!(&out[..plain.len()], plain);

            // Exact replay must now be rejected
            let replay_rc = jiter_aead_decrypt(
                server,
                sid,
                42,
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                ct_len as usize,
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(replay_rc, -1);

            jiter_aead_destroy(client);
            jiter_aead_destroy(server);
        }
    }
}
