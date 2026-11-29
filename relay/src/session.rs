//! Ephemeral RAM-only JITER Relay Session Table.
//!
//! Zero-retention privacy design:
//!   - Sessions exist strictly in memory keyed by random ephemeral `session_id`
//!   - Idle sessions are automatically purged after `session_timeout_ms`
//!   - `FLAG_GOODBYE` triggers immediate removal of all session buffers and telemetry

use std::collections::HashMap;
use std::net::SocketAddr;

use jiter_math::controller::FecMode;
use jiter_math::fec::{FecFrame, InterleavedXorFecDecoder, InterleavedXorFecEncoder};
use jiter_math::scoring::TrafficProfile;

use crate::crypto::SessionCipher;
use crate::protocol::{pacer_q8_to_ratio, pacer_ratio_to_q8, TrafficTier};
use crate::scheduler::DownstreamScheduler;
use crate::tun::is_ipv4_tcp_or_dns;

pub fn fec_mode_from_u8(raw: u8) -> FecMode {
    match raw {
        1 => FecMode::XorK4Interleaved,
        2 => FecMode::XorK2Interleaved,
        3 => FecMode::Duplicate,
        _ => FecMode::Off,
    }
}

pub fn fec_mode_to_u8(mode: FecMode) -> u8 {
    match mode {
        FecMode::Off => 0,
        FecMode::XorK4Interleaved => 1,
        FecMode::XorK2Interleaved => 2,
        FecMode::Duplicate => 3,
    }
}

pub struct RelaySession {
    pub session_id: u32,
    pub peer_addr: SocketAddr,
    pub last_seen_ms: i64,
    pub profile: TrafficProfile,
    pub fec_mode: FecMode,
    pub link_hint_mbps: f64,
    last_pacer_q8: u8,
    pub tx_sequence: u32,
    pub highest_rx_seq: Option<u32>,
    pub rx_received_count: u64,
    pub rx_expected_count: u64,
    pub uplink_fec_decoder: InterleavedXorFecDecoder,
    pub downlink_fec_encoder: Option<InterleavedXorFecEncoder>,
    pub downstream: DownstreamScheduler,
    pub cipher: Option<SessionCipher>,
    pub assigned_ipv4: Option<[u8; 4]>,
}

impl RelaySession {
    pub fn new(session_id: u32, peer_addr: SocketAddr, now_ms: i64, max_link_mbps: f64) -> Self {
        let mut downstream = DownstreamScheduler::new(256, 512, 256);
        downstream.configure_pacer(1.0, max_link_mbps);
        Self {
            session_id,
            peer_addr,
            last_seen_ms: now_ms,
            profile: TrafficProfile::SafeBalanced,
            fec_mode: FecMode::Off,
            link_hint_mbps: max_link_mbps,
            last_pacer_q8: 255,
            tx_sequence: 1,
            highest_rx_seq: None,
            rx_received_count: 0,
            rx_expected_count: 0,
            uplink_fec_decoder: InterleavedXorFecDecoder::new(128),
            downlink_fec_encoder: None,
            downstream,
            cipher: None,
            assigned_ipv4: None,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    pub fn next_tx_seq(&mut self) -> u32 {
        let seq = self.tx_sequence;
        self.tx_sequence = self.tx_sequence.wrapping_add(1);
        seq
    }

    pub fn touch(&mut self, peer_addr: SocketAddr, now_ms: i64) {
        self.peer_addr = peer_addr;
        self.last_seen_ms = now_ms;
    }

    /// Observe incoming packet sequence for lightweight uplink loss estimation.
    pub fn observe_rx_sequence(&mut self, seq: u32) {
        self.rx_received_count = self.rx_received_count.saturating_add(1);
        match self.highest_rx_seq {
            None => {
                self.highest_rx_seq = Some(seq);
                self.rx_expected_count = 1;
            }
            Some(high) => {
                let delta = seq.wrapping_sub(high);
                // Ignore huge wraparound jumps or duplicates; only advance forward gaps up to 4096
                if delta > 0 && delta <= 4096 {
                    self.highest_rx_seq = Some(seq);
                    self.rx_expected_count = self.rx_expected_count.saturating_add(delta as u64);
                }
            }
        }
    }

    /// Estimated uplink packet loss in basis points (100 = 1.00%).
    pub fn rx_loss_bps(&self) -> u32 {
        if self.rx_expected_count == 0 || self.rx_received_count >= self.rx_expected_count {
            return 0;
        }
        let lost = self.rx_expected_count - self.rx_received_count;
        let bps = ((lost as f64) / (self.rx_expected_count as f64) * 10_000.0).round();
        bps.clamp(0.0, 10_000.0) as u32
    }

    pub fn update_policy(
        &mut self,
        profile: TrafficProfile,
        fec_mode: FecMode,
        pacer_q8: u8,
        link_mbps_opt: Option<f64>,
    ) {
        self.profile = profile;
        let mut link_changed = false;
        if let Some(mbps) = link_mbps_opt {
            if mbps.is_finite() && mbps > 0.2 && (mbps - self.link_hint_mbps).abs() > 0.05 {
                self.link_hint_mbps = mbps;
                link_changed = true;
            }
        }
        if link_changed || pacer_q8 != self.last_pacer_q8 {
            self.last_pacer_q8 = pacer_q8;
            let ratio = pacer_q8_to_ratio(pacer_q8).clamp(0.15, 1.0);
            self.downstream.configure_pacer(ratio, self.link_hint_mbps);
        }

        if fec_mode != self.fec_mode {
            self.fec_mode = fec_mode;
            self.downlink_fec_encoder = match fec_mode {
                FecMode::Off => None,
                FecMode::XorK4Interleaved => Some(InterleavedXorFecEncoder::new(4, 2)),
                FecMode::XorK2Interleaved => Some(InterleavedXorFecEncoder::new(2, 1)),
                FecMode::Duplicate => Some(InterleavedXorFecEncoder::new(1, 1)),
            };
        }
    }

    pub fn pacer_q8(&self) -> u8 {
        pacer_ratio_to_q8(self.downstream.bg_pacer_ratio())
    }

    pub fn decode_uplink_fec(&mut self, wire_fec_bytes: &[u8]) -> Vec<Vec<u8>> {
        let Some(frame) = FecFrame::from_wire_bytes(wire_fec_bytes) else {
            return Vec::new();
        };
        self.uplink_fec_decoder
            .receive(&frame)
            .into_iter()
            .map(|p| p.payload)
            .collect()
    }

    pub fn encode_downlink_fec(&mut self, tier: TrafficTier, payload: &[u8]) -> Option<Vec<FecFrame>> {
        if tier != TrafficTier::Game || is_ipv4_tcp_or_dns(payload) {
            return None;
        }
        let enc = self.downlink_fec_encoder.as_mut()?;
        Some(enc.encode_packet(payload))
    }

    pub fn fec_recovered_total(&self) -> u32 {
        self.uplink_fec_decoder
            .recovered_count()
            .min(u32::MAX as u64) as u32
    }
}

pub struct SessionTable {
    sessions: HashMap<u32, RelaySession>,
    max_sessions: usize,
    session_timeout_ms: i64,
    default_link_mbps: f64,
}

impl SessionTable {
    pub fn new(max_sessions: usize, session_timeout_ms: i64, default_link_mbps: f64) -> Self {
        Self {
            sessions: HashMap::new(),
            max_sessions: max_sessions.max(1),
            session_timeout_ms: session_timeout_ms.max(1_000),
            default_link_mbps,
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn get_or_create(
        &mut self,
        session_id: u32,
        peer_addr: SocketAddr,
        now_ms: i64,
    ) -> Option<&mut RelaySession> {
        if !self.sessions.contains_key(&session_id) {
            if self.sessions.len() >= self.max_sessions {
                self.evict_expired(now_ms);
            }
            if self.sessions.len() >= self.max_sessions {
                return None;
            }
            self.sessions.insert(
                session_id,
                RelaySession::new(session_id, peer_addr, now_ms, self.default_link_mbps),
            );
        }
        let sess = self.sessions.get_mut(&session_id)?;
        sess.touch(peer_addr, now_ms);
        Some(sess)
    }

    pub fn get_mut(&mut self, session_id: u32) -> Option<&mut RelaySession> {
        self.sessions.get_mut(&session_id)
    }

    pub fn remove(&mut self, session_id: u32) -> bool {
        self.sessions.remove(&session_id).is_some()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut RelaySession> {
        self.sessions.values_mut()
    }

    pub fn has_any_pending_downstream(&self) -> bool {
        self.sessions.values().any(|s| s.downstream.has_pending())
    }

    pub fn evict_expired(&mut self, now_ms: i64) -> Vec<u32> {
        let timeout = self.session_timeout_ms;
        let expired: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, sess)| now_ms.saturating_sub(sess.last_seen_ms) > timeout)
            .map(|(&sid, _)| sid)
            .collect();
        for sid in &expired {
            self.sessions.remove(sid);
        }
        expired
    }
}
