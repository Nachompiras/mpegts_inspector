//! Statistics management for elementary streams

use std::collections::HashMap;
use std::time::{Duration, Instant};
use crate::types::{EsStats, CodecInfo};

/// Manages elementary stream statistics and cleanup
pub struct StatsManager {
    pub es_stats: HashMap<u16, EsStats>,
}

impl StatsManager {
    pub fn new() -> Self {
        Self {
            es_stats: HashMap::new(),
        }
    }

    /// Add a new elementary stream to track
    pub fn add_stream(&mut self, pid: u16, stream_type: u8) {
        let now = Instant::now();
        self.es_stats.insert(
            pid,
            EsStats {
                stream_type,
                codec: None,
                bytes: 0,
                start: now,
                last_seen: now,
                last_pts: None,
                pts_samples: Vec::new(),
                video_es_buf: Vec::new(),
                video_pes_sps_parsed: false,
                pes_hdr_buf: Vec::new(),
                pes_hdr_complete: false,
                last_payload_cc: None,
                last_payload_hash: None,
                dup_used: false,
                latm_skip_bytes: 0,
            },
        );
    }

    /// Update byte count for a PID
    pub fn update_bytes(&mut self, pid: u16, bytes: usize) {
        if let Some(stats) = self.es_stats.get_mut(&pid) {
            stats.bytes += bytes;
            stats.last_seen = Instant::now();
        }
    }

    /// Set codec information for a stream
    pub fn set_codec(&mut self, pid: u16, codec: CodecInfo) {
        if let Some(stats) = self.es_stats.get_mut(&pid) {
            stats.codec = Some(codec);
        }
    }

    /// Clear cached codec classification (e.g., when PMT descriptors change on a `0x06` PID, R19-P2-10).
    /// Preserves transport CC & duplicate-detection history so an intervening PMT descriptor update
    /// never disrupts an active split PES assembly across a legal TS duplicate (R24-P2-02).
    pub fn clear_codec(&mut self, pid: u16) {
        if let Some(stats) = self.es_stats.get_mut(&pid) {
            stats.codec = None;
            stats.video_es_buf.clear();
            stats.video_pes_sps_parsed = false;
            stats.latm_skip_bytes = 0;
        }
    }

    /// Update PTS for a stream (used for FPS calculation)
    pub fn update_pts(&mut self, pid: u16, pts: u64) {
        if let Some(stats) = self.es_stats.get_mut(&pid) {
            stats.last_pts = Some(pts);
        }
    }

    /// Get mutable reference to stream stats
    pub fn get_mut(&mut self, pid: u16) -> Option<&mut EsStats> {
        self.es_stats.get_mut(&pid)
    }

    /// Get immutable reference to stream stats
    pub fn get(&self, pid: u16) -> Option<&EsStats> {
        self.es_stats.get(&pid)
    }

    /// Check if a PID is being tracked
    pub fn contains_pid(&self, pid: u16) -> bool {
        self.es_stats.contains_key(&pid)
    }

    /// Remove old/inactive streams (no packet activity within timeout)
    pub fn cleanup_old_streams(&mut self, timeout: Duration) {
        self.es_stats.retain(|_, stats| stats.last_seen.elapsed() < timeout);
    }

    /// Retain only active PIDs whose declared stream_type still matches the current PMTs
    pub fn retain_matching(&mut self, active: &HashMap<u16, u8>) {
        self.es_stats
            .retain(|pid, stats| active.get(pid) == Some(&stats.stream_type));
    }

    /// Calculate bitrate for a stream in kbps
    pub fn calculate_bitrate(&self, pid: u16) -> Option<f64> {
        let stats = self.es_stats.get(&pid)?;
        let seconds = stats.start.elapsed().as_secs_f64().max(0.1);
        Some((stats.bytes as f64 * 8.0 / 1000.0) / seconds)
    }

    /// Get all tracked PIDs
    pub fn get_all_pids(&self) -> Vec<u16> {
        self.es_stats.keys().copied().collect()
    }

    /// Get iterator over all stats
    pub fn iter(&self) -> impl Iterator<Item = (&u16, &EsStats)> {
        self.es_stats.iter()
    }
}

impl Default for StatsManager {
    fn default() -> Self {
        Self::new()
    }
}