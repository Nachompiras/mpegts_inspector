//! Core inspection functionality using the new modular architecture

use std::time::Duration;
use tokio::net::UdpSocket;

use crate::constants::STREAM_TIMEOUT_SECONDS;
use crate::network::create_udp_socket;
use crate::processor::PacketProcessor;
use crate::report::Reporter;
use crate::types::{AnalysisCommand, AnalysisMode, InspectorReport, Options};

fn create_report_ticker_duration(period: Duration) -> tokio::time::Interval {
    let period = period.max(Duration::from_millis(1));
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker
}

fn create_report_ticker(refresh_secs: u64) -> tokio::time::Interval {
    create_report_ticker_duration(Duration::from_secs(refresh_secs.max(1)))
}

/// Main entry point for UDP socket-based inspection
pub async fn run(opts: Options) -> anyhow::Result<()> {
    let socket = create_udp_socket(&opts.addr.to_string())?;
    let sock = UdpSocket::from_std(socket.into())?;

    let mut processor = PacketProcessor::with_analysis_mode(opts.analysis_mode);
    // Max IPv4/IPv6 UDP payload size so multi-packet datagrams (>10 TS packets) are never truncated (R13-P2-10)
    let mut buf = vec![0u8; 65536];
    let mut ticker = create_report_ticker(opts.refresh_secs);

    loop {
        tokio::select! {
            biased;
            _ = ticker.tick() => {
                if processor.has_received_packets() {
                    processor.cleanup_old_streams(STREAM_TIMEOUT_SECONDS);
                    processor.tick_timeouts_at(opts.analysis_mode, std::time::Instant::now());
                    let json = Reporter::generate_json_report(
                        &processor,
                        processor.get_tr101_metrics(),
                        opts.analysis_mode,
                    );
                    println!("{json}");
                }
            }
            recv_res = sock.recv(&mut buf) => {
                let n = recv_res?;
                if n > 0 {
                    processor.process_buffer(&buf[..n], opts.analysis_mode);
                }
            }
        }
    }
}

/// Broadcast receiver-based inspection with structured data callback
pub async fn run_broadcast<F>(
    rx: &mut tokio::sync::broadcast::Receiver<Vec<u8>>,
    refresh_secs: u64,
    analysis: bool,
    callback: &mut F,
) -> anyhow::Result<()>
where
    F: FnMut(InspectorReport) + Send,
{
    let analysis_mode = if analysis {
        Some(AnalysisMode::Tr101Priority12)
    } else {
        Some(AnalysisMode::Mux)
    };
    let mut processor = PacketProcessor::with_analysis_mode(analysis_mode);
    let mut ticker = create_report_ticker(refresh_secs);

    loop {
        tokio::select! {
            biased;
            _ = ticker.tick() => {
                if processor.has_received_packets() {
                    processor.cleanup_old_streams(STREAM_TIMEOUT_SECONDS);
                    processor.tick_timeouts_at(analysis_mode, std::time::Instant::now());
                    let report = Reporter::create_report(
                        &processor,
                        processor.get_tr101_metrics(),
                        analysis_mode,
                    );
                    callback(report);
                }
            }
            buf_res = rx.recv() => {
                let buf = buf_res?;
                processor.process_buffer(&buf, analysis_mode);
            }
        }
    }
}

/// `mpsc::Receiver<Bytes>`-based inspection with structured data callback.
///
/// Mirrors [`run_broadcast`] but consumes from a bounded mpsc channel of `Bytes`.
/// Zero-copy: the payload is borrowed as `&[u8]` directly, no `Vec<u8>` allocation
/// or `to_vec()` per packet.
///
/// Emits periodic reports on an independent interval once packets have been received,
/// including during upstream silence or invalid-only traffic.
/// Returns `Ok(())` if the sender side is dropped (clean shutdown).
pub async fn run_mpsc_bytes<F>(
    rx: &mut tokio::sync::mpsc::Receiver<bytes::Bytes>,
    refresh_secs: u64,
    analysis: bool,
    callback: &mut F,
) -> anyhow::Result<()>
where
    F: FnMut(InspectorReport) + Send,
{
    run_mpsc_bytes_with_interval(
        rx,
        Duration::from_secs(refresh_secs.max(1)),
        analysis,
        callback,
    )
    .await
}

async fn run_mpsc_bytes_with_interval<F>(
    rx: &mut tokio::sync::mpsc::Receiver<bytes::Bytes>,
    refresh_interval: Duration,
    analysis: bool,
    callback: &mut F,
) -> anyhow::Result<()>
where
    F: FnMut(InspectorReport) + Send,
{
    let analysis_mode = if analysis {
        Some(AnalysisMode::Tr101Priority12)
    } else {
        Some(AnalysisMode::Mux)
    };
    let mut processor = PacketProcessor::with_analysis_mode(analysis_mode);
    let mut ticker = create_report_ticker_duration(refresh_interval);

    loop {
        tokio::select! {
            biased;
            _ = ticker.tick() => {
                if processor.has_received_packets() {
                    processor.cleanup_old_streams(STREAM_TIMEOUT_SECONDS);
                    processor.tick_timeouts_at(analysis_mode, std::time::Instant::now());
                    let report = Reporter::create_report(
                        &processor,
                        processor.get_tr101_metrics(),
                        analysis_mode,
                    );
                    callback(report);
                }
            }
            maybe_buf = rx.recv() => {
                match maybe_buf {
                    Some(buf) => {
                        // R20-P2-09: An empty `Bytes` marks an ordered upstream transport session
                        // boundary (e.g. SRT/RTMP publisher switch); clear stale SDT/PSI/ES state.
                        if buf.is_empty() {
                            processor.reset_for_session();
                        } else {
                            processor.process_buffer(&buf, analysis_mode);
                        }
                    }
                    None => break,
                }
            }
        }
    }

    Ok(())
}

/// Advanced broadcast inspection with runtime analysis control
pub async fn run_broadcast_with_control(
    rx: &mut tokio::sync::broadcast::Receiver<Vec<u8>>,
    control_rx: &mut tokio::sync::broadcast::Receiver<AnalysisCommand>,
    refresh_secs: u64,
    initial_mode: Option<AnalysisMode>,
) -> anyhow::Result<()> {
    // R20-P2-12: Initialize processor with the exact initial priority mode so subsequent
    // priority upgrades (e.g. Priority1 -> Priority12) rebase newly enabled PCR/PTS baselines.
    let mut processor = PacketProcessor::with_analysis_mode(initial_mode);
    let mut current_mode = initial_mode;
    let mut ticker = create_report_ticker(refresh_secs);

    loop {
        tokio::select! {
            biased;
            _ = ticker.tick() => {
                if current_mode.is_some() && processor.has_received_packets() {
                    processor.cleanup_old_streams(STREAM_TIMEOUT_SECONDS);
                    processor.tick_timeouts_at(current_mode, std::time::Instant::now());
                    let json = Reporter::generate_json_report(
                        &processor,
                        processor.get_tr101_metrics(),
                        current_mode,
                    );
                    println!("{json}");
                }
            }
            // Handle analysis control commands
            cmd_result = control_rx.recv() => {
                match cmd_result? {
                    AnalysisCommand::Start(mode) => {
                        current_mode = Some(mode);
                        processor.set_analysis_mode(Some(mode));
                        eprintln!("Analysis mode changed to: {:?}", mode);
                    },
                    AnalysisCommand::Stop => {
                        current_mode = None;
                        processor.set_analysis_mode(None);
                        eprintln!("Analysis stopped");
                    },
                    AnalysisCommand::GetStatus => {
                        let status = crate::types::AnalysisStatus {
                            current_mode,
                            is_running: current_mode.is_some(),
                        };
                        eprintln!("Analysis status: {:?}", status);
                    }
                }
            }
            // Handle TS packet data
            buf_result = rx.recv() => {
                let buf = buf_result?;
                match current_mode {
                    Some(AnalysisMode::None) | None => {
                        // Analysis stopped or disabled; consume packets without processing
                    }
                    Some(mode) => {
                        processor.process_buffer(&buf, Some(mode));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn test_run_mpsc_bytes_emits_on_garbage_and_during_silence() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(16);
        let reports: Arc<Mutex<Vec<InspectorReport>>> = Arc::new(Mutex::new(Vec::new()));
        let reports_cb = Arc::clone(&reports);

        let handle = tokio::spawn(async move {
            let mut cb = move |rep: InspectorReport| {
                reports_cb.lock().unwrap().push(rep);
            };
            run_mpsc_bytes_with_interval(&mut rx, Duration::from_millis(60), true, &mut cb).await
        });

        // 1. Before any packets arrive, advancing past tick must NOT emit empty reports
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(reports.lock().unwrap().is_empty());

        // 2. Send non-TS garbage -> next tick emits report with invalid_packets & sync_byte_errors
        tx.send(Bytes::from(vec![0xAAu8; 188 * 2])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let count_after_garbage = {
            let guard = reports.lock().unwrap();
            assert!(!guard.is_empty(), "Garbage traffic must emit a report on tick");
            let r = &guard[0];
            assert_eq!(r.packets_analyzed, 0);
            assert_eq!(r.invalid_packets, 2);
            assert_eq!(r.tr101_metrics.sync_byte_errors, 2);
            assert!(r.last_valid_ts_timestamp.is_none());
            assert!(!r.psi_complete);
            guard.len()
        };

        // 3. Send a valid TS packet, then go completely silent across multiple refresh ticks
        let mut valid_pkt = vec![0xFFu8; 188];
        valid_pkt[0] = 0x47;
        valid_pkt[1] = 0x1F;
        valid_pkt[2] = 0xFF;
        valid_pkt[3] = 0x10;
        tx.send(Bytes::from(valid_pkt)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(220)).await;

        {
            let guard = reports.lock().unwrap();
            let valid_reports: Vec<&InspectorReport> = guard[count_after_garbage..]
                .iter()
                .filter(|r| r.packets_analyzed == 1)
                .collect();
            assert!(
                valid_reports.len() >= 2,
                "Expected silence ticks to keep emitting reports, got {} valid reports",
                valid_reports.len()
            );
            assert!(valid_reports[0].last_valid_ts_timestamp.is_some());
            assert_eq!(
                valid_reports[0].last_valid_ts_timestamp,
                valid_reports.last().unwrap().last_valid_ts_timestamp,
                "last_valid_ts_timestamp must stay frozen during upstream silence"
            );
        }

        drop(tx);
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_run_mpsc_bytes_handles_short_pes_headers_without_panic() {
        use crc::{CRC_32_MPEG_2, Crc};
        const CRC_MPEG: Crc<u32> = Crc::<u32>::new(&CRC_32_MPEG_2);

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(16);
        let reports: Arc<Mutex<Vec<InspectorReport>>> = Arc::new(Mutex::new(Vec::new()));
        let reports_cb = Arc::clone(&reports);

        let handle = tokio::spawn(async move {
            let mut cb = move |rep: InspectorReport| {
                reports_cb.lock().unwrap().push(rep);
            };
            run_mpsc_bytes_with_interval(&mut rx, Duration::from_millis(50), true, &mut cb).await
        });

        // Send valid PAT (Program 1 -> PMT 0x1000) + PMT (video PID 0x0100)
        let mut pat_pkt = [0xFFu8; 188];
        pat_pkt[0] = 0x47;
        pat_pkt[1] = 0x40;
        pat_pkt[2] = 0x00;
        pat_pkt[3] = 0x10;
        pat_pkt[4] = 0x00;
        let pat_sec = [0x00, 0xB0, 0x0D, 0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xF0, 0x00];
        pat_pkt[5..17].copy_from_slice(&pat_sec);
        pat_pkt[17..21].copy_from_slice(&CRC_MPEG.checksum(&pat_sec).to_be_bytes());

        let mut pmt_pkt = [0xFFu8; 188];
        pmt_pkt[0] = 0x47;
        pmt_pkt[1] = 0x50;
        pmt_pkt[2] = 0x00;
        pmt_pkt[3] = 0x10;
        pmt_pkt[4] = 0x00;
        let pmt_sec = [
            0x02, 0xB0, 0x12, 0x00, 0x01, 0xC1, 0x00, 0x00,
            0xE1, 0x00, 0xF0, 0x00, 0x1B, 0xE1, 0x00, 0xF0, 0x00,
        ];
        pmt_pkt[5..22].copy_from_slice(&pmt_sec);
        pmt_pkt[22..26].copy_from_slice(&CRC_MPEG.checksum(&pmt_sec).to_be_bytes());

        // R13-P1-01 reproducer: PUSI=1 video packets with 6-, 7-, and 8-byte PES payloads
        let mut batch = Vec::with_capacity(5 * 188);
        batch.extend_from_slice(&pat_pkt);
        batch.extend_from_slice(&pmt_pkt);
        for (idx, payload_len) in [6usize, 7, 8].into_iter().enumerate() {
            let mut short_pes = [0xFFu8; 188];
            short_pes[0] = 0x47;
            short_pes[1] = 0x41; // PUSI=1, PID 0x0100
            short_pes[2] = 0x00;
            short_pes[3] = 0x30 | (idx as u8); // AFC=3
            let ad_len = 188 - 5 - payload_len;
            short_pes[4] = ad_len as u8;
            short_pes[5] = 0x00;
            let p_off = 5 + ad_len;
            short_pes[p_off..p_off + 6].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00]);
            batch.extend_from_slice(&short_pes);
        }

        tx.send(Bytes::from(batch)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        drop(tx);
        handle.await.unwrap().unwrap();

        let guard = reports.lock().unwrap();
        assert!(
            !guard.is_empty(),
            "Short PES headers must not panic or terminate the mpsc analysis task"
        );
        assert_eq!(guard[0].packets_analyzed, 5);
        assert!(guard[0].psi_complete);
    }

    #[tokio::test]
    async fn test_run_mpsc_bytes_empty_boundary_clears_stale_sdt_service_name() {
        use crc::{CRC_32_MPEG_2, Crc};
        const CRC_MPEG: Crc<u32> = Crc::<u32>::new(&CRC_32_MPEG_2);

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(16);
        let reports: Arc<Mutex<Vec<InspectorReport>>> = Arc::new(Mutex::new(Vec::new()));
        let reports_cb = Arc::clone(&reports);

        let handle = tokio::spawn(async move {
            let mut cb = move |rep: InspectorReport| {
                reports_cb.lock().unwrap().push(rep);
            };
            run_mpsc_bytes_with_interval(&mut rx, Duration::from_millis(50), false, &mut cb).await
        });

        let mut pat_pkt = [0xFFu8; 188];
        pat_pkt[0..5].copy_from_slice(&[0x47, 0x40, 0x00, 0x10, 0x00]);
        let pat_sec = [0x00, 0xB0, 0x0D, 0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xF0, 0x00];
        pat_pkt[5..17].copy_from_slice(&pat_sec);
        pat_pkt[17..21].copy_from_slice(&CRC_MPEG.checksum(&pat_sec).to_be_bytes());

        let mut pmt_pkt = [0xFFu8; 188];
        pmt_pkt[0..5].copy_from_slice(&[0x47, 0x50, 0x00, 0x10, 0x00]);
        let pmt_sec = [
            0x02, 0xB0, 0x12, 0x00, 0x01, 0xC1, 0x00, 0x00,
            0xE1, 0x00, 0xF0, 0x00, 0x1B, 0xE1, 0x00, 0xF0, 0x00,
        ];
        pmt_pkt[5..22].copy_from_slice(&pmt_sec);
        pmt_pkt[22..26].copy_from_slice(&CRC_MPEG.checksum(&pmt_sec).to_be_bytes());

        let mut sdt_sec = vec![
            0x42, 0xF0, 0x00, 0x00, 0x01, 0xC1, 0x00, 0x00,
            0x00, 0x01, 0xFF, 0x00, 0x01, 0xFC, 0x80, 0x0A,
            0x48, 0x08, 0x01, 0x00, 0x05, b'A', b'l', b'p', b'h', b'a',
        ];
        let sl = (sdt_sec.len() - 3 + 4) as u16;
        sdt_sec[1] = 0xF0 | ((sl >> 8) as u8 & 0x0F);
        sdt_sec[2] = (sl & 0xFF) as u8;
        sdt_sec.extend_from_slice(&CRC_MPEG.checksum(&sdt_sec).to_be_bytes());
        let mut sdt_pkt = [0xFFu8; 188];
        sdt_pkt[0..5].copy_from_slice(&[0x47, 0x40, 0x11, 0x10, 0x00]);
        sdt_pkt[5..5 + sdt_sec.len()].copy_from_slice(&sdt_sec);

        // Publisher A: PAT + PMT + SDT ("Alpha")
        tx.send(Bytes::from([&pat_pkt[..], &pmt_pkt[..], &sdt_pkt[..]].concat())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(90)).await;
        {
            let guard = reports.lock().unwrap();
            let first = guard.last().expect("expected Publisher A report");
            let p1 = first.programs.iter().find(|p| p.program_number == 1).expect("program 1");
            assert_eq!(p1.service_name.as_deref(), Some("Alpha"));
        }
        // Session boundary sentinel + Publisher B: same TSID/Program 1 without SDT
        tx.send(Bytes::new()).await.unwrap();
        tx.send(Bytes::from([&pat_pkt[..], &pmt_pkt[..]].concat())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        drop(tx);
        handle.await.unwrap().unwrap();

        let guard = reports.lock().unwrap();
        let last = guard.last().expect("expected final report after Publisher B");
        let prog1 = last.programs.iter().find(|p| p.program_number == 1).expect("program 1");
        assert_eq!(
            prog1.service_name,
            None,
            "Empty boundary sentinel must clear obsolete SDT service name (R20-P2-09)"
        );
    }
}