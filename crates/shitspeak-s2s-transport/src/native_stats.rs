//! Native transport loss samplers.
//!
//! These samplers convert cumulative transport sent/declared-lost counters into
//! per-window loss samples for [`super::metrics::PeerMetrics`]. They
//! intentionally report only deltas; the first observation seeds the baseline
//! and does not affect routing.

use std::time::Duration;

use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NativeLossSample {
    sent_units: u64,
    lost_units: u64,
}

impl NativeLossSample {
    pub(crate) fn new(sent_units: u64, lost_units: u64) -> Self {
        Self {
            sent_units,
            lost_units,
        }
    }

    pub(crate) fn sent_units(&self) -> u64 {
        self.sent_units
    }

    pub(crate) fn lost_units(&self) -> u64 {
        self.lost_units
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KcpRuntimeSample {
    closed: bool,
    pending_sender: bool,
    waiting_conv: bool,
    wait_snd: u64,
    snd_wnd: u64,
    rmt_wnd: u64,
    input_queue_drops: u64,
    no_progress_closes: u64,
    last_input_age_ms: Option<u64>,
    outstanding_no_progress_age_ms: Option<u64>,
}

impl KcpRuntimeSample {
    pub(crate) fn from_snapshot(snapshot: tokio_kcp::KcpRuntimeSnapshot) -> Self {
        Self {
            closed: snapshot.closed(),
            pending_sender: snapshot.pending_sender(),
            waiting_conv: snapshot.waiting_conv(),
            wait_snd: snapshot.wait_snd(),
            snd_wnd: snapshot.snd_wnd(),
            rmt_wnd: snapshot.rmt_wnd(),
            input_queue_drops: snapshot.input_queue_drops(),
            no_progress_closes: snapshot.no_progress_closes(),
            last_input_age_ms: snapshot.last_input_age_ms(),
            outstanding_no_progress_age_ms: snapshot.outstanding_no_progress_age_ms(),
        }
    }

    pub(crate) fn closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn pending_sender(&self) -> bool {
        self.pending_sender
    }

    pub(crate) fn waiting_conv(&self) -> bool {
        self.waiting_conv
    }

    pub(crate) fn wait_snd(&self) -> u64 {
        self.wait_snd
    }

    pub(crate) fn snd_wnd(&self) -> u64 {
        self.snd_wnd
    }

    pub(crate) fn rmt_wnd(&self) -> u64 {
        self.rmt_wnd
    }

    pub(crate) fn input_queue_drops(&self) -> u64 {
        self.input_queue_drops
    }

    pub(crate) fn no_progress_closes(&self) -> u64 {
        self.no_progress_closes
    }

    pub(crate) fn last_input_age_ms(&self) -> Option<u64> {
        self.last_input_age_ms
    }

    pub(crate) fn outstanding_no_progress_age_ms(&self) -> Option<u64> {
        self.outstanding_no_progress_age_ms
    }

    #[cfg(test)]
    pub(crate) fn with_no_progress_closes(no_progress_closes: u64) -> Self {
        Self {
            no_progress_closes,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RawNativeCounters {
    sent_units: u64,
    lost_units: u64,
}

impl RawNativeCounters {
    pub(crate) fn new(sent_units: u64, lost_units: u64) -> Self {
        Self {
            sent_units,
            lost_units,
        }
    }

    pub(crate) fn sent_units(&self) -> u64 {
        self.sent_units
    }

    pub(crate) fn lost_units(&self) -> u64 {
        self.lost_units
    }
}

/// Cumulative bytes the transport reports as delivered to the peer, and, when
/// the transport can tell, whether its sender still held unsent data (the link,
/// not the application, was the limit). `None` backlog means "ask the caller".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeliveryCounters {
    delivered_bytes: u64,
    backlogged: Option<bool>,
}

impl DeliveryCounters {
    pub(crate) fn new(delivered_bytes: u64, backlogged: Option<bool>) -> Self {
        Self {
            delivered_bytes,
            backlogged,
        }
    }

    pub(crate) fn delivered_bytes(&self) -> u64 {
        self.delivered_bytes
    }

    pub(crate) fn backlogged(&self) -> Option<bool> {
        self.backlogged
    }
}

pub(crate) trait NativeLossSampler: Send + 'static {
    fn sample(&mut self) -> Option<NativeLossSample>;

    /// Whether `sample_delivery` can ever return counters. The stream pump arms
    /// its delivery-rate timer only for samplers that say so: KCP, UDP and
    /// non-Linux TCP keep this default (false) and never produce an estimate,
    /// so they must not pay a wake-up per sample interval.
    fn supports_delivery(&self) -> bool {
        false
    }

    /// Cumulative delivered-byte counters for the passive delivery-rate
    /// estimator. Only samplers whose `supports_delivery` is true are asked.
    fn sample_delivery(&mut self) -> Option<DeliveryCounters> {
        None
    }

    fn sample_rtt(&mut self) -> Option<Duration> {
        None
    }

    fn kcp_runtime_sample(&mut self) -> Option<KcpRuntimeSample> {
        None
    }
}

pub(crate) type BoxedNativeLossSampler = Box<dyn NativeLossSampler>;

pub(crate) fn delta_from_counters(
    previous: &mut Option<RawNativeCounters>,
    current: RawNativeCounters,
) -> Option<NativeLossSample> {
    let prior = previous.replace(current)?;
    let sent_delta = current.sent_units().saturating_sub(prior.sent_units());
    if sent_delta == 0 {
        return None;
    }
    let lost_delta = current.lost_units().saturating_sub(prior.lost_units());
    Some(NativeLossSample::new(sent_delta, lost_delta))
}

pub(crate) fn quic_sampler(conn: quinn::Connection) -> BoxedNativeLossSampler {
    Box::new(QuicNativeLossSampler::new(conn))
}

pub(crate) fn tcp_sampler(stream: &TcpStream) -> Option<BoxedNativeLossSampler> {
    tcp_platform::TcpNativeLossSampler::from_stream(stream)
        .map(|sampler| Box::new(sampler) as BoxedNativeLossSampler)
}

pub(crate) fn kcp_sampler(stream: &tokio_kcp::KcpStream) -> Option<BoxedNativeLossSampler> {
    Some(Box::new(KcpNativeLossSampler::new(stream.stats_handle())))
}

pub(crate) fn quic_path_counters(path: &quinn::PathStats) -> RawNativeCounters {
    RawNativeCounters::new(path.sent_packets, path.lost_packets)
}

/// QUIC delivered bytes: UDP payload bytes sent minus bytes declared lost
/// (includes QUIC framing). A loss burst can make the difference shrink; it
/// saturates at zero. The backlog is not known here.
pub(crate) fn quic_delivery_counters(stats: &quinn::ConnectionStats) -> DeliveryCounters {
    DeliveryCounters::new(
        stats.udp_tx.bytes.saturating_sub(stats.path.lost_bytes),
        None,
    )
}

#[derive(Debug)]
struct QuicNativeLossSampler {
    conn: quinn::Connection,
    previous: Option<RawNativeCounters>,
}

impl QuicNativeLossSampler {
    fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            previous: None,
        }
    }
}

impl NativeLossSampler for QuicNativeLossSampler {
    fn sample(&mut self) -> Option<NativeLossSample> {
        let stats = self.conn.stats();
        delta_from_counters(&mut self.previous, quic_path_counters(&stats.path))
    }

    fn supports_delivery(&self) -> bool {
        true
    }

    fn sample_delivery(&mut self) -> Option<DeliveryCounters> {
        Some(quic_delivery_counters(&self.conn.stats()))
    }
}

#[derive(Debug)]
struct KcpNativeLossSampler {
    handle: tokio_kcp::KcpStatsHandle,
    previous: Option<RawNativeCounters>,
    previous_rtt_sample_count: u64,
}

impl KcpNativeLossSampler {
    fn new(handle: tokio_kcp::KcpStatsHandle) -> Self {
        Self {
            handle,
            previous: None,
            previous_rtt_sample_count: 0,
        }
    }
}

impl NativeLossSampler for KcpNativeLossSampler {
    fn sample(&mut self) -> Option<NativeLossSample> {
        let current =
            RawNativeCounters::new(self.handle.sent_segments(), self.handle.lost_segments());
        delta_from_counters(&mut self.previous, current)
    }

    fn sample_rtt(&mut self) -> Option<Duration> {
        let sample_count = self.handle.rtt_sample_count();
        if sample_count == 0 || sample_count == self.previous_rtt_sample_count {
            return None;
        }
        self.previous_rtt_sample_count = sample_count;
        self.handle
            .srtt_ms()
            .map(|srtt_ms| Duration::from_millis(u64::from(srtt_ms)))
    }

    fn kcp_runtime_sample(&mut self) -> Option<KcpRuntimeSample> {
        Some(KcpRuntimeSample::from_snapshot(
            self.handle.runtime_snapshot(),
        ))
    }
}

#[cfg(target_os = "linux")]
mod tcp_platform {
    use std::mem;
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::net::TcpStream;

    use super::{
        DeliveryCounters, NativeLossSample, NativeLossSampler, RawNativeCounters,
        delta_from_counters,
    };

    #[derive(Debug)]
    pub(super) struct TcpNativeLossSampler {
        fd: RawFd,
        previous: Option<RawNativeCounters>,
    }

    impl TcpNativeLossSampler {
        pub(super) fn from_stream(stream: &TcpStream) -> Option<Self> {
            Some(Self {
                fd: stream.as_raw_fd(),
                previous: None,
            })
        }
    }

    impl NativeLossSampler for TcpNativeLossSampler {
        fn sample(&mut self) -> Option<NativeLossSample> {
            let current = linux_tcp_counters(self.fd)?;
            delta_from_counters(&mut self.previous, current)
        }

        fn supports_delivery(&self) -> bool {
            true
        }

        fn sample_delivery(&mut self) -> Option<DeliveryCounters> {
            tcp_delivery_counters(&linux_tcp_info(self.fd)?)
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct LinuxTcpInfo {
        tcpi_state: u8,
        tcpi_ca_state: u8,
        tcpi_retransmits: u8,
        tcpi_probes: u8,
        tcpi_backoff: u8,
        tcpi_options: u8,
        tcpi_snd_rcv_wscale: u8,
        tcpi_delivery_fastopen_bitfields: u8,
        tcpi_rto: u32,
        tcpi_ato: u32,
        tcpi_snd_mss: u32,
        tcpi_rcv_mss: u32,
        tcpi_unacked: u32,
        tcpi_sacked: u32,
        tcpi_lost: u32,
        tcpi_retrans: u32,
        tcpi_fackets: u32,
        tcpi_last_data_sent: u32,
        tcpi_last_ack_sent: u32,
        tcpi_last_data_recv: u32,
        tcpi_last_ack_recv: u32,
        tcpi_pmtu: u32,
        tcpi_rcv_ssthresh: u32,
        tcpi_rtt: u32,
        tcpi_rttvar: u32,
        tcpi_snd_ssthresh: u32,
        tcpi_snd_cwnd: u32,
        tcpi_advmss: u32,
        tcpi_reordering: u32,
        tcpi_rcv_rtt: u32,
        tcpi_rcv_space: u32,
        tcpi_total_retrans: u32,
        tcpi_pacing_rate: u64,
        tcpi_max_pacing_rate: u64,
        tcpi_bytes_acked: u64,
        tcpi_bytes_received: u64,
        tcpi_segs_out: u32,
        tcpi_segs_in: u32,
        tcpi_notsent_bytes: u32,
        tcpi_min_rtt: u32,
        tcpi_data_segs_in: u32,
        tcpi_data_segs_out: u32,
        tcpi_delivery_rate: u64,
        tcpi_busy_time: u64,
        tcpi_rwnd_limited: u64,
        tcpi_sndbuf_limited: u64,
        tcpi_delivered: u32,
        tcpi_delivered_ce: u32,
        tcpi_bytes_sent: u64,
        tcpi_bytes_retrans: u64,
        tcpi_dsack_dups: u32,
        tcpi_reord_seen: u32,
        tcpi_rcv_ooopack: u32,
        tcpi_snd_wnd: u32,
    }

    fn linux_tcp_info(fd: RawFd) -> Option<LinuxTcpInfo> {
        let mut info = LinuxTcpInfo::default();
        let mut len = mem::size_of::<LinuxTcpInfo>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                &mut info as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(info)
    }

    /// Bytes acked by the peer plus whether the kernel still holds unsent data
    /// (cwnd, pacing or the peer's window limit the rate, not the application).
    /// `None` until something has been acked.
    fn tcp_delivery_counters(info: &LinuxTcpInfo) -> Option<DeliveryCounters> {
        if info.tcpi_bytes_acked == 0 {
            return None;
        }
        Some(DeliveryCounters::new(
            info.tcpi_bytes_acked,
            Some(info.tcpi_notsent_bytes > 0),
        ))
    }

    fn linux_tcp_counters(fd: RawFd) -> Option<RawNativeCounters> {
        let info = linux_tcp_info(fd)?;
        if info.tcpi_segs_out > 0 {
            return Some(RawNativeCounters::new(
                u64::from(info.tcpi_segs_out),
                u64::from(info.tcpi_total_retrans),
            ));
        }
        if info.tcpi_bytes_sent == 0 {
            return None;
        }
        Some(RawNativeCounters::new(
            info.tcpi_bytes_sent,
            info.tcpi_bytes_retrans,
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn tcp_delivery_counters_use_bytes_acked_and_notsent() {
            let mut info = LinuxTcpInfo::default();
            info.tcpi_bytes_acked = 10_000;
            info.tcpi_notsent_bytes = 1;
            assert_eq!(
                tcp_delivery_counters(&info),
                Some(DeliveryCounters::new(10_000, Some(true)))
            );

            info.tcpi_notsent_bytes = 0;
            assert_eq!(
                tcp_delivery_counters(&info),
                Some(DeliveryCounters::new(10_000, Some(false)))
            );

            info.tcpi_bytes_acked = 0;
            info.tcpi_notsent_bytes = 7;
            assert_eq!(tcp_delivery_counters(&info), None);
        }

        #[tokio::test]
        async fn linux_tcp_sampler_supports_delivery() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let client = TcpStream::connect(listener.local_addr().expect("local addr"))
                .await
                .expect("connect loopback");
            let sampler = TcpNativeLossSampler::from_stream(&client).expect("tcp sampler");
            assert!(sampler.supports_delivery());
        }
    }
}

#[cfg(windows)]
mod tcp_platform {
    use std::mem;
    use std::os::windows::io::{AsRawSocket, RawSocket};
    use std::ptr;

    use tokio::net::TcpStream;
    use windows_sys::Win32::Networking::WinSock::{
        SIO_TCP_INFO, SOCKET, SOCKET_ERROR, TCP_INFO_v0, TCP_INFO_v1, WSAIoctl,
    };

    use super::{NativeLossSample, NativeLossSampler, RawNativeCounters, delta_from_counters};

    #[derive(Debug)]
    pub(super) struct TcpNativeLossSampler {
        socket: RawSocket,
        previous: Option<RawNativeCounters>,
    }

    impl TcpNativeLossSampler {
        pub(super) fn from_stream(stream: &TcpStream) -> Option<Self> {
            Some(Self {
                socket: stream.as_raw_socket(),
                previous: None,
            })
        }
    }

    impl NativeLossSampler for TcpNativeLossSampler {
        fn sample(&mut self) -> Option<NativeLossSample> {
            let current = windows_tcp_counters(self.socket)?;
            delta_from_counters(&mut self.previous, current)
        }
    }

    fn windows_tcp_counters(socket: RawSocket) -> Option<RawNativeCounters> {
        let mut bytes_returned = 0u32;
        let mut version = 1u32;
        let mut info_v1 = TCP_INFO_v1::default();
        let rc = unsafe {
            WSAIoctl(
                socket as SOCKET,
                SIO_TCP_INFO,
                &version as *const _ as *const _,
                mem::size_of_val(&version) as u32,
                &mut info_v1 as *mut _ as *mut _,
                mem::size_of::<TCP_INFO_v1>() as u32,
                &mut bytes_returned,
                ptr::null_mut(),
                None,
            )
        };
        if rc != SOCKET_ERROR && info_v1.BytesOut > 0 {
            return Some(RawNativeCounters::new(
                info_v1.BytesOut,
                u64::from(info_v1.BytesRetrans),
            ));
        }

        bytes_returned = 0;
        version = 0;
        let mut info_v0 = TCP_INFO_v0::default();
        let rc = unsafe {
            WSAIoctl(
                socket as SOCKET,
                SIO_TCP_INFO,
                &version as *const _ as *const _,
                mem::size_of_val(&version) as u32,
                &mut info_v0 as *mut _ as *mut _,
                mem::size_of::<TCP_INFO_v0>() as u32,
                &mut bytes_returned,
                ptr::null_mut(),
                None,
            )
        };
        if rc == SOCKET_ERROR || info_v0.BytesOut == 0 {
            return None;
        }
        Some(RawNativeCounters::new(
            info_v0.BytesOut,
            u64::from(info_v0.BytesRetrans),
        ))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod tcp_platform {
    use tokio::net::TcpStream;

    #[derive(Debug)]
    pub(super) struct TcpNativeLossSampler;

    impl TcpNativeLossSampler {
        pub(super) fn from_stream(_stream: &TcpStream) -> Option<Self> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_delta_skips_baseline_then_reports_loss() {
        let mut previous = None;
        assert_eq!(
            delta_from_counters(&mut previous, RawNativeCounters::new(100, 4)),
            None
        );
        assert_eq!(
            delta_from_counters(&mut previous, RawNativeCounters::new(140, 7)),
            Some(NativeLossSample::new(40, 3))
        );
    }

    #[test]
    fn counter_delta_ignores_idle_samples() {
        let mut previous = Some(RawNativeCounters::new(100, 4));
        assert_eq!(
            delta_from_counters(&mut previous, RawNativeCounters::new(100, 5)),
            None
        );
        assert_eq!(previous, Some(RawNativeCounters::new(100, 5)));
    }

    #[test]
    fn quic_path_stats_convert_to_raw_counters() {
        let mut path = quinn::PathStats::default();
        path.sent_packets = 123;
        path.lost_packets = 7;
        assert_eq!(quic_path_counters(&path), RawNativeCounters::new(123, 7));
    }

    #[test]
    fn quic_delivery_counters_are_udp_tx_bytes_minus_lost_bytes() {
        let mut stats = quinn::ConnectionStats::default();
        stats.udp_tx.bytes = 10_000;
        stats.path.lost_bytes = 1_500;
        let counters = quic_delivery_counters(&stats);
        assert_eq!(counters.delivered_bytes(), 8_500);
        assert_eq!(
            counters.backlogged(),
            None,
            "QUIC backlog is judged from the stream handoff lane, not the counters"
        );

        // A loss burst larger than everything sent so far saturates at zero.
        stats.path.lost_bytes = 20_000;
        assert_eq!(quic_delivery_counters(&stats).delivered_bytes(), 0);
    }
}
