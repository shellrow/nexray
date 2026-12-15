//! Interface discovery and bounded live-capture lifecycle.
//!
//! Use [`discover_interfaces`] to select an interface, then pass a [`CaptureConfig`]
//! to [`CaptureController::start`]. Drain the handle's [`CaptureReceiver`] while
//! capture runs; packets are dropped when either queue limit is reached.
//! Call [`CaptureHandle::stop`] to join the capture worker before draining any
//! remaining packets. Live capture requires platform-specific capture permissions.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TryRecvError, TrySendError};
use futures_channel::oneshot;
#[cfg(not(any(windows, target_os = "linux")))]
use futures_util::{FutureExt as _, StreamExt as _, select};
use netdev::interface::state::OperState;
use netdev::ipnet::IpNet;
#[cfg(not(any(windows, target_os = "linux")))]
use nex_datalink::async_io::{AsyncChannel, async_channel};
use nex_datalink::{ChannelType, Config, DatalinkError};
use nexray_core::{
    CaptureCounters, CaptureSessionId, CaptureState, CaptureTimestamp, InterfaceId,
    RawCapturePacket, RetentionPolicy,
};
use parking_lot::Mutex;
use thiserror::Error;
use tracing::{info, warn};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NexrayInterface {
    pub id: InterfaceId,
    pub index: u32,
    pub name: Arc<str>,
    pub friendly_name: Option<Arc<str>>,
    pub description: Option<Arc<str>>,
    pub interface_type: Arc<str>,
    pub mac_addr: Option<Arc<str>>,
    pub addresses: Arc<[IpNet]>,
    pub oper_state: OperState,
    pub mtu: Option<u32>,
    pub transmit_speed: Option<u64>,
    pub receive_speed: Option<u64>,
    pub gateway: Option<IpAddr>,
    pub dns_servers: Arc<[IpAddr]>,
    pub is_default: bool,
    pub is_physical: bool,
    /// Why the native backend cannot provide a supported Ethernet frame.
    pub capture_unavailable_reason: Option<&'static str>,
}

pub fn discover_interfaces() -> Vec<NexrayInterface> {
    let mut interfaces = netdev::get_interfaces()
        .into_iter()
        .map(normalize_interface)
        .collect::<Vec<_>>();
    interfaces.sort_by_key(|interface| {
        (
            !matches!(interface.oper_state, OperState::Up),
            !interface.is_default,
            !interface.is_physical,
            interface.name.to_ascii_lowercase(),
        )
    });
    interfaces
}

fn normalize_interface(interface: netdev::Interface) -> NexrayInterface {
    let is_physical = interface.is_physical();
    let capture_unavailable_reason =
        unsupported_capture_link(interface.is_loopback(), interface.is_point_to_point());
    let addresses = interface
        .ipv4
        .iter()
        .cloned()
        .map(IpNet::V4)
        .chain(interface.ipv6.iter().cloned().map(IpNet::V6))
        .collect::<Vec<_>>();
    let gateway = interface.gateway.as_ref().and_then(|device| {
        device
            .ipv4
            .iter()
            .copied()
            .map(IpAddr::V4)
            .chain(device.ipv6.iter().copied().map(IpAddr::V6))
            .next()
    });
    NexrayInterface {
        id: InterfaceId(Arc::from(interface.name.as_str())),
        index: interface.index,
        name: Arc::from(interface.name.as_str()),
        friendly_name: interface.friendly_name.as_deref().map(Arc::from),
        description: interface.description.as_deref().map(Arc::from),
        interface_type: Arc::from(format!("{:?}", interface.if_type)),
        mac_addr: interface
            .mac_addr
            .map(|address| Arc::from(address.to_string())),
        addresses: Arc::from(addresses),
        oper_state: interface.oper_state,
        mtu: interface.mtu,
        transmit_speed: interface.transmit_speed,
        receive_speed: interface.receive_speed,
        gateway,
        dns_servers: Arc::from(interface.dns_servers),
        is_default: interface.default,
        is_physical,
        capture_unavailable_reason,
    }
}

// IP-only BPF links use synthetic Ethernet headers. Keep them unavailable until
// Nexray can label that representation explicitly in the UI and saved metadata.
fn unsupported_capture_link(loopback: bool, point_to_point: bool) -> Option<&'static str> {
    if cfg!(target_os = "macos") && (loopback || point_to_point) {
        Some(
            "macOS loopback and raw-IP tunnel capture are unavailable with this backend; select an Ethernet or Wi-Fi interface",
        )
    } else if cfg!(target_os = "linux") && point_to_point {
        Some(
            "Raw-IP tunnel capture is unavailable with this backend; select an Ethernet, Wi-Fi, or loopback interface",
        )
    } else if cfg!(windows) && (loopback || point_to_point) {
        Some(
            "Windows loopback and raw-IP tunnel capture are unavailable with this backend; select an Ethernet or Wi-Fi interface",
        )
    } else {
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureFilter(pub Arc<str>);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureConfig {
    pub interface_id: InterfaceId,
    pub promiscuous: bool,
    /// Maximum retained bytes per frame, applied after receipt from the backend.
    pub snapshot_length: u32,
    pub read_buffer_size: usize,
    /// Storage policy for consumers; the capture queue uses `queue_budget`.
    pub retention: RetentionPolicy,
    /// Must be `None`; the current backend does not support kernel capture filters.
    pub capture_filter: Option<CaptureFilter>,
    pub queue_budget: QueueBudget,
}

impl CaptureConfig {
    pub fn for_interface(interface_id: InterfaceId) -> Self {
        Self {
            interface_id,
            promiscuous: true,
            snapshot_length: 262_144,
            read_buffer_size: 4 * 1024 * 1024,
            retention: RetentionPolicy::default(),
            capture_filter: None,
            queue_budget: QueueBudget::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Independent limits on queued packet count and payload bytes.
pub struct QueueBudget {
    pub max_packets: usize,
    pub max_bytes: usize,
}
impl Default for QueueBudget {
    fn default() -> Self {
        Self {
            max_packets: 16_384,
            max_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureCapabilities {
    pub live_capture: bool,
    pub promiscuous_mode: bool,
    pub layer2: bool,
    pub capture_filter: bool,
    pub packet_injection: bool,
}

pub const fn capture_capabilities() -> CaptureCapabilities {
    CaptureCapabilities {
        live_capture: true,
        promiscuous_mode: true,
        layer2: true,
        capture_filter: false,
        packet_injection: false,
    }
}

impl Default for CaptureCapabilities {
    fn default() -> Self {
        capture_capabilities()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapturePlatform {
    MacOs,
    Linux,
    Windows,
    Other,
}

impl CapturePlatform {
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Other
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureGuidance {
    pub title: &'static str,
    pub explanation: &'static str,
    pub remediation: &'static str,
}

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("network interface `{0}` is unavailable")]
    InterfaceUnavailable(InterfaceId),
    #[error("live capture permission was denied; grant packet-capture access to Nexray")]
    Permission(#[source] io::Error),
    #[error("the native packet-capture runtime is missing")]
    MissingDependency(#[source] io::Error),
    #[error("capture configuration is invalid: {0}")]
    InvalidConfig(&'static str),
    #[error("capture backend failed: {0}")]
    Backend(#[source] DatalinkError),
    #[error("capture session is not running")]
    NotRunning,
    #[error("capture worker did not stop cleanly")]
    WorkerPanicked,
    #[error("capture worker could not start: {0}")]
    WorkerStart(#[source] io::Error),
}

impl CaptureError {
    pub fn guidance(&self) -> CaptureGuidance {
        guidance_for_error(self, CapturePlatform::current())
    }
}

fn guidance_for_error(error: &CaptureError, platform: CapturePlatform) -> CaptureGuidance {
    match (error, platform) {
        (CaptureError::Permission(_), CapturePlatform::MacOs) => CaptureGuidance {
            title: "BPF capture access denied",
            explanation: "Nexray cannot open the macOS BPF device for this interface.",
            remediation: "Grant BPF device access using an administrator-approved packet-capture setup, then restart capture. Offline file analysis remains available.",
        },
        (CaptureError::Permission(_), CapturePlatform::Linux) => CaptureGuidance {
            title: "Raw packet capture permission denied",
            explanation: "Nexray does not have permission to open the Linux packet capture socket.",
            remediation: "Grant the executable CAP_NET_RAW and CAP_NET_ADMIN as appropriate for your environment instead of running the full GUI as root. Offline file analysis remains available.",
        },
        (CaptureError::MissingDependency(_), CapturePlatform::Windows) => CaptureGuidance {
            title: "Npcap capture backend unavailable",
            explanation: "Windows live capture requires an installed Npcap-compatible runtime.",
            remediation: "Install or repair Npcap, then restart Nexray. Offline file analysis remains available without Npcap.",
        },
        (CaptureError::Permission(_), _) => CaptureGuidance {
            title: "Packet capture permission denied",
            explanation: "Nexray cannot open the selected interface with the current permissions.",
            remediation: "Grant packet-capture access according to your operating system policy. Offline file analysis remains available.",
        },
        (CaptureError::MissingDependency(_), _) => CaptureGuidance {
            title: "Capture backend unavailable",
            explanation: "A native dependency required for live packet capture is missing.",
            remediation: "Install the platform packet-capture runtime and restart Nexray. Offline file analysis remains available.",
        },
        _ => CaptureGuidance {
            title: "Capture could not start",
            explanation: "The selected interface or capture backend rejected the request.",
            remediation: "Review the detailed error, refresh interfaces, and try again. Offline file analysis remains available.",
        },
    }
}

#[derive(Default)]
struct AtomicCounters {
    packets_received: AtomicU64,
    bytes_received: AtomicU64,
    packets_retained: AtomicU64,
    packets_dropped_queue: AtomicU64,
    packets_dropped_retention: AtomicU64,
    parse_failures: AtomicU64,
}

#[derive(Clone)]
pub struct CaptureAccounting {
    counters: Arc<AtomicCounters>,
}

impl CaptureAccounting {
    pub fn record_decode(&self, retained: bool, evicted_packets: u64, parse_failed: bool) {
        if retained {
            self.counters
                .packets_retained
                .fetch_add(1, Ordering::Relaxed);
        }
        self.counters.packets_dropped_retention.fetch_add(
            evicted_packets.saturating_add(u64::from(!retained)),
            Ordering::Relaxed,
        );
        if parse_failed {
            self.counters.parse_failures.fetch_add(1, Ordering::Relaxed);
        }
    }
}
impl AtomicCounters {
    fn snapshot(&self) -> CaptureCounters {
        CaptureCounters {
            kernel_dropped: None,
            packets_received: self.packets_received.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            packets_retained: self.packets_retained.load(Ordering::Relaxed),
            packets_dropped_queue: self.packets_dropped_queue.load(Ordering::Relaxed),
            packets_dropped_retention: self.packets_dropped_retention.load(Ordering::Relaxed),
            parse_failures: self.parse_failures.load(Ordering::Relaxed),
        }
    }
}

struct BudgetedSender {
    sender: Sender<RawCapturePacket>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
}
#[derive(Clone)]
pub struct CaptureReceiver {
    receiver: Receiver<RawCapturePacket>,
    queued_bytes: Arc<AtomicUsize>,
}

impl BudgetedSender {
    fn try_send(&self, packet: RawCapturePacket) -> Result<(), RawCapturePacket> {
        let length = packet.bytes.len();
        let reserved = self
            .queued_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(length)
                    .filter(|next| *next <= self.max_bytes)
            })
            .is_ok();
        if !reserved {
            return Err(packet);
        }
        match self.sender.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(packet) | TrySendError::Disconnected(packet)) => {
                self.queued_bytes.fetch_sub(length, Ordering::AcqRel);
                Err(packet)
            }
        }
    }
}

impl CaptureReceiver {
    pub fn try_recv(&self) -> Result<RawCapturePacket, TryRecvError> {
        let packet = self.receiver.try_recv()?;
        self.queued_bytes
            .fetch_sub(packet.bytes.len(), Ordering::AcqRel);
        Ok(packet)
    }
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<RawCapturePacket, crossbeam_channel::RecvTimeoutError> {
        let packet = self.receiver.recv_timeout(timeout)?;
        self.queued_bytes
            .fetch_sub(packet.bytes.len(), Ordering::AcqRel);
        Ok(packet)
    }
}

pub struct CaptureHandle {
    pub id: CaptureSessionId,
    pub receiver: CaptureReceiver,
    state: Arc<Mutex<CaptureState>>,
    counters: Arc<AtomicCounters>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl CaptureHandle {
    pub fn state(&self) -> CaptureState {
        *self.state.lock()
    }
    pub fn counters(&self) -> CaptureCounters {
        self.counters.snapshot()
    }
    pub fn accounting(&self) -> CaptureAccounting {
        CaptureAccounting {
            counters: Arc::clone(&self.counters),
        }
    }
    /// Stops and joins the worker. Queued packets remain available to the receiver.
    ///
    /// Returns [`CaptureError::NotRunning`] if capture has already stopped.
    pub fn stop(&mut self) -> Result<(), CaptureError> {
        if self.worker.is_none() {
            return Err(CaptureError::NotRunning);
        }
        {
            let mut state = self.state.lock();
            if !matches!(
                *state,
                CaptureState::Running | CaptureState::Starting | CaptureState::Failed
            ) {
                return Err(CaptureError::NotRunning);
            }
            *state = CaptureState::Stopping;
        }
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if self
            .worker
            .take()
            .is_some_and(|worker| worker.join().is_err())
        {
            *self.state.lock() = CaptureState::Failed;
            return Err(CaptureError::WorkerPanicked);
        }
        *self.state.lock() = CaptureState::Stopped;
        info!(session = %self.id.0, "capture stopped");
        Ok(())
    }
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = self.stop();
        }
    }
}

#[derive(Debug, Default)]
pub struct CaptureController;

impl CaptureController {
    pub fn start(&self, config: CaptureConfig) -> Result<CaptureHandle, CaptureError> {
        if config.snapshot_length == 0
            || config.read_buffer_size == 0
            || config.queue_budget.max_packets == 0
            || config.queue_budget.max_bytes == 0
        {
            return Err(CaptureError::InvalidConfig(
                "buffer, snapshot, and queue limits must be non-zero",
            ));
        }
        if config.capture_filter.is_some() {
            return Err(CaptureError::InvalidConfig(
                "kernel capture filters are not supported by the active native backend",
            ));
        }
        if config.read_buffer_size > i32::MAX as usize {
            return Err(CaptureError::InvalidConfig(
                "read buffer exceeds the native backend size limit",
            ));
        }
        let native = netdev::get_interfaces()
            .into_iter()
            .find(|interface| interface.name == config.interface_id.0.as_ref())
            .ok_or_else(|| CaptureError::InterfaceUnavailable(config.interface_id.clone()))?;
        if let Some(reason) =
            unsupported_capture_link(native.is_loopback(), native.is_point_to_point())
        {
            return Err(CaptureError::InvalidConfig(reason));
        }
        let nex_interface: nex_core::interface::Interface = native.into();
        let datalink = Config::default()
            .with_channel_type(ChannelType::Layer2)
            .with_read_buffer_size(config.read_buffer_size)
            .with_promiscuous(config.promiscuous);
        #[cfg(not(any(windows, target_os = "linux")))]
        let receiver =
            match async_channel(&nex_interface, datalink).map_err(classify_backend_error)? {
                AsyncChannel::Ethernet(_sender, receiver) => receiver,
                _ => {
                    return Err(CaptureError::InvalidConfig(
                        "unsupported datalink channel type",
                    ));
                }
            };
        // The Windows async backend has an unbounded intermediate packet queue.
        // Linux async reception also self-wakes while idle. Read on our worker,
        // retaining only the native batch and our explicitly budgeted queue.
        // The timeout also bounds an idle stop.
        #[cfg(any(windows, target_os = "linux"))]
        let receiver = match nex_datalink::channel(
            &nex_interface,
            datalink.with_read_timeout(Some(Duration::from_millis(100))),
        )
        .map_err(classify_backend_error)?
        {
            nex_datalink::Channel::Ethernet(_sender, receiver) => receiver,
            _ => {
                return Err(CaptureError::InvalidConfig(
                    "unsupported datalink channel type",
                ));
            }
        };
        let (packet_sender, packet_receiver) =
            crossbeam_channel::bounded(config.queue_budget.max_packets);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let sender = BudgetedSender {
            sender: packet_sender,
            queued_bytes: Arc::clone(&queued_bytes),
            max_bytes: config.queue_budget.max_bytes,
        };
        let capture_receiver = CaptureReceiver {
            receiver: packet_receiver,
            queued_bytes,
        };
        let counters = Arc::new(AtomicCounters::default());
        let worker_counters = Arc::clone(&counters);
        let state = Arc::new(Mutex::new(CaptureState::Starting));
        let worker_state = Arc::clone(&state);
        let (stop_sender, stop_receiver) = oneshot::channel();
        let snapshot_length = config.snapshot_length as usize;
        let id = CaptureSessionId::new();
        let worker = thread::Builder::new()
            .name("nexray-capture".to_owned())
            .spawn(move || {
                if !mark_worker_started(&worker_state) {
                    return;
                }
                let _completion = WorkerCompletion(&worker_state);
                receive_packets(
                    receiver,
                    stop_receiver,
                    sender,
                    worker_counters,
                    snapshot_length,
                );
            })
            .map_err(CaptureError::WorkerStart)?;
        info!(session = %id.0, interface = %config.interface_id, "capture starting");
        Ok(CaptureHandle {
            id,
            receiver: capture_receiver,
            state,
            counters,
            stop: Some(stop_sender),
            worker: Some(worker),
        })
    }
}

fn enqueue_packet(
    bytes: Bytes,
    original_len: u32,
    sequence: &mut u64,
    sender: &BudgetedSender,
    counters: &AtomicCounters,
) {
    counters.packets_received.fetch_add(1, Ordering::Relaxed);
    counters
        .bytes_received
        .fetch_add(u64::from(original_len), Ordering::Relaxed);
    let packet = RawCapturePacket {
        sequence: *sequence,
        timestamp: now_timestamp(),
        original_len,
        captured_len: bytes.len() as u32,
        bytes,
    };
    *sequence = sequence.saturating_add(1);
    if sender.try_send(packet).is_err() {
        counters
            .packets_dropped_queue
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn receive_packets(
    mut receiver: Box<dyn nex_datalink::RawReceiver>,
    mut stop: oneshot::Receiver<()>,
    sender: BudgetedSender,
    counters: Arc<AtomicCounters>,
    snapshot_length: usize,
) {
    let mut sequence = 1;
    while matches!(stop.try_recv(), Ok(None)) {
        match receiver.next() {
            Ok(bytes) => enqueue_packet(
                Bytes::copy_from_slice(&bytes[..bytes.len().min(snapshot_length)]),
                u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                &mut sequence,
                &sender,
                &counters,
            ),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                warn!(%error, "capture receive failed; stopping capture");
                break;
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn receive_packets(
    mut receiver: Box<dyn nex_datalink::async_io::AsyncRawReceiver>,
    stop: oneshot::Receiver<()>,
    sender: BudgetedSender,
    counters: Arc<AtomicCounters>,
    snapshot_length: usize,
) {
    let mut sequence = 1;
    futures_executor::block_on(async move {
        let mut stop = stop.fuse();
        loop {
            select! {
                _ = stop => break,
                item = receiver.next().fuse() => match item {
                    Some(Ok(mut bytes)) => {
                        let original_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                        if bytes.len() > snapshot_length {
                            bytes.truncate(snapshot_length);
                            bytes.shrink_to_fit();
                        }
                        enqueue_packet(Bytes::from(bytes), original_len, &mut sequence, &sender, &counters);
                    }
                    Some(Err(error)) => {
                        warn!(%error, "capture receive failed; stopping capture");
                        break;
                    }
                    None => break,
                }
            }
        }
    });
}

fn mark_worker_started(state: &Mutex<CaptureState>) -> bool {
    let mut state = state.lock();
    if *state != CaptureState::Starting {
        return false;
    }
    *state = CaptureState::Running;
    true
}

// A panic must also leave Running. The handle still joins the worker and
// reports WorkerPanicked to its owner.
struct WorkerCompletion<'a>(&'a Mutex<CaptureState>);

impl Drop for WorkerCompletion<'_> {
    fn drop(&mut self) {
        mark_worker_finished(self.0);
    }
}

fn mark_worker_finished(state: &Mutex<CaptureState>) {
    let mut state = state.lock();
    if *state == CaptureState::Running {
        *state = CaptureState::Failed;
    }
}

fn classify_backend_error(error: DatalinkError) -> CaptureError {
    match error {
        DatalinkError::Io(source) if source.kind() == io::ErrorKind::PermissionDenied => {
            CaptureError::Permission(source)
        }
        DatalinkError::Io(source) if source.kind() == io::ErrorKind::NotFound => {
            CaptureError::MissingDependency(source)
        }
        other => CaptureError::Backend(other),
    }
}

fn now_timestamp() -> CaptureTimestamp {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    CaptureTimestamp {
        unix_nanos: i128::from(duration.as_secs()) * 1_000_000_000
            + i128::from(duration.subsec_nanos()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unsupported_link_formats_are_reported_before_capture() {
        assert_eq!(
            super::unsupported_capture_link(true, false).is_some(),
            cfg!(any(target_os = "macos", windows))
        );
        assert_eq!(
            super::unsupported_capture_link(false, true).is_some(),
            cfg!(any(target_os = "macos", target_os = "linux", windows))
        );
        assert!(super::unsupported_capture_link(false, false).is_none());
    }

    use super::*;

    #[test]
    fn native_buffer_overflow_is_rejected_before_opening_an_interface() {
        let mut config = CaptureConfig::for_interface(InterfaceId(Arc::from("missing")));
        config.read_buffer_size = i32::MAX as usize + 1;
        assert!(matches!(
            CaptureController.start(config),
            Err(CaptureError::InvalidConfig(_))
        ));
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn synchronous_receive_handles_idle_errors_bounds_queue_and_stops() {
        struct Receiver {
            calls: usize,
            stop: Option<oneshot::Sender<()>>,
        }
        impl nex_datalink::RawReceiver for Receiver {
            fn next(&mut self) -> io::Result<&[u8]> {
                self.calls += 1;
                match self.calls {
                    1 => Err(io::ErrorKind::TimedOut.into()),
                    2 => Err(io::ErrorKind::Interrupted.into()),
                    3 => Err(io::ErrorKind::WouldBlock.into()),
                    4..=6 => Ok(&[1; 64]),
                    7 => {
                        self.stop
                            .take()
                            .expect("stop sender")
                            .send(())
                            .expect("stop");
                        Err(io::ErrorKind::TimedOut.into())
                    }
                    _ => panic!("receive continued after stop"),
                }
            }
        }
        let (stop, stop_receiver) = oneshot::channel();
        let (sender, receiver) = crossbeam_channel::bounded(1);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let counters = Arc::new(AtomicCounters::default());
        receive_packets(
            Box::new(Receiver {
                calls: 0,
                stop: Some(stop),
            }),
            stop_receiver,
            BudgetedSender {
                sender,
                queued_bytes: Arc::clone(&queued_bytes),
                max_bytes: 32,
            },
            Arc::clone(&counters),
            16,
        );
        let packet = receiver.try_recv().expect("packet");
        assert_eq!(packet.sequence, 1);
        assert_eq!(packet.original_len, 64);
        assert_eq!(packet.captured_len, 16);
        assert_eq!(queued_bytes.load(Ordering::Acquire), 16);
        assert_eq!(counters.snapshot().packets_received, 3);
        assert_eq!(counters.snapshot().bytes_received, 192);
        assert_eq!(counters.snapshot().packets_dropped_queue, 2);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn synchronous_receive_exits_on_fatal_error_or_disconnected_stop() {
        struct Receiver(bool);
        impl nex_datalink::RawReceiver for Receiver {
            fn next(&mut self) -> io::Result<&[u8]> {
                assert!(self.0, "unexpected receive after stop or failure");
                self.0 = false;
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        for disconnect in [false, true] {
            let (stop, stop_receiver) = oneshot::channel();
            let _stop = if disconnect {
                drop(stop);
                None
            } else {
                Some(stop)
            };
            let (sender, _receiver) = crossbeam_channel::bounded(1);
            receive_packets(
                Box::new(Receiver(!disconnect)),
                stop_receiver,
                BudgetedSender {
                    sender,
                    queued_bytes: Arc::default(),
                    max_bytes: 32,
                },
                Arc::default(),
                16,
            );
        }
    }
    #[test]
    fn byte_budget_rejects_without_leaking_reservation() {
        let (tx, rx) = crossbeam_channel::bounded(2);
        let queued = Arc::new(AtomicUsize::new(0));
        let sender = BudgetedSender {
            sender: tx,
            queued_bytes: Arc::clone(&queued),
            max_bytes: 3,
        };
        let packet = || RawCapturePacket {
            sequence: 1,
            timestamp: CaptureTimestamp::UNIX_EPOCH,
            original_len: 2,
            captured_len: 2,
            bytes: Bytes::from_static(&[1, 2]),
        };
        assert!(sender.try_send(packet()).is_ok());
        assert!(sender.try_send(packet()).is_err());
        let receiver = CaptureReceiver {
            receiver: rx,
            queued_bytes: queued,
        };
        assert!(receiver.try_recv().is_ok());
        assert!(sender.try_send(packet()).is_ok());
    }
    #[test]
    fn defaults_are_bounded() {
        let config = CaptureConfig::for_interface(InterfaceId(Arc::from("test")));
        assert!(config.queue_budget.max_packets > 0);
        assert!(matches!(config.retention, RetentionPolicy::MaxBytes(_)));
    }

    #[test]
    fn platform_guidance_is_actionable_and_keeps_offline_analysis_available() {
        let permission =
            CaptureError::Permission(io::Error::new(io::ErrorKind::PermissionDenied, "fixture"));
        let macos = guidance_for_error(&permission, CapturePlatform::MacOs);
        assert!(macos.title.contains("BPF"));
        assert!(macos.remediation.contains("Offline file analysis"));

        let linux = guidance_for_error(&permission, CapturePlatform::Linux);
        assert!(linux.remediation.contains("CAP_NET_RAW"));

        let missing =
            CaptureError::MissingDependency(io::Error::new(io::ErrorKind::NotFound, "fixture"));
        let windows = guidance_for_error(&missing, CapturePlatform::Windows);
        assert!(windows.title.contains("Npcap"));
        assert!(windows.remediation.contains("Offline"));
    }

    #[test]
    fn capabilities_match_the_active_backend_contract() {
        let capabilities = capture_capabilities();
        assert!(capabilities.live_capture);
        assert!(capabilities.promiscuous_mode);
        assert!(capabilities.layer2);
        assert!(!capabilities.capture_filter);
        assert!(!capabilities.packet_injection);
    }

    #[test]
    fn repeated_handle_stop_cycles_reach_stopped_state() {
        for _ in 0..100 {
            let (_packet_sender, packet_receiver) = crossbeam_channel::bounded(1);
            let queued_bytes = Arc::new(AtomicUsize::new(0));
            let state = Arc::new(Mutex::new(CaptureState::Running));
            let (stop, _stop_receiver) = oneshot::channel();
            let mut handle = CaptureHandle {
                id: CaptureSessionId::new(),
                receiver: CaptureReceiver {
                    receiver: packet_receiver,
                    queued_bytes,
                },
                state: Arc::clone(&state),
                counters: Arc::new(AtomicCounters::default()),
                stop: Some(stop),
                worker: Some(thread::spawn(|| {})),
            };
            assert_eq!(handle.state(), CaptureState::Running);
            handle.stop().expect("stop cycle");
            assert_eq!(handle.state(), CaptureState::Stopped);
            assert!(matches!(handle.stop(), Err(CaptureError::NotRunning)));
        }
    }

    #[test]
    fn panicking_worker_does_not_leave_a_running_capture() {
        let state = Arc::new(Mutex::new(CaptureState::Running));
        let worker = Arc::clone(&state);
        let result = thread::spawn(move || {
            let _completion = WorkerCompletion(&worker);
            panic!("synthetic worker failure");
        });
        let (_, receiver) = crossbeam_channel::bounded(1);
        let mut handle = CaptureHandle {
            id: CaptureSessionId::new(),
            receiver: CaptureReceiver {
                receiver,
                queued_bytes: Arc::default(),
            },
            state,
            counters: Arc::default(),
            stop: None,
            worker: Some(result),
        };
        assert!(matches!(handle.stop(), Err(CaptureError::WorkerPanicked)));
        assert_eq!(handle.state(), CaptureState::Failed);
        assert!(matches!(handle.stop(), Err(CaptureError::NotRunning)));
        assert_eq!(handle.state(), CaptureState::Failed);
    }

    #[test]
    fn unexpected_backend_completion_is_failed() {
        let state = Mutex::new(CaptureState::Running);
        mark_worker_finished(&state);
        assert_eq!(*state.lock(), CaptureState::Failed);

        let stopping = Mutex::new(CaptureState::Stopping);
        mark_worker_finished(&stopping);
        assert_eq!(*stopping.lock(), CaptureState::Stopping);
    }

    #[test]
    fn stop_requested_during_start_cannot_return_to_running() {
        let starting = Mutex::new(CaptureState::Starting);
        assert!(mark_worker_started(&starting));
        assert_eq!(*starting.lock(), CaptureState::Running);

        let stopping = Mutex::new(CaptureState::Stopping);
        assert!(!mark_worker_started(&stopping));
        assert_eq!(*stopping.lock(), CaptureState::Stopping);
    }
}
