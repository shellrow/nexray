//! Interface discovery and bounded live-capture lifecycle.
//!
//! Use [`discover_interfaces`] to select an interface, then pass a [`CaptureConfig`]
//! to [`CaptureController::start`]. Drain the handle's [`CaptureReceiver`] while
//! capture runs; packets are dropped when either queue limit is reached.
//! Call [`CaptureHandle::stop`] to join the capture worker before draining any
//! remaining packets. Live capture requires platform-specific capture permissions.

mod config;
mod error;
mod interface;

pub use config::{
    CaptureCapabilities, CaptureConfig, CaptureFilter, QueueBudget, capture_capabilities,
};
pub use error::{CaptureError, CaptureGuidance, CapturePlatform};
pub use interface::{NexrayInterface, discover_interfaces};

use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TryRecvError, TrySendError};
use futures_channel::oneshot;
#[cfg(not(any(windows, target_os = "linux")))]
use futures_util::{FutureExt as _, StreamExt as _, select};
#[cfg(not(any(windows, target_os = "linux")))]
use nex_datalink::async_io::{AsyncChannel, async_channel};
use nex_datalink::{ChannelType, Config, DatalinkError};
use nexray_core::{
    CaptureCounters, CaptureSessionId, CaptureState, CaptureTimestamp, RawCapturePacket,
};
use parking_lot::Mutex;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

use interface::unsupported_capture_link;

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
mod tests;
