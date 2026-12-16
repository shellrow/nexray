use nexray_core::{InterfaceId, RetentionPolicy};
use std::sync::Arc;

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
