use std::io;

use nex_datalink::DatalinkError;
use nexray_core::InterfaceId;
use thiserror::Error;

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

pub(super) fn guidance_for_error(
    error: &CaptureError,
    platform: CapturePlatform,
) -> CaptureGuidance {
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
