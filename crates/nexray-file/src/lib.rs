//! Streaming pcap and pcapng import/export.
//!
//! [`CaptureReader`] accepts Ethernet captures and yields one [`nexray_core::IngressPacket`]
//! at a time. Each record is size-limited, but callers must bound total memory
//! when retaining multiple packets. Keep the ingress metadata when constructing
//! [`nexray_core::PacketRecord`] values to preserve pcapng interfaces and timestamps on export.
//!
//! ```no_run
//! use std::fs::File;
//! use nexray_file::CaptureReader;
//!
//! let mut reader = CaptureReader::new(File::open("capture.pcapng")?)?;
//! let mut count = 0_u64;
//! while reader.next_packet()?.is_some() {
//!     count += 1;
//! }
//! println!("{count} packets");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod pcapng;
mod reader;
mod writer;

pub use reader::CaptureReader;
pub use writer::{
    PcapNgStreamWriter, SaveProgress, save_atomic, save_atomic_cancellable, write_pcap,
    write_pcapng,
};

use std::io::{self};
use thiserror::Error;

const MAX_CAPTURED_PACKET: usize = 64 * 1024 * 1024;
const MAX_INTERFACES: usize = 65_536;
const MAX_METADATA_BYTES: usize = 64 * 1024;
const MAX_SECTION_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOCK_SIZE: usize = MAX_CAPTURED_PACKET + MAX_METADATA_BYTES + 32;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Endian {
    #[default]
    Little,
    Big,
}

#[derive(Debug, Error)]
pub enum CaptureFileError {
    #[error("capture file I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("capture file header is truncated")]
    TruncatedHeader,
    #[error("capture format is unsupported")]
    Unsupported,
    #[error("capture file is malformed: {0}")]
    Malformed(&'static str),
    #[error("capture was replaced, but directory durability could not be confirmed: {0}")]
    Durability(#[source] io::Error),
    #[error("capture operation was cancelled")]
    Cancelled,
}

impl CaptureFileError {
    /// Whether a crash may have interrupted the final record write.
    pub fn is_truncated_record(&self) -> bool {
        matches!(self, Self::Malformed(message) if message.starts_with("truncated "))
            || matches!(self, Self::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof)
    }
}

#[cfg(test)]
mod tests;
