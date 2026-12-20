//! Ethernet packet summaries, protocol details, and checksum verification.
//!
//! [`decode_packet`] retains the supplied bytes and records parse failures in
//! [`nexray_core::PacketRecord::parse_status`]. Call [`decode_details`] and [`verify_checksums`]
//! when inspecting a packet; summary decoding does not compute them.

pub mod layout;

mod checksum;
mod details;
mod summary;

pub use checksum::{ChecksumStatus, ChecksumVerification, verify_checksums};
pub use details::{BuiltinProtocolDetailDecoder, ProtocolDetailDecoder, decode_details};
pub use summary::{decode_packet, decode_summary};

#[cfg(test)]
mod tests;
