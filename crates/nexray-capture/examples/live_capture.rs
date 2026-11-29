//! Receives packets for five seconds and prints counters without packet contents.
//!
//! Run with capture permissions on an authorized interface:
//! `cargo run --locked -p nexray-capture --example live_capture -- <interface>`

use std::error::Error;
use std::time::{Duration, Instant};

use crossbeam_channel::RecvTimeoutError;
use nexray_capture::{CaptureConfig, CaptureController, discover_interfaces};

fn main() -> Result<(), Box<dyn Error>> {
    let name = std::env::args()
        .nth(1)
        .ok_or("usage: live_capture <interface-name>")?;
    let interface = discover_interfaces()
        .into_iter()
        .find(|interface| {
            interface.name.as_ref() == name
                || interface.friendly_name.as_deref() == Some(name.as_str())
        })
        .ok_or("no matching interface")?;
    let mut config = CaptureConfig::for_interface(interface.id);
    config.promiscuous = false;
    let mut capture = CaptureController.start(config)?;
    let started = Instant::now();
    let mut received = 0_u64;
    while started.elapsed() < Duration::from_secs(5) {
        match capture.receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(_packet) => received += 1,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => {
                return Err("capture worker disconnected".into());
            }
        }
    }
    capture.stop()?;
    while capture.receiver.try_recv().is_ok() {
        received += 1;
    }
    let counters = capture.counters();
    println!(
        "Received {received} packets; {} packets dropped by the capture queue",
        counters.packets_dropped_queue
    );
    Ok(())
}
