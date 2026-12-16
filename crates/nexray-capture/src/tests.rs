use super::error::guidance_for_error;
use super::*;
use nexray_core::{InterfaceId, RetentionPolicy};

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
