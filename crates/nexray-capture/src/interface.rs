use netdev::interface::state::OperState;
use netdev::ipnet::IpNet;
use nexray_core::InterfaceId;
use std::net::IpAddr;
use std::sync::Arc;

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
pub(super) fn unsupported_capture_link(
    loopback: bool,
    point_to_point: bool,
) -> Option<&'static str> {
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
