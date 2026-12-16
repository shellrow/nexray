use super::analysis_layout::{CompactTable, statistics_chart};
use super::packet_list::format_relative_time;
use super::{AnalysisTab, NexrayRoot, StatisticsScope};
use gpui::IntoElement;
use gpui::prelude::FluentBuilder as _;
use gpui::{
    AnyElement, InteractiveElement as _, ParentElement as _, StatefulInteractiveElement as _,
    Styled as _, WeakEntity, div,
};
use guic::prelude::{Button, ChartPoint, ComponentSize, DataColumn, DataRow, Label, Paginator};
use nexray_analysis::flow::{FlowRecord, TcpSequenceSummary};
use nexray_analysis::stats::StatisticsSnapshot;
use std::collections::BTreeMap;
use std::sync::Arc;

pub(super) fn analysis_tabs(active: AnalysisTab, root: WeakEntity<NexrayRoot>) -> gpui::Div {
    let tabs = [
        (AnalysisTab::Packets, "Packets"),
        (AnalysisTab::Conversations, "Conversations"),
        (AnalysisTab::Endpoints, "Endpoints"),
        (AnalysisTab::Statistics, "Statistics"),
    ];
    div()
        .flex()
        .gap_1()
        .children(tabs.into_iter().map(|(tab, label)| {
            let entity = root.clone();
            Button::new(label)
                .id(format!("analysis-tab-{label}"))
                .size(ComponentSize::Small)
                .ghost()
                .when(active == tab, Button::primary)
                .on_click(move |_, window, cx| {
                    let _ = entity.update(cx, |this, cx| this.show_analysis(tab, window, cx));
                })
        }))
}

const ANALYSIS_PAGE_SIZE: usize = 200;

pub(super) fn analysis_page_bounds(total: usize, page: usize) -> (usize, usize) {
    let page = page.min(total.saturating_sub(1) / ANALYSIS_PAGE_SIZE);
    (page, page * ANALYSIS_PAGE_SIZE)
}

pub(super) fn analysis_pager(total: usize, page: usize, root: WeakEntity<NexrayRoot>) -> gpui::Div {
    let (page, start) = analysis_page_bounds(total, page);
    div()
        .flex()
        .gap_2()
        .items_center()
        .child(
            Paginator::new("analysis-pages")
                .from_total(total, ANALYSIS_PAGE_SIZE)
                .page(page)
                .size(ComponentSize::Small)
                .on_select(move |page, _, cx| {
                    let _ = root.update(cx, |this, cx| {
                        this.analysis_page = *page;
                        cx.notify();
                    });
                }),
        )
        .child(Label::new(format!(
            "{}–{} of {total}",
            if total == 0 { 0 } else { start + 1 },
            (start + ANALYSIS_PAGE_SIZE).min(total)
        )))
}

fn transport_label(protocol: nexray_analysis::flow::TransportProtocol) -> String {
    use nexray_analysis::flow::TransportProtocol;
    match protocol {
        TransportProtocol::Tcp => "TCP".into(),
        TransportProtocol::Udp => "UDP".into(),
        TransportProtocol::Icmp => "ICMP".into(),
        TransportProtocol::Icmpv6 => "ICMPv6".into(),
        TransportProtocol::Other(number) => format!("IP {number}"),
    }
}

pub(super) fn conversations_table(
    flows: Vec<FlowRecord>,
    page: usize,
    root: WeakEntity<NexrayRoot>,
) -> AnyElement {
    let total = flows.len();
    let (page, start) = analysis_page_bounds(total, page);
    let pager = analysis_pager(total, page, root.clone());
    let flows = flows
        .into_iter()
        .skip(start)
        .take(ANALYSIS_PAGE_SIZE)
        .collect::<Vec<_>>();
    let filters = Arc::new(
        flows
            .iter()
            .map(|flow| (flow.id.0.to_string(), conversation_filter(flow)))
            .collect::<BTreeMap<_, _>>(),
    );
    let endpoint_width = if flows
        .iter()
        .any(|flow| flow.key.endpoint_a.address.is_ipv6() || flow.key.endpoint_b.address.is_ipv6())
    {
        400.0
    } else {
        196.0
    };
    let rows = flows
        .into_iter()
        .map(|flow| {
            let (handshake, sequence_ab, sequence_ba) = flow.tcp.map_or_else(
                || ("—".to_string(), "—".to_string(), "—".to_string()),
                |tcp| {
                    (
                        tcp.handshake_duration_nanos
                            .map(format_relative_time)
                            .unwrap_or_else(|| "—".to_string()),
                        format_tcp_sequence_summary(tcp.direction_ab),
                        format_tcp_sequence_summary(tcp.direction_ba),
                    )
                },
            );
            DataRow::new(
                flow.id.0.to_string(),
                vec![
                    transport_label(flow.key.transport),
                    flow.key.endpoint_a.to_string(),
                    flow.key.endpoint_b.to_string(),
                    flow.packets_ab.to_string(),
                    flow.packets_ba.to_string(),
                    flow.bytes_ab.to_string(),
                    flow.bytes_ba.to_string(),
                    flow.total_packets().to_string(),
                    flow.total_bytes().to_string(),
                    format_relative_time(flow.last_seen.unix_nanos - flow.first_seen.unix_nanos),
                    handshake,
                    sequence_ab,
                    sequence_ba,
                ],
            )
        })
        .collect::<Vec<_>>();
    div()
        .w_full()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_2()
        .child(pager.flex_shrink_0())
        .child(
            CompactTable::new(
                "conversations",
                vec![
                    DataColumn::new("protocol", "Protocol").width(100.0),
                    DataColumn::new("endpoint-a", "Endpoint A").width(endpoint_width),
                    DataColumn::new("endpoint-b", "Endpoint B").width(endpoint_width),
                    DataColumn::new("packets-ab", "Packets A→B").width(120.0),
                    DataColumn::new("packets-ba", "Packets B→A").width(120.0),
                    DataColumn::new("bytes-ab", "Bytes A→B").width(110.0),
                    DataColumn::new("bytes-ba", "Bytes B→A").width(110.0),
                    DataColumn::new("packets", "Packets").width(100.0),
                    DataColumn::new("bytes", "Bytes").width(120.0),
                    DataColumn::new("duration", "Duration").width(120.0),
                    DataColumn::new("handshake", "TCP Handshake").width(140.0),
                    DataColumn::new("sequence-ab", "Seq/Ack A→B").width(440.0),
                    DataColumn::new("sequence-ba", "Seq/Ack B→A").width(440.0),
                ],
                rows,
            )
            .scrollable()
            .on_row_select(move |id, window, cx| {
                if let Some(filter) = filters.get(id.as_ref()) {
                    let filter = filter.clone();
                    let _ = root.update(cx, |this, cx| {
                        this.apply_filter_text(filter, cx);
                        this.show_analysis(AnalysisTab::Packets, window, cx);
                    });
                }
            }),
        )
        .into_any_element()
}

fn format_tcp_sequence_summary(summary: TcpSequenceSummary) -> String {
    fn range(first: Option<u32>, last: Option<u32>) -> String {
        match (first, last) {
            (Some(first), Some(last)) if first != last => format!("{first}…{last}"),
            (Some(value), _) | (_, Some(value)) => value.to_string(),
            (None, None) => "—".to_string(),
        }
    }

    format!(
        "seq {} · ack {}",
        range(summary.first_sequence, summary.last_sequence),
        range(summary.first_acknowledgment, summary.last_acknowledgment)
    )
}

pub(super) fn conversation_filter(flow: &FlowRecord) -> String {
    let a = flow.key.endpoint_a;
    let b = flow.key.endpoint_b;
    match flow.key.transport {
        nexray_analysis::flow::TransportProtocol::Tcp
        | nexray_analysis::flow::TransportProtocol::Udp => {
            let (protocol, source_port, destination_port) =
                if flow.key.transport == nexray_analysis::flow::TransportProtocol::Tcp {
                    ("tcp", "tcp.src_port", "tcp.dst_port")
                } else {
                    ("udp", "udp.src_port", "udp.dst_port")
                };
            format!(
                "{protocol} && ((ip.src == {} && {source_port} == {} && ip.dst == {} && {destination_port} == {}) || (ip.src == {} && {source_port} == {} && ip.dst == {} && {destination_port} == {}))",
                a.address, a.port, b.address, b.port, b.address, b.port, a.address, a.port,
            )
        }
        nexray_analysis::flow::TransportProtocol::Icmp => format!(
            "icmp && ((ip.src == {} && ip.dst == {}) || (ip.src == {} && ip.dst == {}))",
            a.address, b.address, b.address, a.address,
        ),
        nexray_analysis::flow::TransportProtocol::Icmpv6 => format!(
            "icmpv6 && ((ip.src == {} && ip.dst == {}) || (ip.src == {} && ip.dst == {}))",
            a.address, b.address, b.address, a.address,
        ),
        nexray_analysis::flow::TransportProtocol::Other(_) => format!(
            "(ip.src == {} && ip.dst == {}) || (ip.src == {} && ip.dst == {})",
            a.address, b.address, b.address, a.address,
        ),
    }
}

pub(super) fn endpoints_table(
    statistics: &StatisticsSnapshot,
    page: usize,
    root: WeakEntity<NexrayRoot>,
) -> AnyElement {
    let total = statistics.endpoints.len();
    let (page, start) = analysis_page_bounds(total, page);
    let pager = analysis_pager(total, page, root);
    let rows = statistics
        .endpoints
        .iter()
        .enumerate()
        .skip(start)
        .take(ANALYSIS_PAGE_SIZE)
        .map(|(index, (address, packets))| {
            DataRow::new(
                index.to_string(),
                vec![address.to_string(), packets.to_string()],
            )
        })
        .collect::<Vec<_>>();
    div()
        .w_full()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_2()
        .child(pager.flex_shrink_0())
        .child(
            CompactTable::new(
                "endpoints",
                vec![
                    DataColumn::new("address", "Address").width(360.0),
                    DataColumn::new("packets", "Observed Packets").width(180.0),
                ],
                rows,
            )
            .scrollable(),
        )
        .into_any_element()
}

pub(super) fn statistics_view(
    statistics: &StatisticsSnapshot,
    mut flows: Vec<FlowRecord>,
    scope: StatisticsScope,
    has_displayed_statistics: bool,
    root: WeakEntity<NexrayRoot>,
) -> AnyElement {
    let protocol_rows = statistics
        .protocols
        .iter()
        .map(|(protocol, packets)| {
            DataRow::new(
                protocol.display_name(),
                vec![protocol.display_name().to_owned(), packets.to_string()],
            )
        })
        .collect::<Vec<_>>();
    let timeline = downsample_timeline(&statistics.timeline, 512);
    let origin = timeline.first().map_or(0, |(time, _, _)| *time);
    let packet_rate = statistics_chart(
        "packet-rate",
        "Packets over time (seconds)",
        false,
        timeline
            .iter()
            .map(|(time, packets, _)| {
                ChartPoint::numeric(
                    time.saturating_sub(origin) as f64 / 1_000_000_000.0,
                    *packets as f64,
                )
            })
            .collect(),
    );
    let byte_rate = statistics_chart(
        "byte-rate",
        "Bytes over time (seconds)",
        false,
        timeline
            .iter()
            .map(|(time, _, bytes)| {
                ChartPoint::numeric(
                    time.saturating_sub(origin) as f64 / 1_000_000_000.0,
                    *bytes as f64,
                )
            })
            .collect(),
    );
    let protocol_chart = statistics_chart(
        "protocol-mix",
        "Top protocols",
        true,
        statistics
            .protocols
            .iter()
            .take(12)
            .map(|(protocol, packets)| {
                ChartPoint::category(protocol.display_name(), *packets as f64)
            })
            .collect(),
    );
    let packet_size_chart = statistics_chart(
        "packet-size-distribution",
        "Packet size distribution",
        true,
        statistics
            .packet_sizes
            .iter()
            .map(|(bucket, packets)| ChartPoint::category(bucket.label(), *packets as f64))
            .collect(),
    );
    let endpoint_rows = statistics
        .endpoints
        .iter()
        .take(10)
        .enumerate()
        .map(|(index, (address, packets))| {
            DataRow::new(
                index.to_string(),
                vec![address.to_string(), packets.to_string()],
            )
        })
        .collect::<Vec<_>>();
    flows.sort_by_key(|flow| std::cmp::Reverse(flow.total_bytes()));
    let conversation_rows = flows
        .into_iter()
        .take(10)
        .map(|flow| {
            DataRow::new(
                flow.id.0.to_string(),
                vec![
                    transport_label(flow.key.transport),
                    flow.key.endpoint_a.to_string(),
                    flow.key.endpoint_b.to_string(),
                    flow.total_packets().to_string(),
                    flow.total_bytes().to_string(),
                ],
            )
        })
        .collect::<Vec<_>>();
    let protocol_table = CompactTable::new(
        "protocol-statistics",
        vec![
            DataColumn::new("protocol", "Protocol").width(280.0),
            DataColumn::new("packets", "Packets").width(160.0),
        ],
        protocol_rows,
    );
    let endpoint_table = CompactTable::new(
        "top-endpoint-statistics",
        vec![
            DataColumn::new("address", "Top Endpoints").width(400.0),
            DataColumn::new("packets", "Packets").width(120.0),
        ],
        endpoint_rows,
    );
    let conversation_table = CompactTable::new(
        "top-conversation-statistics",
        vec![
            DataColumn::new("protocol", "Protocol").width(90.0),
            DataColumn::new("endpoint-a", "Endpoint A").width(400.0),
            DataColumn::new("endpoint-b", "Endpoint B").width(400.0),
            DataColumn::new("packets", "Packets").width(100.0),
            DataColumn::new("bytes", "Bytes").width(110.0),
        ],
        conversation_rows,
    );
    div()
        .id("statistics-scroll")
        .w_full()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    Label::new(match scope {
                        StatisticsScope::AllPackets => "All Captured Packets",
                        StatisticsScope::DisplayedPackets => "Displayed Packets",
                    })
                    .secondary(format!(
                        "{} packets · {} bytes · {} time buckets · {} endpoint observations omitted",
                        statistics.total_packets,
                        statistics.total_bytes,
                        statistics.timeline.len(),
                        statistics.omitted_endpoint_observations
                    )),
                )
                .child(
                    div()
                        .flex()
                        .gap_1()
                        .child(
                            Button::new("All Packets")
                                .size(ComponentSize::Small)
                                .secondary()
                                .when(scope == StatisticsScope::AllPackets, Button::primary)
                                .on_click({
                                    let root = root.clone();
                                    move |_, _, cx| {
                                        let _ = root.update(cx, |this, cx| {
                                            this.set_statistics_scope(StatisticsScope::AllPackets);
                                            cx.notify();
                                        });
                                    }
                                }),
                        )
                        .child(
                            Button::new("Displayed Packets")
                                .size(ComponentSize::Small)
                                .secondary()
                                .disabled(!has_displayed_statistics)
                                .when(scope == StatisticsScope::DisplayedPackets, Button::primary)
                                .on_click(move |_, _, cx| {
                                    let _ = root.update(cx, |this, cx| {
                                        this.set_statistics_scope(
                                            StatisticsScope::DisplayedPackets,
                                        );
                                        cx.notify();
                                    });
                                }),
                        ),
                ),
        )
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .gap_3()
                .child(div().min_w_0().flex_1().child(packet_rate))
                .child(div().min_w_0().flex_1().child(byte_rate)),
        )
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .gap_3()
                .child(div().min_w_0().flex_1().child(protocol_chart))
                .child(div().min_w_0().flex_1().child(packet_size_chart)),
        )
        .child(div().flex_shrink_0().child(protocol_table))
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .gap_3()
                .child(div().min_w_0().flex_1().child(endpoint_table))
                .child(div().min_w_0().flex_1().child(conversation_table)),
        )
        .into_any_element()
}

pub(super) fn downsample_timeline(
    timeline: &[nexray_analysis::stats::TimeBucket],
    maximum_points: usize,
) -> Vec<(i128, u64, u64)> {
    if maximum_points == 0 || timeline.is_empty() {
        return Vec::new();
    }
    let chunk_size = timeline.len().div_ceil(maximum_points).max(1);
    timeline
        .chunks(chunk_size)
        .map(|chunk| {
            (
                chunk[0].start_unix_nanos,
                chunk
                    .iter()
                    .fold(0_u64, |total, bucket| total.saturating_add(bucket.packets)),
                chunk
                    .iter()
                    .fold(0_u64, |total, bucket| total.saturating_add(bucket.bytes)),
            )
        })
        .collect()
}
