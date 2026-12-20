use super::analysis_layout::{TABLE_HEADER_HEIGHT, TABLE_ROW_HEIGHT};
use super::workspace::{MONO, fitted_columns, selection_color};
use super::{
    CaptureSessionViewState, NexrayRoot, PacketColumn, PacketColumnSettings, TimeDisplayMode,
};
use chrono::{DateTime, Local, Utc};
use gpui::IntoElement;
use gpui::prelude::FluentBuilder as _;
use gpui::{
    AnyElement, InteractiveElement as _, KeyDownEvent, ParentElement as _, ScrollDelta,
    ScrollWheelEvent, StatefulInteractiveElement as _, Styled as _, WeakEntity, div, px,
};
use guic::core::{AccessibilityElementExt as _, AccessibilityProps, Role};
use guic::prelude::{Label, Separator, Theme, VirtualList};
use nexray_core::{CancellationToken, PacketId, PacketParseStatus, PacketRecord};
use nexray_file::CaptureFileError;
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) struct PacketTableRow {
    pub(super) id: PacketId,
    pub(super) timestamp_unix_nanos: i128,
    pub(super) cells: [String; 7],
    pub(super) semantic: PacketRowSemantic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SearchDirection {
    Previous,
    Next,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SummarySearchMatch {
    pub(super) packet_id: PacketId,
    pub(super) row_index: usize,
    pub(super) match_ordinal: usize,
    pub(super) match_count: usize,
}

pub(super) fn find_summary_match(
    rows: &VecDeque<PacketTableRow>,
    query: &str,
    selected: Option<PacketId>,
    direction: SearchDirection,
) -> Option<SummarySearchMatch> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return None;
    }
    let matches = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            row.cells
                .iter()
                .any(|cell| cell.to_lowercase().contains(&query))
        })
        .map(|(row_index, row)| (row_index, row.id))
        .collect::<Vec<_>>();
    if matches.is_empty() {
        return None;
    }

    let selected_index =
        selected.and_then(|packet_id| rows.iter().position(|candidate| candidate.id == packet_id));
    let match_index = match direction {
        SearchDirection::Next => selected_index
            .and_then(|selected_index| {
                matches
                    .iter()
                    .position(|(row_index, _)| *row_index > selected_index)
            })
            .unwrap_or(0),
        SearchDirection::Previous => selected_index
            .and_then(|selected_index| {
                matches
                    .iter()
                    .rposition(|(row_index, _)| *row_index < selected_index)
            })
            .unwrap_or(matches.len() - 1),
    };
    let (row_index, packet_id) = matches[match_index];
    Some(SummarySearchMatch {
        packet_id,
        row_index,
        match_ordinal: match_index + 1,
        match_count: matches.len(),
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum PacketRowSemantic {
    #[default]
    Normal,
    Tcp,
    Udp,
    Malformed,
    Reset,
    Discovery,
    Control,
}

impl PacketTableRow {
    pub(super) fn from_packet(packet: &PacketRecord, capture_start: i128) -> Self {
        Self::from_packet_with_time(packet, capture_start, None, TimeDisplayMode::Relative)
    }

    pub(super) fn from_packet_with_time(
        packet: &PacketRecord,
        capture_start: i128,
        previous: Option<i128>,
        mode: TimeDisplayMode,
    ) -> Self {
        Self {
            id: packet.id,
            timestamp_unix_nanos: packet.timestamp.unix_nanos,
            cells: [
                packet.id.to_string(),
                format_packet_time(packet.timestamp.unix_nanos, capture_start, previous, mode),
                packet.summary.source.to_string(),
                packet.summary.destination.to_string(),
                packet.summary.protocol.display_name().to_owned(),
                packet.original_len.to_string(),
                packet.summary.info.to_string(),
            ],
            semantic: packet_row_semantic(packet),
        }
    }
}

pub(super) fn packet_row_semantic(packet: &PacketRecord) -> PacketRowSemantic {
    if matches!(
        packet.parse_status,
        PacketParseStatus::Malformed(_) | PacketParseStatus::Truncated(_)
    ) {
        PacketRowSemantic::Malformed
    } else if packet.summary.tcp_flags.is_some_and(|flags| flags.rst) {
        PacketRowSemantic::Reset
    } else if matches!(
        packet.summary.protocol,
        nexray_core::ProtocolId::Dns | nexray_core::ProtocolId::Dhcp | nexray_core::ProtocolId::Arp
    ) {
        PacketRowSemantic::Discovery
    } else if matches!(
        packet.summary.protocol,
        nexray_core::ProtocolId::Icmp
            | nexray_core::ProtocolId::Icmpv6
            | nexray_core::ProtocolId::Ndp
    ) {
        PacketRowSemantic::Control
    } else {
        match packet.summary.protocol {
            nexray_core::ProtocolId::Tcp => PacketRowSemantic::Tcp,
            nexray_core::ProtocolId::Udp => PacketRowSemantic::Udp,
            _ => PacketRowSemantic::Normal,
        }
    }
}

fn packet_row_background(semantic: PacketRowSemantic, theme: &Theme) -> gpui::Hsla {
    match semantic {
        PacketRowSemantic::Normal => theme.background(),
        PacketRowSemantic::Tcp => gpui::Hsla::from(gpui::rgb(0x8873ec)).opacity(0.115),
        PacketRowSemantic::Udp => gpui::Hsla::from(gpui::rgb(0x289cbd)).opacity(0.115),
        PacketRowSemantic::Malformed => theme.danger().opacity(0.18),
        PacketRowSemantic::Reset => theme.warning().opacity(0.18),
        PacketRowSemantic::Discovery => theme.success().opacity(0.15),
        PacketRowSemantic::Control => gpui::Hsla::from(gpui::rgb(0xd96cbe)).opacity(0.16),
    }
}

pub(super) fn packet_rows_from_records(records: &[PacketRecord]) -> VecDeque<PacketTableRow> {
    let capture_start = records
        .first()
        .map_or(0, |packet| packet.timestamp.unix_nanos);
    records
        .iter()
        .map(|packet| PacketTableRow::from_packet(packet, capture_start))
        .collect()
}

pub(super) fn append_bounded_preview(
    rows: &mut VecDeque<PacketTableRow>,
    packet: &PacketRecord,
    capture_start: i128,
    limit: usize,
) {
    if limit == 0 {
        return;
    }
    while rows.len() >= limit {
        rows.pop_front();
    }
    rows.push_back(PacketTableRow::from_packet(packet, capture_start));
}

/// Extracts the default packet-table text projection for performance testing.
pub fn extract_packet_table_cells(records: &[PacketRecord]) -> Vec<[String; 7]> {
    packet_rows_from_records(records)
        .into_iter()
        .map(|row| row.cells)
        .collect()
}

pub(super) fn packet_rows_with_time<'a>(
    records: impl IntoIterator<Item = &'a PacketRecord>,
    capture_start: i128,
    mode: TimeDisplayMode,
) -> VecDeque<PacketTableRow> {
    let mut previous = None;
    records
        .into_iter()
        .map(|packet| {
            let row = PacketTableRow::from_packet_with_time(packet, capture_start, previous, mode);
            previous = Some(packet.timestamp.unix_nanos);
            row
        })
        .collect()
}

// Imported rows are already in capture order. Changing their time column
// does not require cloning the entire packet store or rebuilding the other cells.
pub(super) fn set_import_time_mode(
    rows: &RwLock<VecDeque<PacketTableRow>>,
    mode: TimeDisplayMode,
    cancellation: &CancellationToken,
) -> Result<(), CaptureFileError> {
    if mode == TimeDisplayMode::Relative {
        return Ok(());
    }
    let mut previous = None;
    for row in rows.write().iter_mut() {
        if cancellation.is_cancelled() {
            return Err(CaptureFileError::Cancelled);
        }
        row.cells[PacketColumn::Time.index()] =
            format_packet_time(row.timestamp_unix_nanos, 0, previous, mode);
        previous = Some(row.timestamp_unix_nanos);
    }
    Ok(())
}

pub(super) fn format_relative_time(nanos: i128) -> String {
    let negative = nanos < 0;
    let magnitude = nanos.checked_abs().unwrap_or(i128::MAX);
    let seconds = magnitude / 1_000_000_000;
    let micros = (magnitude % 1_000_000_000) / 1_000;
    if negative {
        format!("-{seconds}.{micros:06}")
    } else {
        format!("{seconds}.{micros:06}")
    }
}

pub(super) fn columns_for_time(
    mut columns: PacketColumnSettings,
    mode: TimeDisplayMode,
) -> PacketColumnSettings {
    if matches!(mode, TimeDisplayMode::Local | TimeDisplayMode::Utc) {
        columns.time = columns.time.max(310);
    }
    columns
}

pub(super) fn format_packet_time(
    unix_nanos: i128,
    capture_start: i128,
    previous: Option<i128>,
    mode: TimeDisplayMode,
) -> String {
    match mode {
        TimeDisplayMode::Relative => format_relative_time(unix_nanos - capture_start),
        TimeDisplayMode::Delta => {
            format_relative_time(previous.map_or(0, |value| unix_nanos - value))
        }
        TimeDisplayMode::Local => format_absolute_time(unix_nanos, false),
        TimeDisplayMode::Utc => format_absolute_time(unix_nanos, true),
    }
}

fn format_absolute_time(unix_nanos: i128, utc: bool) -> String {
    let seconds = unix_nanos.div_euclid(1_000_000_000);
    let nanoseconds = unix_nanos.rem_euclid(1_000_000_000) as u32;
    let Ok(seconds) = i64::try_from(seconds) else {
        return format!("{unix_nanos} ns");
    };
    let Some(timestamp) = DateTime::<Utc>::from_timestamp(seconds, nanoseconds) else {
        return format!("{unix_nanos} ns");
    };
    if utc {
        timestamp.format("%Y-%m-%d %H:%M:%S%.6f UTC").to_string()
    } else {
        timestamp
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S%.6f %:z")
            .to_string()
    }
}

pub(super) fn packet_table(
    rows: Arc<RwLock<VecDeque<PacketTableRow>>>,
    view: &CaptureSessionViewState,
    root: WeakEntity<NexrayRoot>,
    theme: Theme,
    list_height: f32,
    controls: &NexrayRoot,
    width: f32,
) -> AnyElement {
    let settings = &controls.settings_file.settings;
    let columns = fitted_columns(settings.packet_columns, settings.time_display_mode, width);
    let colorization = settings.protocol_colorization;
    let selected_packets = view.selected_packets.clone();
    let minimum_width = columns
        .order
        .iter()
        .filter(|column| columns.visible[column.index()])
        .map(|column| columns.width(*column).map_or(180.0, f32::from))
        .sum::<f32>();
    let empty_message = if view.applied_filter.is_some() {
        "No packets match the display filter. Clear or edit the filter."
    } else {
        "No packets captured yet."
    };
    let header = div()
        .w_full()
        .h(px(TABLE_HEADER_HEIGHT))
        .flex()
        .items_center()
        .bg(theme.muted())
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .children(
            columns
                .order
                .into_iter()
                .filter(|column| columns.visible[column.index()])
                .map(|column| {
                    packet_column_cell(column.label(), column, columns)
                        .when(column != PacketColumn::Info, |cell| {
                            cell.border_r_1().border_color(theme.border())
                        })
                }),
        );
    let row_count = rows.read().len();
    let list_theme = theme.clone();
    let keyboard_root = root.clone();
    let wheel_root = root.clone();
    let list = VirtualList::new("packet-virtual-list", row_count, move |range, _, _| {
        range
            .filter_map(|index| rows.read().get(index).cloned().map(|row| (index, row)))
            .map(|(index, row)| {
                let entity = root.clone();
                let row_id = row.id;
                let selected = selected_packets.contains(&row_id);
                div()
                    .id(("packet-row", row_id.0))
                    .accessibility(
                        AccessibilityProps::new(Role::Row)
                            .label(row.cells.join(" · "))
                            .selected(selected),
                    )
                    .w_full()
                    .h(px(TABLE_ROW_HEIGHT))
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .font_family(MONO)
                    .text_size(px(12.5))
                    .when(selected, |row| row.text_color(gpui::rgb(0xffffff)))
                    .when(!selected, |row| {
                        row.hover(|style| style.bg(list_theme.primary().opacity(0.21)))
                    })
                    .bg(if selected {
                        selection_color()
                    } else if colorization && row.semantic != PacketRowSemantic::Normal {
                        packet_row_background(row.semantic, &list_theme)
                    } else if index % 2 == 1 {
                        list_theme.secondary().opacity(0.05)
                    } else {
                        list_theme.background()
                    })
                    .cursor_pointer()
                    .on_click(move |event, window, cx| {
                        let modifiers = event.modifiers();
                        let _ = entity.update(cx, |this, cx| {
                            this.control_focus["packets"].focus(window, cx);
                            this.select_packet_with_intent(
                                row_id,
                                modifiers.shift,
                                modifiers.platform || modifiers.control,
                            );
                            cx.notify();
                        });
                    })
                    .children(
                        columns
                            .order
                            .into_iter()
                            .filter(|column| columns.visible[column.index()])
                            .map(|column| {
                                packet_column_cell(
                                    row.cells[column.index()].clone(),
                                    column,
                                    columns,
                                )
                            }),
                    )
                    .into_any_element()
            })
            .collect()
    })
    .height(px(list_height))
    .item_height(px(TABLE_ROW_HEIGHT))
    .track_scroll(controls.packet_scroll.clone());
    let page = ((list_height / TABLE_ROW_HEIGHT) as usize)
        .saturating_sub(1)
        .max(1);
    div()
        .id("packet-table")
        .debug_selector(|| "packet-table".to_owned())
        .accessibility(AccessibilityProps::new(Role::Table).label("Captured packets"))
        .track_focus(&controls.control_focus["packets"])
        .key_context("NexrayPacketTable")
        .on_key_down(move |event: &KeyDownEvent, _, cx| {
            if matches!(
                event.keystroke.key.as_str(),
                "up" | "down" | "home" | "end" | "pageup" | "pagedown"
            ) && keyboard_root
                .update(cx, |this, cx| {
                    let handled = this.navigate_packet(
                        &event.keystroke.key,
                        event.keystroke.modifiers.shift,
                        page,
                    );
                    if handled {
                        cx.notify();
                    }
                    handled
                })
                .unwrap_or(false)
            {
                cx.stop_propagation();
            }
        })
        .on_scroll_wheel(move |event: &ScrollWheelEvent, _, cx| {
            let upward = match event.delta {
                ScrollDelta::Lines(point) => point.y > 0.0,
                ScrollDelta::Pixels(point) => point.y > px(0.0),
            };
            if upward {
                let _ = wheel_root.update(cx, |this, cx| {
                    this.pause_follow_mode();
                    cx.notify();
                });
            }
        })
        .w_full()
        .flex_shrink_0()
        .rounded(px(theme.radius.lg))
        .border_1()
        .border_color(theme.border())
        .overflow_hidden()
        .child(
            div()
                .id("packet-horizontal-scroll")
                .min_w_0()
                .w_full()
                .overflow_x_scroll()
                .restrict_scroll_to_axis()
                .child(
                    div()
                        .w(px(minimum_width))
                        .min_w_full()
                        .child(header)
                        .child(Separator::new())
                        .child(if row_count == 0 {
                            div()
                                .h(px(list_height))
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(Label::new(empty_message).muted(true))
                                .into_any_element()
                        } else {
                            list.into_any_element()
                        }),
                ),
        )
        .into_any_element()
}

fn fixed_packet_cell(value: impl Into<gpui::SharedString>, width: f32) -> gpui::Div {
    div()
        .w(px(width))
        .flex_shrink_0()
        .min_w_0()
        .overflow_hidden()
        .whitespace_nowrap()
        .text_ellipsis()
        .px_2()
        .child(value.into())
}

fn flexible_packet_cell(value: impl Into<gpui::SharedString>) -> gpui::Div {
    div()
        .min_w_0()
        .flex_1()
        .overflow_hidden()
        .whitespace_nowrap()
        .text_ellipsis()
        .px_2()
        .child(value.into())
}

fn packet_column_cell(
    value: impl Into<gpui::SharedString>,
    column: PacketColumn,
    settings: PacketColumnSettings,
) -> gpui::Div {
    let value = value.into();
    match settings.width(column) {
        Some(width) => fixed_packet_cell(value, f32::from(width)).when(
            matches!(
                column,
                PacketColumn::Number | PacketColumn::Time | PacketColumn::Length
            ),
            |cell| cell.text_right(),
        ),
        None => flexible_packet_cell(value),
    }
}
