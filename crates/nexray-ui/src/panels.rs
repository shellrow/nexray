use super::analysis_layout::horizontal_table;
use super::live::LiveSessionModel;
use super::settings::apply_theme_preference;
use super::{NexrayRoot, PacketColumnSettings, ThemePreference, UtilityView, supported};
use gpui::IntoElement;
use gpui::prelude::FluentBuilder as _;
use gpui::{Context, ParentElement as _, Styled as _, div, px};
use guic::prelude::{
    Button, Checkbox, ComponentSize, DataColumn, DataRow, DataTable, InputNumber, Label, Select,
    SelectItem, Theme,
};
use nexray_capture::NexrayInterface;
use nexray_core::RetentionPolicy;

impl NexrayRoot {
    pub(super) fn capture_options(&self, cx: &mut Context<Self>) -> gpui::Div {
        let promiscuous_root = cx.weak_entity();
        let snapshot_root = cx.weak_entity();
        let retention_mode_root = cx.weak_entity();
        let retention_root = cx.weak_entity();
        let (retention_mode, retention_value, retention_suffix, retention_min, retention_max) =
            match self.settings_file.settings.retention {
                RetentionPolicy::Unlimited => (0, 512, "", 1, 1),
                RetentionPolicy::MaxBytes(bytes) => (1, bytes / (1024 * 1024), "MiB", 64, 8192),
                RetentionPolicy::MaxPackets(packets) => (2, packets, "packets", 1_000, 10_000_000),
            };
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(
                Checkbox::new("promiscuous-mode")
                    .focusable(self.control_focus["promiscuous"].clone())
                    .label("Promiscuous")
                    .size(ComponentSize::Small)
                    .checked(self.capture_promiscuous)
                    .disabled(!self.capture_capabilities.promiscuous_mode)
                    .on_toggle(move |value, _, cx| {
                        let _ = promiscuous_root.update(cx, |this, cx| {
                            this.capture_promiscuous = *value;
                            this.settings_file.settings.promiscuous = *value;
                            this.persist_settings();
                            cx.notify();
                        });
                    }),
            )
            .child(Label::new("Snapshot"))
            .child(
                div().w(px(166.0)).flex_shrink_0().child(
                    InputNumber::new("Application snapshot length")
                        .focusable(self.control_focus["snapshot"].clone())
                        .size(ComponentSize::Small)
                        .range(64.0, 1024.0)
                        .value(f64::from(
                            self.settings_file.settings.snapshot_length / 1024,
                        ))
                        .step(64.0)
                        .suffix("KiB")
                        .on_change(move |value, _, cx| {
                            let kib = (*value as u32).clamp(64, 1024);
                            let _ = snapshot_root.update(cx, |this, cx| {
                                this.settings_file.settings.snapshot_length = kib * 1024;
                                this.persist_settings();
                                cx.notify();
                            });
                        }),
                ),
            )
            .child(Label::new("Retention"))
            .child(
                div()
                    .text_size(px(Theme::global(cx).typography.text_sm))
                    .child(
                        Select::new("retention-mode")
                            .focusable(self.control_focus["retention-mode"].clone())
                            .accessible_label("Capture retention policy")
                            .size(ComponentSize::Small)
                            .selected(Some(retention_mode))
                            .expanded(self.retention_mode_expanded)
                            .items(vec![
                                SelectItem::new("unlimited", "Unlimited"),
                                SelectItem::new("bytes", "Maximum bytes"),
                                SelectItem::new("packets", "Maximum packets"),
                            ])
                            .on_toggle(move |expanded, _, cx| {
                                let _ = retention_mode_root.update(cx, |this, cx| {
                                    this.retention_mode_expanded = *expanded;
                                    cx.notify();
                                });
                            })
                            .on_select(cx.listener(|this, selected, _, cx| {
                                // GUIC overlay clicks must not activate controls underneath.
                                cx.stop_propagation();
                                this.settings_file.settings.retention = match selected {
                                    0 => RetentionPolicy::Unlimited,
                                    1 => RetentionPolicy::MaxBytes(512 * 1024 * 1024),
                                    2 => RetentionPolicy::MaxPackets(1_000_000),
                                    _ => return,
                                };
                                this.retention_mode_expanded = false;
                                this.persist_settings();
                                cx.notify();
                            })),
                    ),
            )
            .when(retention_mode != 0, |options| {
                options.child(
                    div()
                        .w(px(if retention_mode == 2 { 218.0 } else { 166.0 }))
                        .flex_shrink_0()
                        .child(
                            InputNumber::new("Capture retention limit")
                                .focusable(self.control_focus["retention"].clone())
                                .size(ComponentSize::Small)
                                .range(retention_min as f64, retention_max as f64)
                                .value(retention_value as f64)
                                .step(if retention_mode == 1 { 64.0 } else { 1_000.0 })
                                .suffix(retention_suffix)
                                .on_change(move |value, _, cx| {
                                    let value = (*value as u64).clamp(retention_min, retention_max);
                                    let _ = retention_root.update(cx, |this, cx| {
                                        this.settings_file.settings.retention = match retention_mode
                                        {
                                            1 => RetentionPolicy::MaxBytes(value * 1024 * 1024),
                                            2 => RetentionPolicy::MaxPackets(value),
                                            _ => RetentionPolicy::Unlimited,
                                        };
                                        this.persist_settings();
                                        cx.notify();
                                    });
                                }),
                        ),
                )
            })
    }

    pub(super) fn utility_panel(&self, view: UtilityView, cx: &mut Context<Self>) -> gpui::Div {
        let title = match view {
            UtilityView::Settings => "Settings",
            UtilityView::Diagnostics => "Diagnostics",
            UtilityView::About => "About Nexray",
            UtilityView::FilterHelp => "Display Filter Reference",
        };
        let content = match view {
            UtilityView::Settings => div()
                .flex()
                .flex_col()
                .gap_3()
                .child(Label::new("Appearance"))
                .child(
                    div().text_size(px(Theme::global(cx).typography.text_sm)).child(Select::new("theme-preference").size(ComponentSize::Small)
                        .focusable(self.control_focus["theme-preference"].clone())
                        .accessible_label("Application theme")
                        .selected(Some(match self.settings_file.settings.theme {
                            ThemePreference::Light => 0,
                            ThemePreference::Dark => 1,
                            ThemePreference::System => 2,
                        }))
                        .expanded(self.theme_expanded)
                        .items(vec![
                            SelectItem::new("light", "Light"),
                            SelectItem::new("dark", "Dark"),
                            SelectItem::new("system", "System"),
                        ])
                        .on_toggle(cx.listener(|this, expanded, _, cx| {
                            this.theme_expanded = *expanded;
                            cx.notify();
                        }))
                        .on_select(cx.listener(|this, selected, _, cx| {
                        // GUIC overlay clicks must not activate controls underneath.
                        cx.stop_propagation();
                            this.settings_file.settings.theme = match selected {
                                0 => ThemePreference::Light,
                                1 => ThemePreference::Dark,
                                2 => ThemePreference::System,
                                _ => return,
                            };
                            apply_theme_preference(this.settings_file.settings.theme, cx);
                            this.theme_expanded = false;
                            this.persist_settings();
                            cx.notify();
                        }))),
                )
                .child(Label::new("Workspace layout"))
                .child(Label::new("Inspector height"))
                .child(
                    InputNumber::new("Inspector height percent")
                        .focusable(self.control_focus["inspector"].clone())
                        .range(25.0, 70.0)
                        .value(f64::from(
                            self.settings_file.settings.inspector_height_percent,
                        ))
                        .step(1.0)
                        .suffix("%")
                        .on_change(cx.listener(|this, value: &f64, _, cx| {
                            this.settings_file.settings.inspector_height_percent =
                                (*value as u8).clamp(25, 70);
                            this.persist_settings();
                            cx.notify();
                        })),
                )
                .child(Label::new("Packet column scale"))
                .child(
                    InputNumber::new("Packet column scale percent")
                        .focusable(self.control_focus["columns"].clone())
                        .range(75.0, 175.0)
                        .value(
                            f64::from(self.settings_file.settings.packet_columns.number) * 100.0
                                / 84.0,
                        )
                        .step(5.0)
                        .suffix("%")
                        .on_change(cx.listener(|this, value: &f64, _, cx| {
                            let scale = (*value).clamp(75.0, 175.0) / 100.0;
                            let scaled = |width: f64| (width * scale).round() as u16;
                            this.settings_file.settings.packet_columns = PacketColumnSettings {
                                number: scaled(84.0),
                                time: scaled(150.0),
                                source: scaled(220.0),
                                destination: scaled(220.0),
                                protocol: scaled(110.0),
                                length: scaled(96.0),
                                ..this.settings_file.settings.packet_columns
                            };
                            this.persist_settings();
                            cx.notify();
                        })),
                )
                .child(
                    Label::new("Capture defaults")
                        .secondary("Changes are saved immediately and apply to the next capture."),
                )
                .child(self.capture_options(cx))
                .into_any_element(),
            UtilityView::Diagnostics => {
                let counters = self
                    .live_session
                    .as_ref()
                    .map(LiveSessionModel::counters)
                    .unwrap_or_default();
                let backend = format!(
                    "Live capture: {} · Layer 2: {} · Promiscuous: {} · Capture filters: {}",
                    supported(self.capture_capabilities.live_capture),
                    supported(self.capture_capabilities.layer2),
                    supported(self.capture_capabilities.promiscuous_mode),
                    supported(self.capture_capabilities.capture_filter),
                );
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(Label::new(format!(
                        "Nexray {} · {} {} · Rust application",
                        env!("CARGO_PKG_VERSION"),
                        std::env::consts::OS,
                        std::env::consts::ARCH
                    )))
                    .child(Label::new(
                        "Runtime: GUIC 0.7.0 / GPUI platform 0.7.0 · netdev 0.48 · nex 0.29",
                    ))
                    .child(Label::new(backend))
                    .child(Label::new(format!("Kernel/backend drops: {}", counters.kernel_dropped.map_or_else(|| "unavailable from the active capture API".to_owned(), |value| value.to_string()))))
                    .child(Label::new(self.live_session.as_ref().map_or_else(
                        || "No live recovery writer".to_owned(),
                        |session| session.recovery_warning.lock().clone()
                            .unwrap_or_else(|| "Recovery active or flushed · 256 MiB per-session disk limit".to_owned())
                    )))
                    .child(Label::new("Analysis limits: 65,536 conversations/endpoints · 4,096 adaptive time buckets"))
                    .child(Label::new(format!("Packets omitted from new conversations: {}", self.live_session.as_ref()
                        .map(|session| session.flows.lock().omitted_packets())
                        .or_else(|| self.session.as_ref().map(|session| session.flows.omitted_packets()))
                        .unwrap_or(0))))
                    .child(Label::new(format!(
                        "Interfaces: {} · Received: {} packets / {} bytes · Accepted: {}",
                        self.interfaces.len(),
                        counters.packets_received,
                        counters.bytes_received,
                        counters.packets_retained
                    )))
                    .child(Label::new(format!(
                        "Loss: {} queue drops · {} retention drops · {} parse failures",
                        counters.packets_dropped_queue,
                        counters.packets_dropped_retention,
                        counters.parse_failures
                    )))
                    .child(Label::new(format!(
                        "Recent errors: {}",
                        self.recent_errors.len()
                    )))
                    .children(self.recent_errors.iter().take(10).enumerate().map(
                        |(index, error)| Label::new(format!("{}. {error}", index + 1)).muted(true),
                    ))
                    .into_any_element()
            }
            UtilityView::FilterHelp => div().flex().flex_col().gap_2()
                .child(Label::new("Filter packets with protocol names, field comparisons, &&, ||, ! and parentheses."))
                .child(Label::new("Examples: tcp · udp && udp.dst_port == 53 · ip.src == 192.0.2.1 · frame.len >= 128"))
                .child(Label::new("Use quoted strings for text, true/false for flags, and decimal integers for numeric fields."))
                .child(Label::new("Summary search is independent of display filters. Missing fields do not match comparisons."))
                .child(horizontal_table("filter-reference", DataTable::new("filter-fields")
                    .columns(vec![DataColumn::new("field", "Field").width(180.0),
                        DataColumn::new("type", "Type").width(100.0),
                        DataColumn::new("meaning", "Meaning").width(500.0)])
                    .rows(nexray_filter::FIELD_REGISTRY.iter().map(|field| DataRow::new(field.name,
                        vec![field.name.to_owned(), format!("{:?}", field.value_type), field.description.to_owned()])).collect())))
                .into_any_element(),
            UtilityView::About => div()
                .flex()
                .flex_col()
                .gap_2()
                .child(Label::new(format!("Nexray {}", env!("CARGO_PKG_VERSION"))))
                .child(Label::new(
                    "A native packet capture and analysis application built in Rust.",
                ))
                .child(Label::new(
                    "Capture permissions and backend availability depend on the operating system.",
                ))
                .into_any_element(),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(Label::new(title))
                    .child(
                        Button::new("Close")
                            .size(ComponentSize::Small)
                            .secondary()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.workspace_focus.focus(window, cx);
                                this.utility_view = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(content)
    }
    pub(super) fn refresh_interfaces(&mut self) {
        self.interfaces = self.services.interfaces.discover();
        if self.selected_adapter().is_none() {
            self.selected_interface = None;
        }
    }

    pub(super) fn selected_adapter(&self) -> Option<&NexrayInterface> {
        self.interfaces
            .iter()
            .find(|interface| Some(interface.name.as_ref()) == self.selected_interface.as_deref())
    }

    pub(super) fn interface_rows(&self) -> Vec<DataRow> {
        self.interfaces
            .iter()
            .map(|interface| {
                let name = interface
                    .friendly_name
                    .as_deref()
                    .unwrap_or(&interface.name);
                let address_values = interface
                    .addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                let primary_address = address_values
                    .iter()
                    .find(|address| !address.contains(':'))
                    .or_else(|| address_values.first());
                let addresses = primary_address.map_or_else(
                    || "—".to_owned(),
                    |primary| {
                        let remaining = address_values.len().saturating_sub(1);
                        if remaining == 0 {
                            primary.clone()
                        } else {
                            format!("{primary} (+{remaining} more)")
                        }
                    },
                );
                DataRow::new(
                    interface.name.to_string(),
                    vec![
                        name.to_string(),
                        if interface.capture_unavailable_reason.is_some() {
                            "Unavailable".to_owned()
                        } else {
                            format!("{:?}", interface.oper_state)
                        },
                        if interface.is_default {
                            "Default".to_owned()
                        } else {
                            String::new()
                        },
                        addresses,
                        interface.mac_addr.as_deref().unwrap_or("—").to_owned(),
                        interface
                            .mtu
                            .map_or_else(|| "—".to_owned(), |value| value.to_string()),
                    ],
                )
                .selected(self.selected_interface.as_deref() == Some(interface.name.as_ref()))
            })
            .collect()
    }
}
