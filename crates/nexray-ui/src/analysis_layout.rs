//! Layout adapters for tables and charts in the available workspace area.

use gpui::prelude::FluentBuilder as _;
use gpui::{
    AnyElement, App, FocusHandle, InteractiveElement as _, IntoElement, ParentElement as _,
    RenderOnce, SharedString, StatefulInteractiveElement as _, Styled as _, Window, div, px,
};
use guic::components::{DataTableNavigation, DataTableNavigationOutcome};
use guic::core::{AccessibilityElementExt as _, AccessibilityProps, Role};
use guic::prelude::{
    BarChart, ChartDataset, ChartOptions, ChartPoint, DataColumn, DataRow, DataTable, Label,
    LineChart, Theme,
};
use std::rc::Rc;

pub(super) const TABLE_ROW_HEIGHT: f32 = 22.0;
pub(super) const TABLE_HEADER_HEIGHT: f32 = 30.0;

type RowHandler = Rc<dyn Fn(&SharedString, &mut Window, &mut App)>;

/// Match the packet table's density without GUIC DataTable's fixed cell padding.
#[derive(IntoElement)]
pub(super) struct CompactTable {
    id: &'static str,
    columns: Vec<DataColumn>,
    rows: Vec<DataRow>,
    scrollable: bool,
    focus_handle: Option<FocusHandle>,
    empty_message: SharedString,
    on_row_select: Option<RowHandler>,
}

impl CompactTable {
    pub(super) fn new(id: &'static str, columns: Vec<DataColumn>, rows: Vec<DataRow>) -> Self {
        Self {
            id,
            columns,
            rows,
            scrollable: false,
            focus_handle: None,
            empty_message: "No rows available".into(),
            on_row_select: None,
        }
    }

    pub(super) fn scrollable(mut self) -> Self {
        self.scrollable = true;
        self
    }

    pub(super) fn focusable(mut self, focus_handle: FocusHandle) -> Self {
        self.focus_handle = Some(focus_handle);
        self
    }

    pub(super) fn empty_message(mut self, message: impl Into<SharedString>) -> Self {
        self.empty_message = message.into();
        self
    }

    pub(super) fn on_row_select(
        mut self,
        handler: impl Fn(&SharedString, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_row_select = Some(Rc::new(handler));
        self
    }
}

impl RenderOnce for CompactTable {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let scroll = window
            .use_keyed_state(format!("{}-vertical-scroll", self.id), cx, |_, _| {
                gpui::ScrollHandle::new()
            })
            .read(cx)
            .clone();
        let theme = Theme::global(cx);
        let columns = DataTable::new(self.id)
            .columns(self.columns)
            .visible_column_models();
        let width = columns
            .iter()
            .map(|column| column.width().unwrap_or(column.min_width()))
            .sum::<f32>();
        let keyboard = self.focus_handle.as_ref().and_then(|_| {
            self.on_row_select.as_ref().map(|handler| {
                (
                    DataTable::new(self.id).rows(self.rows.clone()),
                    handler.clone(),
                )
            })
        });
        let cell = |value: SharedString, index: usize| {
            let column = &columns[index];
            div()
                .id(format!("{}-cell-{index}", self.id))
                .accessibility(
                    AccessibilityProps::new(Role::Cell)
                        .label(format!("{}: {value}", column.title())),
                )
                .aria_column_index(index)
                .w(px(column.width().unwrap_or(column.min_width())))
                .flex_shrink_0()
                .px_2()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .child(value)
        };
        let header = div()
            .w_full()
            .h(px(TABLE_HEADER_HEIGHT))
            .flex_shrink_0()
            .flex()
            .items_center()
            .border_b_1()
            .border_color(theme.border())
            .bg(theme.muted())
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .children(
                columns
                    .iter()
                    .enumerate()
                    .map(|(index, column)| cell(column.title().clone(), index)),
            );
        let height = TABLE_HEADER_HEIGHT
            + 2.0
            + if self.rows.is_empty() {
                120.0
            } else {
                self.rows.len() as f32 * TABLE_ROW_HEIGHT
            };
        let table = div()
            .when(self.scrollable, |table| table.h_full().flex().flex_col())
            .w_full()
            .min_w(px(width + 2.0))
            .rounded(px(theme.radius.lg))
            .border_1()
            .border_color(theme.border())
            .overflow_hidden()
            .text_size(px(
                (theme.typography.text_sm + theme.typography.text_md) / 2.0
            ))
            .line_height(px(20.0))
            .child(header);
        let mut body = div()
            .id(format!("{}-rows", self.id))
            .when(self.scrollable, |body| {
                body.flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .restrict_scroll_to_axis()
                    .track_scroll(&scroll)
            });
        if self.rows.is_empty() {
            body = body.child(
                div()
                    .h(px(120.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(Label::new(self.empty_message).muted(true)),
            );
        }
        for (index, row) in self.rows.into_iter().enumerate() {
            let mut row_view = div()
                .id(row.id().clone())
                .accessibility(
                    AccessibilityProps::new(Role::Row)
                        .selected(row.is_selected())
                        .label(
                            row.cells()
                                .iter()
                                .map(|cell| cell.as_ref())
                                .collect::<Vec<_>>()
                                .join(" · "),
                        ),
                )
                .aria_row_index(index)
                .w_full()
                .h(px(TABLE_ROW_HEIGHT))
                .flex()
                .items_center()
                .overflow_hidden()
                .border_b_1()
                .border_color(theme.border().opacity(0.55))
                .bg(if row.is_selected() {
                    super::selection_color()
                } else if index % 2 == 1 {
                    theme.secondary().opacity(0.05)
                } else {
                    theme.background()
                })
                .when(row.is_selected(), |row| row.text_color(gpui::rgb(0xffffff)))
                .children(
                    row.cells()
                        .iter()
                        .enumerate()
                        .take(columns.len())
                        .map(|(index, value)| cell(value.clone(), index)),
                );
            if let Some(handler) = &self.on_row_select {
                let click_handler = handler.clone();
                let key_handler = handler.clone();
                let click_id = row.id().clone();
                let key_id = click_id.clone();
                let focus = self.focus_handle.clone();
                let hover = theme.primary().opacity(0.16);
                row_view = row_view
                    .when(!row.is_selected(), |row| {
                        row.hover(move |style| style.bg(hover))
                    })
                    .when(self.focus_handle.is_none(), |row| row.tab_index(0))
                    .cursor_pointer()
                    .on_click(move |_, window, cx| {
                        if let Some(focus) = &focus {
                            focus.focus(window, cx);
                        }
                        click_handler(&click_id, window, cx);
                    })
                    .on_key_down(move |event, window, cx| {
                        if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                            key_handler(&key_id, window, cx);
                            cx.stop_propagation();
                        }
                    });
            }
            body = body.child(row_view);
        }
        div()
            .id(self.id)
            .accessibility(AccessibilityProps::new(Role::Table).label(self.id.replace('-', " ")))
            .w_full()
            .min_w_0()
            .overflow_x_scroll()
            .restrict_scroll_to_axis()
            .when(self.scrollable, |table| {
                table.flex_1().min_h_0().max_h(px(height))
            })
            .when_some(self.focus_handle, |table, focus| table.track_focus(&focus))
            .when_some(keyboard, |table, (model, handler)| {
                table.on_key_down(move |event, window, cx| {
                    let navigation = match event.keystroke.key.as_str() {
                        "up" => DataTableNavigation::Up,
                        "down" => DataTableNavigation::Down,
                        "home" => DataTableNavigation::Home,
                        "end" => DataTableNavigation::End,
                        "pageup" => DataTableNavigation::PageUp,
                        "pagedown" => DataTableNavigation::PageDown,
                        _ => return,
                    };
                    let target = if let Some(current) = model.selected_row_id() {
                        match model.navigation_outcome(&current, navigation) {
                            DataTableNavigationOutcome::Select(id) => Some(id),
                            DataTableNavigationOutcome::Noop => None,
                        }
                    } else {
                        let ids = model.visible_row_ids();
                        if matches!(
                            navigation,
                            DataTableNavigation::Up
                                | DataTableNavigation::End
                                | DataTableNavigation::PageUp
                        ) {
                            ids.last().cloned()
                        } else {
                            ids.first().cloned()
                        }
                    };
                    if let Some(id) = target {
                        if let Some(index) =
                            model.visible_row_ids().iter().position(|row| row == &id)
                        {
                            scroll.scroll_to_item(index);
                        }
                        handler(&id, window, cx);
                    }
                    cx.stop_propagation();
                })
            })
            .child(table.child(body))
    }
}

pub(super) fn horizontal_table(id: &'static str, table: DataTable) -> gpui::Stateful<gpui::Div> {
    let width = table
        .visible_column_models()
        .iter()
        .map(|column| column.width().unwrap_or(column.min_width()))
        .sum::<f32>()
        + 2.0;
    div()
        .id(id)
        .accessibility(AccessibilityProps::new(Role::Table).label(id.replace('-', " ")))
        .min_w_0()
        .w_full()
        .overflow_x_scroll()
        .restrict_scroll_to_axis()
        .child(
            div()
                .min_w(px(width))
                .w_full()
                .child(table.render_cell(|cell| {
                    div()
                        .id(format!("cell-{}-{}", cell.row_id(), cell.column_id()))
                        .accessibility(
                            AccessibilityProps::new(Role::Cell)
                                .label(format!("{}: {}", cell.column_id(), cell.value()))
                                .selected(cell.is_selected()),
                        )
                        .aria_row_index(cell.row_index())
                        .aria_column_index(cell.column_index())
                        .min_w_0()
                        .w_full()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(cell.value().clone())
                        .into_any_element()
                })),
        )
}

pub(super) fn statistics_chart(
    id: &'static str,
    title: &'static str,
    bars: bool,
    points: Vec<ChartPoint>,
) -> AnyElement {
    let options = ChartOptions::default()
        .title(title)
        .height(190.0)
        .legend(false);
    let options = if bars {
        options.max_domain_labels(points.len())
    } else {
        options
    };
    let datasets = vec![ChartDataset::new(id, title).points(points)];
    let chart = if bars {
        BarChart::new(id)
            .options(options)
            .datasets(datasets)
            .into_any_element()
    } else {
        LineChart::new(id)
            .options(options)
            .datasets(datasets)
            .into_any_element()
    };
    div()
        .w_full()
        .flex_shrink_0()
        .child(chart)
        .into_any_element()
}
