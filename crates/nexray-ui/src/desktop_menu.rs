//! In-window presentation of the same commands used by the macOS menu bar.

use super::*;
use gpui::{FocusHandle, OwnedMenuItem};
use guic::components::{Menu, MenuItem};
use guic::core::{OverlayPriority, overlay_portal};

pub(super) struct DesktopMenu {
    open: Option<usize>,
    highlighted: Option<usize>,
    focus: FocusHandle,
    triggers: Vec<FocusHandle>,
}

impl DesktopMenu {
    pub(super) fn first_trigger(&self) -> Option<&FocusHandle> {
        self.triggers.first()
    }
    pub(super) fn new(cx: &mut Context<NexrayRoot>) -> Self {
        Self {
            open: None,
            highlighted: None,
            focus: cx.focus_handle(),
            triggers: cx
                .get_menus()
                .unwrap_or_default()
                .iter()
                .map(|_| cx.focus_handle().tab_stop(true))
                .collect(),
        }
    }
}

impl NexrayRoot {
    #[cfg(target_os = "windows")]
    fn open_desktop_menu(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.desktop_menu.open = Some(index);
        self.desktop_menu.highlighted = None;
        window.focus(&self.desktop_menu.focus, cx);
        cx.notify();
    }

    #[cfg(target_os = "windows")]
    fn open_desktop_menu_from_keyboard(
        &mut self,
        index: usize,
        last: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_desktop_menu(index, window, cx);
        if let Some(menu) = cx.get_menus().unwrap_or_default().get(index) {
            let mut enabled = menu
                .items
                .iter()
                .filter(|item| {
                    matches!(
                        item,
                        OwnedMenuItem::Action { .. } | OwnedMenuItem::Separator
                    )
                })
                .enumerate()
                .filter_map(|(index, item)| {
                    matches!(
                        item,
                        OwnedMenuItem::Action {
                            disabled: false,
                            ..
                        }
                    )
                    .then_some(index)
                });
            self.desktop_menu.highlighted = if last { enabled.last() } else { enabled.next() };
        }
    }

    fn close_desktop_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(index) = self.desktop_menu.open.take()
            && let Some(focus) = self.desktop_menu.triggers.get(index)
        {
            window.focus(focus, cx);
        }
        self.desktop_menu.highlighted = None;
        cx.notify();
    }

    pub(super) fn render_desktop_menu(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut bar = div().flex().items_center().gap_1().flex_shrink_0();
        #[cfg(target_os = "windows")]
        {
            bar = bar.h_full().gap_0();
        }
        for (index, menu) in cx.get_menus().unwrap_or_default().into_iter().enumerate() {
            let Some(focus) = self.desktop_menu.triggers.get(index) else {
                continue;
            };
            #[cfg(not(target_os = "windows"))]
            let trigger = Button::new(menu.name.clone())
                .id(format!("desktop-menu-{index}"))
                .size(ComponentSize::Small)
                .secondary()
                .focusable(focus.clone())
                .disabled(menu.disabled)
                .on_click(cx.listener(move |this, _, window, cx| {
                    if this.desktop_menu.open == Some(index) {
                        this.close_desktop_menu(window, cx);
                    } else {
                        this.desktop_menu.open = Some(index);
                        this.desktop_menu.highlighted = None;
                        window.focus(&this.desktop_menu.focus, cx);
                        cx.notify();
                    }
                }));
            #[cfg(target_os = "windows")]
            let trigger = {
                let theme = Theme::global(cx);
                let hover = theme.secondary();
                let ring = theme.ring();
                div()
                    .id(format!("desktop-menu-{index}"))
                    .accessibility(
                        AccessibilityProps::new(Role::MenuItem)
                            .label(menu.name.clone())
                            .expanded(self.desktop_menu.open == Some(index))
                            .disabled(menu.disabled),
                    )
                    .track_focus(focus)
                    .h_full()
                    .px(px(10.0))
                    .flex()
                    .items_center()
                    .text_size(px(12.0))
                    .cursor_default()
                    .when(self.desktop_menu.open == Some(index), |trigger| {
                        trigger.bg(hover)
                    })
                    .focus_visible(move |style| style.bg(ring.opacity(0.25)))
                    .when(!menu.disabled, |trigger| {
                        trigger
                            .hover(move |style| style.bg(hover))
                            .on_hover(cx.listener(move |this, hovered, window, cx| {
                                if *hovered
                                    && this.desktop_menu.open.is_some()
                                    && this.desktop_menu.open != Some(index)
                                {
                                    this.open_desktop_menu(index, window, cx);
                                }
                            }))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if this.desktop_menu.open == Some(index) {
                                    this.close_desktop_menu(window, cx);
                                } else {
                                    this.open_desktop_menu(index, window, cx);
                                }
                                cx.stop_propagation();
                            }))
                            .on_key_down(cx.listener(
                                move |this, event: &KeyDownEvent, window, cx| {
                                    if matches!(
                                        event.keystroke.key.as_str(),
                                        "down" | "up" | "enter" | "space"
                                    ) {
                                        this.open_desktop_menu_from_keyboard(
                                            index,
                                            event.keystroke.key == "up",
                                            window,
                                            cx,
                                        );
                                        cx.stop_propagation();
                                    }
                                },
                            ))
                    })
                    .child(menu.name.clone())
            };
            let mut anchor = div()
                .id(format!("desktop-menu-anchor-{index}"))
                .relative()
                .flex_shrink_0()
                .child(trigger);
            #[cfg(target_os = "windows")]
            {
                anchor = anchor.h_full().on_key_down(cx.listener(
                    move |this, event: &KeyDownEvent, window, cx| {
                        let direction = match event.keystroke.key.as_str() {
                            "left" => -1,
                            "right" => 1,
                            "escape" => {
                                this.desktop_menu.open = None;
                                this.desktop_menu.highlighted = None;
                                window.focus(&this.workspace_focus, cx);
                                cx.notify();
                                cx.stop_propagation();
                                return;
                            }
                            _ => return,
                        };
                        let menus = cx.get_menus().unwrap_or_default();
                        for offset in 1..=menus.len() {
                            let next = (index as isize + direction * offset as isize)
                                .rem_euclid(menus.len() as isize)
                                as usize;
                            if !menus[next].disabled {
                                if this.desktop_menu.open.is_some() {
                                    this.open_desktop_menu_from_keyboard(next, false, window, cx);
                                } else if let Some(focus) = this.desktop_menu.triggers.get(next) {
                                    window.focus(focus, cx);
                                }
                                break;
                            }
                        }
                        cx.stop_propagation();
                    },
                ));
            }
            if self.desktop_menu.open == Some(index) {
                let items = menu
                    .items
                    .iter()
                    .enumerate()
                    .filter_map(|(item_index, item)| {
                        match item {
                            OwnedMenuItem::Action { name, disabled, .. } => Some(
                                MenuItem::new(item_index.to_string(), name.clone())
                                    .disabled(*disabled),
                            ),
                            OwnedMenuItem::Separator => Some(MenuItem::separator()),
                            // OS-managed menus are only meaningful on macOS.
                            _ => None,
                        }
                    })
                    .collect();
                let surface = Menu::new("desktop-command-menu")
                    .items(items)
                    .min_width(240.0)
                    .focusable(self.desktop_menu.focus.clone())
                    .restore_focus(false)
                    .active_index(self.desktop_menu.highlighted)
                    .on_highlight(cx.listener(|this, selected, _, cx| {
                        this.desktop_menu.highlighted = Some(*selected);
                        cx.notify();
                    }))
                    .on_close({
                        let root = cx.weak_entity();
                        move |window, cx| {
                            let _ = root.update(cx, |this, cx| this.close_desktop_menu(window, cx));
                        }
                    })
                    .on_activate(
                        cx.listener(move |this, id: &gpui::SharedString, window, cx| {
                            this.close_desktop_menu(window, cx);
                            if let Ok(item_index) = id.parse::<usize>()
                                && let Some(OwnedMenuItem::Action {
                                    action,
                                    disabled: false,
                                    ..
                                }) = menu.items.get(item_index)
                            {
                                window.dispatch_action(action.boxed_clone(), cx);
                            }
                        }),
                    );
                anchor = anchor.child(overlay_portal(
                    div()
                        .id("desktop-command-surface")
                        .absolute()
                        .top_full()
                        .left_0()
                        .on_mouse_down_out(cx.listener(|this, _, window, cx| {
                            this.close_desktop_menu(window, cx);
                            #[cfg(target_os = "windows")]
                            cx.stop_propagation();
                        }))
                        .child(surface),
                    OverlayPriority::FLOATING,
                ));
            }
            bar = bar.child(anchor);
        }
        bar
    }
}
