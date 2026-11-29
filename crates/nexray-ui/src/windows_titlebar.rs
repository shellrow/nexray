//! Windows caption chrome with native hit testing and an integrated application menu.

use super::*;
use gpui::WindowControlArea;

pub(super) const TITLEBAR_HEIGHT: f32 = 32.0;

static APP_ICON: std::sync::LazyLock<Arc<gpui::Image>> = std::sync::LazyLock::new(|| {
    Arc::new(gpui::Image::from_bytes(
        gpui::ImageFormat::Png,
        include_bytes!("../../../packaging/icons/nexray.png").to_vec(),
    ))
});

impl NexrayRoot {
    pub(super) fn render_windows_titlebar(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let theme = Theme::global(cx);
        let foreground = if window.is_window_active() {
            theme.foreground()
        } else {
            theme.muted_foreground()
        };
        let mut bar = div()
            .h(px(TITLEBAR_HEIGHT))
            .flex_shrink_0()
            .flex()
            .items_center()
            .bg(theme.muted())
            .text_color(foreground)
            .border_b_1()
            .border_color(theme.border())
            .child(
                div()
                    .w(px(36.0))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .window_control_area(WindowControlArea::Drag)
                    .child(gpui::img(Arc::clone(&APP_ICON)).size(px(18.0))),
            )
            .child(self.render_desktop_menu(cx));

        // Native caption hit testing supplies dragging, double-click maximize,
        // and drag-to-snap without competing mouse handlers.
        bar = bar.child(
            div()
                .id("window-title-drag")
                .flex_1()
                .min_w_0()
                .h_full()
                .px_4()
                .flex()
                .items_center()
                .justify_center()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .text_size(px(12.0))
                .text_color(foreground)
                .window_control_area(WindowControlArea::Drag)
                .child("Nexray — See through the network"),
        );
        if window.is_fullscreen() {
            return bar;
        }

        for (id, label, glyph, area) in [
            (
                "window-minimize",
                "Minimize",
                "\u{e921}",
                WindowControlArea::Min,
            ),
            (
                "window-maximize",
                if window.is_maximized() {
                    "Restore"
                } else {
                    "Maximize"
                },
                if window.is_maximized() {
                    "\u{e923}"
                } else {
                    "\u{e922}"
                },
                WindowControlArea::Max,
            ),
            (
                "window-close",
                "Close",
                "\u{e8bb}",
                WindowControlArea::Close,
            ),
        ] {
            let theme = Theme::global(cx);
            let hover_background = if area == WindowControlArea::Close {
                gpui::rgb(0xc42b1c).into()
            } else {
                theme.secondary()
            };
            let hover_foreground = if area == WindowControlArea::Close {
                gpui::white()
            } else {
                theme.foreground()
            };
            let ring = theme.ring();
            bar = bar.child(
                div()
                    .id(id)
                    .accessibility(AccessibilityProps::new(Role::Button).label(label))
                    .track_focus(&self.control_focus[id])
                    .w(px(46.0))
                    .h_full()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_family("Segoe MDL2 Assets")
                    .text_size(px(10.0))
                    .window_control_area(area)
                    .hover(move |style| style.bg(hover_background).text_color(hover_foreground))
                    .focus_visible(move |style| style.bg(ring.opacity(0.25)))
                    // Pointer actions are handled by Windows. Keyboard/accessibility
                    // clicks use the same operations and the existing close guard.
                    .on_click(cx.listener(move |this, event, window, cx| {
                        if !matches!(event, gpui::ClickEvent::Keyboard(_)) {
                            return;
                        }
                        match area {
                            WindowControlArea::Min => window.minimize_window(),
                            WindowControlArea::Max => window.zoom_window(),
                            WindowControlArea::Close => {
                                if this.request_window_close(window, cx) {
                                    window.remove_window();
                                }
                            }
                            WindowControlArea::Drag => {}
                        }
                        cx.stop_propagation();
                    }))
                    .child(glyph),
            );
        }
        bar
    }
}
