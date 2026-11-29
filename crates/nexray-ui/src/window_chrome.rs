//! Client decorations are needed when the compositor does not supply a title bar.

use super::*;
use gpui::{Decorations, MouseButton};

pub(super) fn needs_titlebar(decorations: Decorations, fullscreen: bool) -> bool {
    !fullscreen && matches!(decorations, Decorations::Client { .. })
}

impl NexrayRoot {
    pub(super) fn render_window_titlebar(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let controls = window.window_controls();
        let maximized = window.is_maximized();
        // Only the title area initiates moves; controls are siblings, not children.
        let title = div()
            .id("window-title-drag")
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .items_center()
            .overflow_hidden()
            .child("Nexray — See through the network")
            .on_mouse_down(MouseButton::Left, move |event, window, cx| {
                if event.click_count == 2 && controls.maximize {
                    window.zoom_window();
                } else {
                    window.start_window_move();
                }
                cx.stop_propagation();
            })
            .on_mouse_down(MouseButton::Right, move |event, window, cx| {
                if controls.window_menu {
                    window.show_window_menu(event.position);
                }
                cx.stop_propagation();
            });
        div()
            .h(px(32.0))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_1()
            .child(title)
            .when(controls.minimize, |bar| {
                bar.child(
                    Button::new("Minimize")
                        .id("window-minimize")
                        .size(ComponentSize::Small)
                        .secondary()
                        .focusable(self.control_focus["window-minimize"].clone())
                        .on_click(|_, window, _| window.minimize_window()),
                )
            })
            .when(controls.maximize, |bar| {
                bar.child(
                    Button::new(if maximized { "Restore" } else { "Maximize" })
                        .id("window-maximize")
                        .size(ComponentSize::Small)
                        .secondary()
                        .focusable(self.control_focus["window-maximize"].clone())
                        .on_click(|_, window, _| window.zoom_window()),
                )
            })
            .child(
                Button::new("Close")
                    .id("window-close")
                    .size(ComponentSize::Small)
                    .secondary()
                    .focusable(self.control_focus["window-close"].clone())
                    .on_click(cx.listener(|this, _, window, cx| {
                        if this.request_window_close(window, cx) {
                            window.remove_window();
                        }
                    })),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_tracks_negotiated_decorations_and_fullscreen() {
        let client = Decorations::Client {
            tiling: Default::default(),
        };
        assert!(needs_titlebar(client, false));
        assert!(!needs_titlebar(client, true));
        assert!(!needs_titlebar(Decorations::Server, false));
        assert!(!needs_titlebar(Decorations::Server, true));
    }
}
