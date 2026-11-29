//! Application shortcuts supplementing GUIC's standard input component.

pub(crate) fn init_key_bindings(cx: &mut gpui::App) {
    #[cfg(target_os = "macos")]
    {
        struct InputKeyBindingsInstalled;
        impl gpui::Global for InputKeyBindingsInstalled {}

        if !cx.has_global::<InputKeyBindingsInstalled>() {
            use guic::components::text_input::{End, Home};
            cx.bind_keys([
                gpui::KeyBinding::new("cmd-left", Home, Some("GuicTextInput")),
                gpui::KeyBinding::new("cmd-right", End, Some("GuicTextInput")),
            ]);
            cx.set_global(InputKeyBindingsInstalled);
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = cx;
}
