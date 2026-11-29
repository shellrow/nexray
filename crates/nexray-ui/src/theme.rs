use gpui::rgb;
use guic::tokens::{Theme, ThemeName};

pub(crate) fn night_theme() -> Theme {
    let mut theme = Theme::dark();
    theme.name = ThemeName::new("NexrayNight");

    // Keep neutral surfaces subtly cool without tinting the workspace blue.
    theme.color.background = rgb(0x0d0f12);
    theme.color.muted = rgb(0x191c21);
    theme.color.secondary = rgb(0x262a30);
    theme.color.border = rgb(0x343940);

    theme
}
