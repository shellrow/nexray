use std::{cell::Cell, path::PathBuf, process::ExitCode, rc::Rc};

use clap::{Parser, ValueHint};
use gpui::{
    AppContext as _, Bounds, Focusable as _, KeyBinding, Menu, MenuItem, SystemMenuType,
    WindowBounds, WindowOptions, point, px, size,
};
use nexray_ui::{
    ApplyDisplayFilter, ClearDisplayFilter, CloseWindow, ExportDisplayed, ExportSelected,
    FindPacketSummary, JumpToLatest, OpenCapture, QuitApplication, RefreshInterfaces, SaveCapture,
    SaveCaptureAs, ShowAbout, ShowConversations, ShowDiagnostics, ShowEndpoints, ShowFilterHelp,
    ShowPackets, ShowSettings, ShowStatistics, ToggleCapture,
};
use tracing::error;
use tracing_subscriber::EnvFilter;

fn initialize_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("nexray=info"));
    if tracing_subscriber::fmt()
        .with_env_filter(filter)
        .try_init()
        .is_err()
    {
        eprintln!("Nexray logging was already initialized");
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "nexray",
    version,
    about = "Native network analyzer — see through the network"
)]
struct Arguments {
    /// Capture file to open at startup.
    #[arg(value_parser = existing_capture_file, value_hint = ValueHint::FilePath)]
    capture_file: Option<PathBuf>,
    /// Interface name to select at startup.
    #[arg(long, conflicts_with = "capture_file", value_parser = non_empty_interface)]
    interface: Option<String>,
    /// Start live capture after launch.
    #[arg(long, conflicts_with = "capture_file")]
    capture: bool,
    /// Disable promiscuous capture mode.
    #[arg(long, conflicts_with = "capture_file")]
    no_promiscuous: bool,
}

fn existing_capture_file(value: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if !path.exists() {
        return Err(format!("capture file does not exist: {}", path.display()));
    }
    if !path.is_file() {
        return Err(format!("capture path is not a file: {}", path.display()));
    }
    Ok(path)
}

fn non_empty_interface(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        Err("interface name cannot be empty".to_owned())
    } else {
        Ok(value.to_owned())
    }
}

fn native_capture_path(urls: &[String]) -> Result<PathBuf, String> {
    if urls.len() != 1 {
        return Err("Open one capture file at a time".to_owned());
    }
    let path = url::Url::parse(&urls[0])
        .ok()
        .filter(|url| {
            url.scheme() == "file" && url.host_str().is_none_or(|host| host == "localhost")
        })
        .and_then(|url| url.to_file_path().ok())
        .ok_or_else(|| "Only local capture file URLs are supported".to_owned())?;
    if !path.is_file() {
        return Err("The requested capture file is unavailable".to_owned());
    }
    Ok(path)
}

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    initialize_tracing();
    let launch_options = nexray_ui::LaunchOptions {
        capture_file: arguments.capture_file,
        interface: arguments.interface,
        start_capture: arguments.capture,
        promiscuous: !arguments.no_promiscuous,
    };
    let application = gpui_platform::application();
    let (open_sender, open_receiver) = crossbeam_channel::bounded(8);
    application.on_open_urls(move |urls| {
        let request = native_capture_path(&urls);
        if open_sender.try_send(request).is_err() {
            error!("native file-open request queue is full or closed");
        }
    });
    let startup_failed = Rc::new(Cell::new(false));
    let window_failed = Rc::clone(&startup_failed);
    application.run(move |cx: &mut gpui::App| {
        guic::init(cx);
        // Nexray owns one window; do not leave an unreachable process after close.
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        #[cfg(not(target_os = "macos"))]
        bind_control_text_shortcuts(cx);
        #[cfg(not(target_os = "macos"))]
        cx.bind_keys([KeyBinding::new(
            "f10",
            nexray_ui::FocusApplicationMenu,
            None,
        )]);
        cx.bind_keys([
            KeyBinding::new("f1", ShowFilterHelp, None),
            KeyBinding::new("cmd-w", CloseWindow, None),
            KeyBinding::new("cmd-q", QuitApplication, None),
            KeyBinding::new("ctrl-q", QuitApplication, None),
            KeyBinding::new("ctrl-w", CloseWindow, None),
            KeyBinding::new("cmd-o", OpenCapture, None),
            KeyBinding::new("cmd-s", SaveCapture, None),
            KeyBinding::new("cmd-shift-s", SaveCaptureAs, None),
            KeyBinding::new("cmd-shift-e", ExportDisplayed, None),
            KeyBinding::new("cmd-enter", ToggleCapture, None),
            KeyBinding::new("cmd-r", RefreshInterfaces, None),
            KeyBinding::new("cmd-f", FindPacketSummary, None),
            KeyBinding::new("cmd-l", ApplyDisplayFilter, None),
            KeyBinding::new("cmd-shift-l", ClearDisplayFilter, None),
            KeyBinding::new("cmd-shift-j", JumpToLatest, None),
            KeyBinding::new("cmd-,", ShowSettings, None),
            KeyBinding::new("cmd-1", ShowPackets, None),
            KeyBinding::new("cmd-2", ShowConversations, None),
            KeyBinding::new("cmd-3", ShowEndpoints, None),
            KeyBinding::new("cmd-4", ShowStatistics, None),
            KeyBinding::new("ctrl-o", OpenCapture, None),
            KeyBinding::new("ctrl-s", SaveCapture, None),
            KeyBinding::new("ctrl-shift-s", SaveCaptureAs, None),
            KeyBinding::new("ctrl-shift-e", ExportDisplayed, None),
            KeyBinding::new("ctrl-enter", ToggleCapture, None),
            KeyBinding::new("ctrl-r", RefreshInterfaces, None),
            KeyBinding::new("ctrl-f", FindPacketSummary, None),
            KeyBinding::new("ctrl-l", ApplyDisplayFilter, None),
            KeyBinding::new("ctrl-shift-l", ClearDisplayFilter, None),
            KeyBinding::new("ctrl-shift-j", JumpToLatest, None),
            KeyBinding::new("ctrl-,", ShowSettings, None),
            KeyBinding::new("ctrl-1", ShowPackets, None),
            KeyBinding::new("ctrl-2", ShowConversations, None),
            KeyBinding::new("ctrl-3", ShowEndpoints, None),
            KeyBinding::new("ctrl-4", ShowStatistics, None),
        ]);
        cx.set_menus([
            Menu::new("Nexray").items([
                MenuItem::action("About Nexray", ShowAbout),
                MenuItem::action("Settings…", ShowSettings),
                MenuItem::separator(),
                MenuItem::os_submenu("Services", SystemMenuType::Services),
                MenuItem::separator(),
                MenuItem::action("Quit Nexray", QuitApplication),
            ]),
            Menu::new("File").items([
                MenuItem::action("Open Capture…", OpenCapture),
                MenuItem::separator(),
                MenuItem::action("Save Capture…", SaveCapture),
                MenuItem::action("Save Capture As…", SaveCaptureAs),
                MenuItem::action("Export Displayed Packets…", ExportDisplayed),
                MenuItem::action("Export Selected Packets…", ExportSelected),
                MenuItem::separator(),
                MenuItem::action("Close Window", CloseWindow),
            ]),
            Menu::new("Capture").items([
                MenuItem::action("Start or Stop Capture", ToggleCapture),
                MenuItem::action("Refresh Interfaces", RefreshInterfaces),
            ]),
            Menu::new("View").items([
                MenuItem::action("Find Packet Summary…", FindPacketSummary),
                MenuItem::separator(),
                MenuItem::action("Apply Display Filter", ApplyDisplayFilter),
                MenuItem::action("Clear Display Filter", ClearDisplayFilter),
                MenuItem::separator(),
                MenuItem::action("Jump to Latest Packet", JumpToLatest),
            ]),
            Menu::new("Analyze").items([
                MenuItem::action("Packets", ShowPackets),
                MenuItem::action("Conversations", ShowConversations),
                MenuItem::action("Endpoints", ShowEndpoints),
                MenuItem::action("Statistics", ShowStatistics),
            ]),
            Menu::new("Help").items([
                MenuItem::action("Display Filter Reference", ShowFilterHelp),
                MenuItem::action("Diagnostics", ShowDiagnostics),
                MenuItem::action("About Nexray", ShowAbout),
            ]),
        ]);
        let window_bounds = nexray_ui::saved_window_placement()
            .filter(|placement| {
                let title_origin =
                    point(px(placement.x as f32 + 80.0), px(placement.y as f32 + 20.0));
                cx.displays()
                    .iter()
                    .any(|display| display.bounds().contains(&title_origin))
            })
            .map_or_else(
                || Bounds::centered(None, size(px(1280.0), px(820.0)), cx),
                |placement| {
                    Bounds::new(
                        point(px(placement.x as f32), px(placement.y as f32)),
                        size(px(placement.width as f32), px(placement.height as f32)),
                    )
                },
            );
        let options = WindowOptions {
            #[cfg(target_os = "linux")]
            app_id: Some("com.foctal.nexray".into()),
            window_min_size: Some(size(px(900.0), px(600.0))),
            window_bounds: Some(WindowBounds::Windowed(window_bounds)),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some("Nexray — See through the network".into()),
                appears_transparent: cfg!(target_os = "windows"),
                ..Default::default()
            }),
            ..Default::default()
        };
        if let Err(open_error) = cx.open_window(options, |window, cx| {
            let view = cx.new(|cx| nexray_ui::NexrayRoot::new(launch_options, cx));
            window.focus(&view.focus_handle(cx), cx);
            view.update(cx, |root, cx| {
                root.listen_for_file_requests(open_receiver, window, cx)
            });
            let weak_view = view.downgrade();
            window.on_window_should_close(cx, move |window, cx| {
                weak_view
                    .update(cx, |view, cx| view.request_window_close(window, cx))
                    .unwrap_or(true)
            });
            cx.new(|cx| guic::core::Root::new(view, window, cx))
        }) {
            error!(%open_error, "failed to open Nexray window");
            window_failed.set(true);
            cx.quit();
        }
    });
    if startup_failed.get() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(not(target_os = "macos"))]
fn bind_control_text_shortcuts(cx: &mut gpui::App) {
    // Mirror Command bindings for GUIC controls on non-macOS platforms. Reuse the actions
    // and context predicates so clipboard operations stay inside text inputs.
    for key in ["a", "c", "v", "x"] {
        let source =
            gpui::Keystroke::parse(&format!("cmd-{key}")).expect("valid built-in text shortcut");
        let bindings = cx.all_bindings_for_input(&[source]);
        cx.bind_keys(bindings.into_iter().map(|binding| {
            gpui::KeyBinding::load(
                &format!("ctrl-{key}"),
                binding.action().boxed_clone(),
                binding.predicate(),
                false,
                None,
                &gpui::DummyKeyboardMapper,
            )
            .expect("valid built-in text shortcut")
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_open_accepts_escaped_local_files_and_rejects_remote_urls() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("capture with spaces.pcapng");
        std::fs::write(&path, []).expect("file");
        let url = url::Url::from_file_path(&path)
            .expect("file URL")
            .to_string();
        assert_eq!(
            native_capture_path(std::slice::from_ref(&url)).expect("local file"),
            path
        );
        assert!(native_capture_path(&["https://example.com/capture.pcap".to_owned()]).is_err());
        assert!(native_capture_path(&[url.clone(), url]).is_err());
    }

    #[test]
    fn live_options_conflict_with_capture_file() {
        let file = tempfile::NamedTempFile::new().expect("capture fixture");
        let path = file.path().to_string_lossy();
        for option in ["--capture", "--no-promiscuous", "--interface"] {
            let mut arguments = vec!["nexray", path.as_ref(), option];
            if option == "--interface" {
                arguments.push("en0");
            }
            assert!(Arguments::try_parse_from(arguments).is_err(), "{option}");
        }
    }

    #[test]
    fn capture_file_must_exist_and_interface_must_not_be_empty() {
        assert!(Arguments::try_parse_from(["nexray", "/definitely/missing/capture.pcap"]).is_err());
        assert!(Arguments::try_parse_from(["nexray", "--interface", " "]).is_err());
    }

    #[test]
    fn valid_live_and_file_launches_parse() {
        assert!(Arguments::try_parse_from(["nexray", "--capture", "--interface", "en0"]).is_ok());
        let file = tempfile::NamedTempFile::new().expect("capture fixture");
        assert!(Arguments::try_parse_from(["nexray", file.path().to_str().expect("path")]).is_ok());
    }
}
