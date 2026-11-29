//! Native file dialogs with a fallback for capability-bearing Linux processes.

use std::path::{Path, PathBuf};

use gpui::{App, PathPromptOptions, Task};

pub(crate) fn open(cx: &mut App) -> Task<Result<Option<PathBuf>, String>> {
    let selection = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some("Open Capture".into()),
    });
    cx.background_executor().spawn(async move {
        let result = selection
            .await
            .map_err(|error| error.to_string())?
            .map(|paths| paths.and_then(|paths| paths.into_iter().next()))
            .map_err(|error| error.to_string());
        resolve(result, None)
    })
}

pub(crate) fn save(
    cx: &mut App,
    directory: &Path,
    name: &str,
) -> Task<Result<Option<PathBuf>, String>> {
    let selection = cx.prompt_for_new_path(directory, Some(name));
    let suggested = directory.join(name);
    cx.background_executor().spawn(async move {
        let result = selection
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string());
        resolve(result, Some(suggested))
    })
}

fn resolve(
    result: Result<Option<PathBuf>, String>,
    suggested: Option<PathBuf>,
) -> Result<Option<PathBuf>, String> {
    #[cfg(target_os = "linux")]
    if let Err(error) = &result
        && error.contains("Portal operation not allowed")
    {
        // File capabilities make /proc/self/root inaccessible to the portal.
        // A separate, unprivileged native chooser avoids weakening that policy.
        let mut command = std::process::Command::new("/usr/bin/zenity");
        command
            .arg("--file-selection")
            .arg("--title=Nexray — Select Capture File")
            .env("GTK_USE_PORTAL", "0");
        if let Some(path) = suggested {
            command
                .args(["--save", "--confirm-overwrite", "--filename"])
                .arg(path);
        }
        let output = command.output().map_err(|source| {
            format!("The desktop portal denied file selection. Install zenity for the native dialog fallback: {source}")
        })?;
        return parse_output(output.status.code(), output.stdout);
    }
    let _ = suggested;
    result
}

#[cfg(target_os = "linux")]
fn parse_output(code: Option<i32>, mut bytes: Vec<u8>) -> Result<Option<PathBuf>, String> {
    use std::os::unix::ffi::OsStringExt as _;
    match code {
        Some(1) => Ok(None),
        Some(0) => {
            // Remove the protocol terminator only; whitespace can belong to a path.
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            if bytes.is_empty() {
                return Err("The native file chooser returned an empty path".to_owned());
            }
            let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
            if !path.is_absolute() {
                return Err("The native file chooser returned a relative path".to_owned());
            }
            Ok(Some(path))
        }
        _ => Err("The native file chooser failed; try opening or saving again".to_owned()),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn chooser_preserves_unicode_spaces_and_embedded_newlines() {
        let path = "/tmp/\u{30ad}\u{30e3}\u{30d7}\u{30c1}\u{30e3} with\nnewline.pcapng ";
        assert_eq!(
            parse_output(Some(0), format!("{path}\n").into_bytes()).expect("path"),
            Some(PathBuf::from(path))
        );
    }

    #[test]
    fn chooser_distinguishes_cancellation_and_failure() {
        assert_eq!(parse_output(Some(1), vec![]).expect("cancel"), None);
        assert!(parse_output(Some(0), vec![]).is_err());
        assert!(parse_output(Some(0), b"relative.pcap\n".to_vec()).is_err());
        assert!(parse_output(Some(2), vec![]).is_err());
        assert!(parse_output(None, vec![]).is_err());
    }
}
