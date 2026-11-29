use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}
#[derive(Subcommand)]
enum Task {
    Check,
    /// Build and stage an unsigned artifact for manual signing and packaging.
    Package {
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value = "dist")]
        output: PathBuf,
    },
}

fn main() -> Result<()> {
    std::env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))?;
    match Cli::parse().command {
        Task::Check => {
            run("fmt", &["--all", "--", "--check"])?;

            run("test", &["--locked", "--workspace", "--all-features"])?;
            run(
                "clippy",
                &[
                    "--locked",
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                ],
            )?;
            run(
                "check",
                &[
                    "--locked",
                    "--manifest-path",
                    "benchmarks/Cargo.toml",
                    "--all-targets",
                ],
            )?;
            run(
                "check",
                &["--locked", "--manifest-path", "fuzz/Cargo.toml", "--bins"],
            )?;
            for scenario in ["small", "large", "empty", "churn", "analysis"] {
                run(
                    "run",
                    &[
                        "--locked",
                        "--manifest-path",
                        "benchmarks/Cargo.toml",
                        "--bin",
                        "memory",
                        "--",
                        scenario,
                    ],
                )?;
            }
            let status = Command::new("cargo")
                .env("RUSTDOCFLAGS", "-D warnings")
                .args([
                    "doc",
                    "--locked",
                    "--workspace",
                    "--all-features",
                    "--no-deps",
                ])
                .status()?;
            if !status.success() {
                anyhow::bail!("documentation validation failed");
            }
        }
        Task::Package { target, output } => package(target.as_deref(), &output)?,
    }
    Ok(())
}

fn package(target: Option<&str>, output: &Path) -> Result<()> {
    let mut command = Command::new("cargo");
    command.args([
        "build",
        "--locked",
        "--release",
        "--package",
        "nexray",
        "--bin",
        "nexray",
        "--message-format=json-render-diagnostics",
    ]);
    if let Some(target) = target {
        command.args(["--target", target]);
    }
    let build = command
        .output()
        .context("failed to build release artifact")?;
    eprint!("{}", String::from_utf8_lossy(&build.stderr));
    if !build.status.success() {
        anyhow::bail!("release build failed");
    }
    // Cargo reports the actual executable, honoring target-dir and build.target.
    // Guessing target/release could stage a stale binary from an earlier build.
    let source = built_executable(&build.stdout)?;
    let target_name = match target {
        Some(target) => target.to_owned(),
        None => {
            let metadata = Command::new("cargo")
                .args(["metadata", "--locked", "--format-version=1", "--no-deps"])
                .output()?;
            if !metadata.status.success() {
                anyhow::bail!("failed to resolve Cargo target directory");
            }
            let metadata: serde_json::Value = serde_json::from_slice(&metadata.stdout)?;
            let directory = metadata["target_directory"]
                .as_str()
                .context("missing target directory")?;
            let relative = source
                .strip_prefix(directory)
                .context("artifact is outside target directory")?;
            let mut parts = relative.components();
            let first = parts
                .next()
                .context("missing artifact directory")?
                .as_os_str();
            if first == "release" {
                host_target()?
            } else {
                first.to_string_lossy().into_owned()
            }
        }
    };
    let executable_name = source.file_name().context("artifact has no file name")?;
    let destination = output.join(&target_name);
    fs::create_dir_all(&destination)
        .with_context(|| format!("failed to create {}", destination.display()))?;
    fs::copy(&source, destination.join(executable_name))
        .with_context(|| format!("failed to stage {}", source.display()))?;
    stage_project_license(Path::new("."), &destination)?;
    fs::copy("README.md", destination.join("README.md")).context("failed to stage README.md")?;
    if target_name.contains("apple-darwin") {
        let contents = destination.join("Nexray.app/Contents");
        fs::create_dir_all(contents.join("MacOS"))?;
        fs::copy(&source, contents.join("MacOS/nexray"))?;
        let plist = include_str!("../../packaging/macos/Info.plist.in")
            .replace("@VERSION@", env!("CARGO_PKG_VERSION"));
        fs::write(contents.join("Info.plist"), plist)?;
        stage_project_license(Path::new("."), &contents.join("Resources"))?;
    } else if target_name.contains("linux") {
        fs::copy("packaging/icons/nexray.png", destination.join("nexray.png"))?;
        fs::copy(
            "packaging/linux/com.foctal.nexray.desktop",
            destination.join("com.foctal.nexray.desktop"),
        )?;
        fs::copy(
            "packaging/linux/nexray-mime.xml",
            destination.join("nexray-mime.xml"),
        )?;
    } else if target_name.contains("windows") {
        fs::copy(
            "packaging/windows/register-file-types.ps1",
            destination.join("register-file-types.ps1"),
        )?;
    }
    println!("Staged unsigned artifact at {}", destination.display());
    Ok(())
}

fn stage_project_license(root: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    fs::copy(root.join("LICENSE"), destination.join("LICENSE"))
        .context("failed to stage LICENSE")?;
    Ok(())
}

fn built_executable(messages: &[u8]) -> Result<PathBuf> {
    for line in messages.split(|byte| *byte == b'\n') {
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        if value["reason"] == "compiler-artifact"
            && value["target"]["name"] == "nexray"
            && value["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
            && let Some(path) = value["executable"].as_str()
        {
            return Ok(PathBuf::from(path));
        }
    }
    anyhow::bail!("Cargo did not report the Nexray executable")
}

fn host_target() -> Result<String> {
    let output = Command::new("rustc")
        .arg("-vV")
        .output()
        .context("failed to query rustc host target")?;
    if !output.status.success() {
        anyhow::bail!("rustc host target query failed");
    }
    String::from_utf8(output.stdout)
        .context("rustc returned non-UTF-8 version information")?
        .lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::to_owned))
        .context("rustc host target was not reported")
}

fn run(subcommand: &str, arguments: &[&str]) -> Result<()> {
    let status = Command::new("cargo")
        .arg(subcommand)
        .args(arguments)
        .status()
        .with_context(|| format!("failed to run cargo {subcommand}"))?;
    if !status.success() {
        anyhow::bail!("cargo {subcommand} failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_preserves_project_license_and_rejects_missing_license() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("source");
        let destination = root.path().join("Nexray.app/Contents/Resources");
        fs::create_dir_all(&source)?;
        let text = "Project license";
        fs::write(source.join("LICENSE"), text)?;
        stage_project_license(&source, &destination)?;
        assert_eq!(fs::read_to_string(destination.join("LICENSE"))?, text);
        fs::remove_file(source.join("LICENSE"))?;
        assert!(stage_project_license(&source, &destination).is_err());
        Ok(())
    }

    #[test]
    fn staging_uses_cargos_artifact_path_and_rejects_missing_binary() {
        let messages = br#"{"reason":"compiler-artifact","target":{"name":"dependency","kind":["bin"]},"executable":"wrong"}
{"reason":"compiler-artifact","target":{"name":"nexray","kind":["bin"]},"executable":"custom target/release/nexray"}
{"reason":"build-finished","success":true}"#;
        assert_eq!(
            built_executable(messages).expect("binary"),
            PathBuf::from("custom target/release/nexray")
        );
        assert!(built_executable(br#"{"reason":"build-finished","success":true}"#).is_err());
    }
}
