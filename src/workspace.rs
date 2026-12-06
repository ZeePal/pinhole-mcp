use anyhow::{bail, Context, Result};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resolves the workspace directory matching `agentwrap`:
/// `--workspace` if given, else `git -C "$PWD" rev-parse --show-toplevel`, else `$PWD`,
/// then canonicalizes the resulting path.
pub fn resolve_workspace(explicit: Option<&Path>) -> Result<PathBuf> {
    let raw = match explicit {
        Some(dir) => dir.to_path_buf(),
        None => resolve_git_root_or_pwd()?,
    };
    std::fs::canonicalize(&raw)
        .with_context(|| format!("Failed to canonicalize workspace path '{}'", raw.display()))
}

/// Resolves `<git-root>` for `$PWD`, falling back to `$PWD` if not inside a git worktree.
pub fn resolve_git_root_or_pwd() -> Result<PathBuf> {
    let pwd = env::current_dir().context("Failed to read current working directory")?;
    let output = Command::new("git")
        .arg("-C")
        .arg(&pwd)
        .args(["rev-parse", "--show-toplevel"])
        .output();

    if let Ok(out) = output {
        if out.status.success() {
            let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed));
            }
        }
    }
    Ok(pwd)
}

/// Derives the default profile name from a directory's basename.
pub fn default_profile_name(workspace: &Path) -> Result<String> {
    let name = workspace
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .with_context(|| format!("Cannot derive profile name from '{}'", workspace.display()))?;
    validate_profile_name(name)?;
    Ok(name.to_string())
}

/// Ensures a profile name is a single safe path segment without traversal or NUL bytes.
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        bail!("Invalid profile name '{name}': must be a non-empty single path segment");
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        bail!("Invalid profile name '{name}': must not contain path separators or NUL bytes");
    }
    Ok(())
}

/// Returns the host `$HOME` directory.
pub fn host_home_dir() -> Result<PathBuf> {
    let home = env::var_os("HOME").context("HOME environment variable is not set")?;
    if home.is_empty() {
        bail!("HOME environment variable is empty");
    }
    Ok(PathBuf::from(home))
}

/// Returns `~/.config/ZeePal/pinhole-mcp/<profile>/`.
pub fn profile_dir_for(profile: &str) -> Result<PathBuf> {
    validate_profile_name(profile)?;
    let home = host_home_dir()?;
    Ok(home
        .join(".config")
        .join("ZeePal")
        .join("pinhole-mcp")
        .join(profile))
}

/// Expands a leading `~/` (or exact `~`) against the provided `home` directory.
pub fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// Verifies that `workspace` (already canonicalized) matches `allow_prefixes`
/// when `required` is true or `allow_prefixes` is non-empty.
pub fn verify_workspace_allowed(
    workspace: &Path,
    required: bool,
    allow_prefixes: &[String],
    home: &Path,
) -> Result<()> {
    if !required && allow_prefixes.is_empty() {
        return Ok(());
    }
    if allow_prefixes.is_empty() {
        bail!(
            "Workspace verification is required by manifest, but workspace.allow_prefixes is empty"
        );
    }

    for raw_prefix in allow_prefixes {
        let expanded = expand_tilde(raw_prefix, home);
        let prefix = std::fs::canonicalize(&expanded).unwrap_or(expanded);
        if workspace.starts_with(&prefix) {
            return Ok(());
        }
    }

    bail!(
        "Workspace '{}' is not allowed by manifest workspace.allow_prefixes ({:?})",
        workspace.display(),
        allow_prefixes
    )
}
