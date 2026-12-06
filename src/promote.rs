use crate::cli::PromoteArgs;
use crate::manifest::{load_and_validate_manifest, LoadedManifest, MANIFEST_FILENAME};
use crate::security::{reject_symlinks_in_tree, validate_relative_path};
use crate::workspace::{
    default_profile_name, profile_dir_for, resolve_git_root_or_pwd, validate_profile_name,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Runs the `pinhole-mcp promote` subcommand.
pub fn promote_command(args: PromoteArgs) -> Result<ExitCode> {
    let base_dir = resolve_git_root_or_pwd()?;
    let src = args.src.unwrap_or_else(|| base_dir.join(".pinhole"));
    let profile = match args.profile {
        Some(p) => {
            validate_profile_name(&p)?;
            p
        }
        None => default_profile_name(&base_dir)?,
    };
    let dest = match args.dest {
        Some(d) => d,
        None => profile_dir_for(&profile)?,
    };

    let loaded = validate_promote_paths(&src, &dest)?;

    let empty_temp = if !dest.exists() {
        Some(create_empty_diff_dir()?)
    } else {
        None
    };
    let diff_left = empty_temp.as_deref().unwrap_or(&dest);

    run_git_diff(diff_left, &src)?;
    if args.gui {
        run_meld(diff_left, &src)?;
    }

    if !confirm_promote(&src, &dest)? {
        eprintln!("Aborted; no files were modified.");
        cleanup_temp_dir(empty_temp.as_deref());
        return Ok(ExitCode::SUCCESS);
    }

    cleanup_temp_dir(empty_temp.as_deref());

    let removed = sync_pinhole_dir(&src, &dest, &loaded)?;
    for path in removed {
        eprintln!("Removed stale entry: {}", path.display());
    }
    eprintln!("Promoted '{}' -> '{}'", src.display(), dest.display());
    Ok(ExitCode::SUCCESS)
}

/// Validates `--src` and `--dest` before diffing:
/// rejects any symlinks in either tree and validates `src/manifest.yaml` + referenced scripts.
pub fn validate_promote_paths(src: &Path, dest: &Path) -> Result<LoadedManifest> {
    if !src.exists() {
        bail!(
            "Source pinhole directory '{}' does not exist",
            src.display()
        );
    }
    reject_symlinks_in_tree(src)
        .with_context(|| format!("Symlink check failed in source '{}'", src.display()))?;
    if !src.is_dir() {
        bail!("Source path '{}' is not a directory", src.display());
    }

    if dest.exists() || fs::symlink_metadata(dest).is_ok() {
        reject_symlinks_in_tree(dest)
            .with_context(|| format!("Symlink check failed in destination '{}'", dest.display()))?;
        if !dest.is_dir() {
            bail!(
                "Destination path '{}' exists and is not a directory",
                dest.display()
            );
        }
    }

    load_and_validate_manifest(src, false)
        .with_context(|| format!("Validation failed for '{}'", src.display()))
}

/// Cleanly syncs validated files from `src` into `dest` (no symlinks, `0755` for scripts/dirs,
/// `0644` for `manifest.yaml` and non-script files), removing stale entries in `dest`.
/// Returns the list of removed stale paths.
pub fn sync_pinhole_dir(src: &Path, dest: &Path, loaded: &LoadedManifest) -> Result<Vec<PathBuf>> {
    reject_symlinks_in_tree(src)?;
    if fs::symlink_metadata(dest).is_ok() {
        reject_symlinks_in_tree(dest)?;
    }

    fs::create_dir_all(dest)
        .with_context(|| format!("Failed to create destination '{}'", dest.display()))?;
    fs::set_permissions(dest, Permissions::from_mode(0o755))?;

    let script_rel_paths = collect_script_rel_paths(loaded)?;
    let mut src_rel_entries = BTreeSet::new();

    copy_tree(src, src, dest, &script_rel_paths, &mut src_rel_entries)?;
    let mut removed = Vec::new();
    prune_stale(dest, dest, &src_rel_entries, &mut removed)?;
    Ok(removed)
}

fn collect_script_rel_paths(loaded: &LoadedManifest) -> Result<BTreeSet<PathBuf>> {
    let mut set = BTreeSet::new();
    for tool in loaded.manifest.tools.values() {
        set.insert(validate_relative_path(&tool.script)?);
    }
    Ok(set)
}

fn copy_tree(
    src_root: &Path,
    current: &Path,
    dest_root: &Path,
    script_rel_paths: &BTreeSet<PathBuf>,
    seen: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    for entry in
        fs::read_dir(current).with_context(|| format!("Failed reading '{}'", current.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            bail!(
                "Security violation: symlink '{}' found during sync",
                path.display()
            );
        }

        let rel = path.strip_prefix(src_root)?.to_path_buf();
        seen.insert(rel.clone());
        let target = dest_root.join(&rel);

        if meta.is_dir() {
            fs::create_dir_all(&target)?;
            fs::set_permissions(&target, Permissions::from_mode(0o755))?;
            copy_tree(src_root, &path, dest_root, script_rel_paths, seen)?;
        } else if meta.is_file() {
            fs::copy(&path, &target).with_context(|| {
                format!(
                    "Failed copying '{}' to '{}'",
                    path.display(),
                    target.display()
                )
            })?;
            let mode = target_file_mode(&rel, script_rel_paths, meta.permissions().mode());
            fs::set_permissions(&target, Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

fn target_file_mode(rel: &Path, script_rel_paths: &BTreeSet<PathBuf>, src_mode: u32) -> u32 {
    if rel == Path::new(MANIFEST_FILENAME) {
        return 0o644;
    }
    if script_rel_paths.contains(rel) || (src_mode & 0o111 != 0) {
        return 0o755;
    }
    0o644
}

fn prune_stale(
    dest_root: &Path,
    current: &Path,
    expected: &BTreeSet<PathBuf>,
    removed: &mut Vec<PathBuf>,
) -> Result<()> {
    for entry in
        fs::read_dir(current).with_context(|| format!("Failed reading '{}'", current.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(dest_root)?.to_path_buf();
        let meta = fs::symlink_metadata(&path)?;

        if !expected.contains(&rel) {
            if meta.is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
            removed.push(path);
        } else if meta.is_dir() {
            prune_stale(dest_root, &path, expected, removed)?;
        }
    }
    Ok(())
}

fn run_git_diff(left: &Path, right: &Path) -> Result<()> {
    let status = Command::new("git")
        .args(["diff", "--no-index", "--"])
        .arg(left)
        .arg(right)
        .status()
        .context("Failed to launch `git diff --no-index`")?;

    // git diff --no-index returns 0 (identical) or 1 (differences found); >1 indicates error.
    match status.code() {
        Some(0) | Some(1) => Ok(()),
        other => bail!("`git diff --no-index` failed with exit status {other:?}"),
    }
}

fn run_meld(left: &Path, right: &Path) -> Result<()> {
    let status = Command::new("meld")
        .arg(left)
        .arg(right)
        .status()
        .context("Failed to launch `meld` (is meld installed?)")?;
    if !status.success() {
        bail!("`meld` exited with non-zero status: {status}");
    }
    Ok(())
}

fn confirm_promote(src: &Path, dest: &Path) -> Result<bool> {
    eprint!(
        "Promote '{}' -> '{}'? [y/N] ",
        src.display(),
        dest.display()
    );
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let answer = input.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

fn create_empty_diff_dir() -> Result<PathBuf> {
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
    let suffix: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("pinhole-mcp-empty-{suffix}"));
    fs::create_dir(&dir)?;
    Ok(dir)
}

fn cleanup_temp_dir(dir: Option<&Path>) {
    if let Some(d) = dir {
        let _ = fs::remove_dir_all(d);
    }
}
