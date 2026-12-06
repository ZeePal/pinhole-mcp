use anyhow::{bail, Context, Result};
use std::fs::{self, File, Metadata, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;

/// Generates a 256-bit CSPRNG ephemeral bearer token (64 lowercase hex characters).
pub fn generate_bearer_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("CSPRNG failure: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Performs a constant-time check of an HTTP `Authorization: Bearer <token>` header.
pub fn verify_bearer_header(header_value: Option<&str>, expected_token: &str) -> bool {
    let Some(raw) = header_value else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

/// Returns the current process's effective UID.
pub fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Verifies that a filesystem object is owned by the current UID (or root)
/// and is not group- or world-writable (`mode & 0o022 == 0`).
pub fn verify_owner_and_mode(path: &Path, meta: &Metadata) -> Result<()> {
    let uid = meta.uid();
    let euid = current_euid();
    if uid != euid && uid != 0 {
        bail!(
            "Security violation: '{}' is owned by uid {uid}, expected {euid} or root (0)",
            path.display()
        );
    }

    let mode = meta.mode();
    if mode & 0o022 != 0 {
        bail!(
            "Security violation: '{}' is group/world-writable (mode {:04o}); run `chmod go-w`",
            path.display(),
            mode & 0o7777
        );
    }
    Ok(())
}

/// Verifies that `path` itself is not a symlink and returns its `symlink_metadata`.
pub fn verify_not_symlink(path: &Path) -> Result<Metadata> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("Failed to stat '{}'", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "Security violation: '{}' must not be a symlink",
            path.display()
        );
    }
    Ok(meta)
}

/// Validates a profile directory: exists, not a symlink, is a directory, owned by current UID/root,
/// and not group/world-writable. Returns its canonicalized path.
pub fn verify_profile_dir(dir: &Path) -> Result<PathBuf> {
    let meta = verify_not_symlink(dir)?;
    if !meta.is_dir() {
        bail!("Profile path '{}' is not a directory", dir.display());
    }
    verify_owner_and_mode(dir, &meta)?;
    fs::canonicalize(dir).with_context(|| format!("Failed to canonicalize '{}'", dir.display()))
}

/// Validates a relative path inside a profile directory (no NUL, no `..`, no leading `/`).
pub fn validate_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        bail!("Relative path must not be empty");
    }
    if raw.contains('\0') {
        bail!("Relative path must not contain NUL bytes");
    }
    let path = Path::new(raw);
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir => {
                bail!("Security violation: relative path '{raw}' must not contain '..'")
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("Security violation: path '{raw}' must be relative to profile directory")
            }
            Component::CurDir => {}
        }
    }
    if normalized.as_os_str().is_empty() {
        bail!("Relative path '{raw}' resolves to profile root instead of a file");
    }
    Ok(normalized)
}

/// Verifies every intermediate directory and opens a regular file strictly inside `root_dir`
/// using `O_NOFOLLOW`. If `strict_perms` is true, also enforces ownership and `mode & 0o022 == 0`.
pub fn open_file_strictly_inside(
    root_dir: &Path,
    rel_path: &Path,
    strict_perms: bool,
) -> Result<(File, PathBuf)> {
    let canonical_root = fs::canonicalize(root_dir)
        .with_context(|| format!("Failed to canonicalize '{}'", root_dir.display()))?;

    verify_intermediate_dirs(root_dir, rel_path, strict_perms)?;

    let full_path = root_dir.join(rel_path);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&full_path)
        .with_context(|| {
            format!(
                "Failed to securely open '{}' (missing or symlink)",
                full_path.display()
            )
        })?;

    let meta = file
        .metadata()
        .with_context(|| format!("Failed to fstat '{}'", full_path.display()))?;
    if !meta.is_file() {
        bail!("'{}' is not a regular file", full_path.display());
    }
    if strict_perms {
        verify_owner_and_mode(&full_path, &meta)?;
    }

    let canonical_file = fs::canonicalize(&full_path)
        .with_context(|| format!("Failed to canonicalize '{}'", full_path.display()))?;
    if !canonical_file.starts_with(&canonical_root) || canonical_file == canonical_root {
        bail!(
            "Security violation: '{}' escapes profile directory '{}'",
            full_path.display(),
            root_dir.display()
        );
    }

    Ok((file, canonical_file))
}

fn verify_intermediate_dirs(root_dir: &Path, rel_path: &Path, strict_perms: bool) -> Result<()> {
    let Some(parent) = rel_path.parent() else {
        return Ok(());
    };
    let mut cursor = root_dir.to_path_buf();
    for comp in parent.components() {
        let Component::Normal(seg) = comp else {
            bail!(
                "Security violation: invalid path component in '{}'",
                rel_path.display()
            );
        };
        cursor.push(seg);
        let meta = verify_not_symlink(&cursor)?;
        if !meta.is_dir() {
            bail!("Expected directory at '{}'", cursor.display());
        }
        if strict_perms {
            verify_owner_and_mode(&cursor, &meta)?;
        }
    }
    Ok(())
}

/// Recursively verifies that `root` and every entry beneath it contain no symlinks.
pub fn reject_symlinks_in_tree(root: &Path) -> Result<()> {
    let meta = verify_not_symlink(root)?;
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(root)
        .with_context(|| format!("Failed to read directory '{}'", root.display()))?
    {
        let entry = entry?;
        reject_symlinks_in_tree(&entry.path())?;
    }
    Ok(())
}
