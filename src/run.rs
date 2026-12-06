use crate::cli::RunArgs;
use crate::manifest::load_and_validate_manifest;
use crate::mcp::McpContext;
use crate::security::{generate_bearer_token, verify_profile_dir};
use crate::server::{bind_in_port_range, build_router, parse_port_range, ServerState};
use crate::workspace::{
    default_profile_name, host_home_dir, profile_dir_for, resolve_workspace, validate_profile_name,
    verify_workspace_allowed,
};
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::io::{self, ErrorKind};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::sync::{broadcast, oneshot};

/// Runs the `pinhole-mcp run` subcommand and returns the child process's exit code.
pub async fn run_command(args: RunArgs) -> Result<ExitCode> {
    let workspace = resolve_workspace(args.workspace.as_deref())?;
    let profile = match args.profile {
        Some(p) => {
            validate_profile_name(&p)?;
            p
        }
        None => default_profile_name(&workspace)?,
    };

    let profile_dir = profile_dir_for(&profile)?;
    match std::fs::symlink_metadata(&profile_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // Zero overhead fast path: profile dir does not exist, exec <cmd...> directly.
            return exec_direct(&args.cmd);
        }
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "Failed to inspect profile directory '{}'",
                    profile_dir.display()
                )
            });
        }
        Ok(_) => {}
    }

    let canonical_profile_dir = verify_profile_dir(&profile_dir)?;
    let loaded = load_and_validate_manifest(&canonical_profile_dir, true)?;

    let home = host_home_dir()?;
    verify_workspace_allowed(
        &workspace,
        loaded.manifest.workspace.required,
        &loaded.manifest.workspace.allow_prefixes,
        &home,
    )?;

    let bind_ip: IpAddr = args
        .bind
        .parse()
        .with_context(|| format!("Invalid --bind IP address '{}'", args.bind))?;
    let (port_start, port_end) = parse_port_range(&args.port_range)?;
    let (listener, bound_addr) = bind_in_port_range(bind_ip, port_start, port_end).await?;

    let token = generate_bearer_token()?;
    let mcp_url = format!("http://{bound_addr}/mcp");

    let mcp_ctx = Arc::new(McpContext::new(loaded, workspace, profile, home));
    let (notify_tx, _) = broadcast::channel::<()>(16);

    let state = ServerState {
        mcp: mcp_ctx.clone(),
        token: Arc::new(token.clone()),
        notify_tx: notify_tx.clone(),
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let watcher_handle = spawn_inotify_watcher(&canonical_profile_dir, mcp_ctx, notify_tx)?;

    let router = build_router(state);
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let child_exit = spawn_and_wait_child(&args.cmd, &mcp_url, &token).await;

    watcher_handle.abort();
    let _ = shutdown_tx.send(());
    let _ = server_handle.await;

    child_exit
}

/// Watches `profile_dir` via Linux `inotify` (zero idle CPU) for `manifest.yaml` updates.
/// Watches the directory rather than the file inode so atomic renames and replacements are caught.
fn spawn_inotify_watcher(
    profile_dir: &Path,
    mcp: Arc<McpContext>,
    notify_tx: broadcast::Sender<()>,
) -> Result<tokio::task::JoinHandle<()>> {
    let owned_fd = open_inotify_dir_watch(profile_dir)?;
    // SAFETY: owned_fd is a valid, exclusively owned non-blocking inotify fd that stays open for AsyncFd's lifetime.
    let async_fd = unsafe { AsyncFd::register(owned_fd) }
        .context("Failed to register inotify fd with tokio")?;

    Ok(tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(mut guard) = async_fd.readable().await {
            if !drain_inotify_events(async_fd.get_ref().as_raw_fd(), &mut buf) {
                guard.clear_ready();
                continue;
            }
            guard.clear_ready();

            let mcp_ref = mcp.clone();
            let changed = tokio::task::spawn_blocking(move || mcp_ref.reload_if_changed())
                .await
                .unwrap_or(false);
            if changed {
                let _ = notify_tx.send(());
            }
        }
    }))
}

fn open_inotify_dir_watch(profile_dir: &Path) -> Result<OwnedFd> {
    // SAFETY: inotify_init1 with valid flags has no memory safety preconditions.
    let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error()).context("inotify_init1 failed");
    }
    // SAFETY: raw_fd is a newly created valid file descriptor owned by this function.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let c_path = CString::new(profile_dir.as_os_str().as_bytes())
        .context("Profile directory path contains interior NUL byte")?;
    let mask = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_ATTRIB;

    // SAFETY: owned_fd is valid and c_path is a valid NUL-terminated string.
    let wd = unsafe { libc::inotify_add_watch(owned_fd.as_raw_fd(), c_path.as_ptr(), mask) };
    if wd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("inotify_add_watch failed for '{}'", profile_dir.display()));
    }
    Ok(owned_fd)
}

/// Drains all pending inotify events from `fd`. Returns `true` if at least one event was read.
fn drain_inotify_events(fd: i32, buf: &mut [u8]) -> bool {
    let mut got_event = false;
    loop {
        // SAFETY: fd is a valid non-blocking inotify fd and buf is valid writable memory.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            got_event = true;
            continue;
        }
        break;
    }
    got_event
}

fn exec_direct(cmd: &[String]) -> Result<ExitCode> {
    let (program, rest) = cmd.split_first().context("No command provided after --")?;
    let err = std::process::Command::new(program).args(rest).exec();
    bail!("Failed to exec '{program}': {err}")
}

async fn spawn_and_wait_child(cmd: &[String], mcp_url: &str, token: &str) -> Result<ExitCode> {
    let (program, rest) = cmd.split_first().context("No command provided after --")?;
    let status = tokio::process::Command::new(program)
        .args(rest)
        .env("ZP_PINHOLE_MCP_URL", mcp_url)
        .env("ZP_PINHOLE_MCP_TOKEN", token)
        .status()
        .await
        .with_context(|| format!("Failed to spawn child command '{program}'"))?;

    Ok(exit_status_to_code(status))
}

fn exit_status_to_code(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        return ExitCode::from((code & 0xff) as u8);
    }
    if let Some(sig) = status.signal() {
        return ExitCode::from(((128 + sig) & 0xff) as u8);
    }
    ExitCode::FAILURE
}
