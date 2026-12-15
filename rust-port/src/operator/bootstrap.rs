// SPDX-License-Identifier: AGPL-3.0-or-later

use postgres::{Client, Transaction};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use super::{
    db::audit,
    secrets::{
        BOOTSTRAP_PREFIX, issued_secret, matches_digest, normalized_username, parse_digest,
        password_hash, valid_password,
    },
};

/// Run the local operator command. The generated token is written to a new private file.
pub fn run_cli(client: &mut Client, args: &[OsString]) -> io::Result<()> {
    match args {
        [action, output] if action == "issue" => issue(client, Path::new(output)),
        [action, username, token, password] if action == "consume" => {
            let username = username
                .to_str()
                .and_then(normalized_username)
                .ok_or_else(|| crate::invalid_data("invalid operator username"))?;
            consume(client, &username, Path::new(token), Path::new(password))
        }
        _ => Err(crate::invalid_data(
            "use issue <new-token-file> or consume <username> <token-file> <password-file>",
        )),
    }
}

fn issue(client: &mut Client, path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    check_private(parent, true)?;
    let mut tx = client.transaction().map_err(|_| database_error())?;
    let (_, active) = locked_token(&mut tx)?;
    if has_owner(&mut tx)? || active {
        audit(&mut tx, "bootstrap_issue_refused")?;
        tx.commit().map_err(|_| database_error())?;
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "a current bootstrap token or operator owner already exists",
        ));
    }

    let (token, digest) = issued_secret(BOOTSTRAP_PREFIX)?;
    let mut file = new_private_file(path)?;
    file.write_all(token.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    tx.execute(
        "UPDATE rusty_fluxer_operator_bootstrap
         SET token_digest = $1, expires_at = clock_timestamp() + INTERVAL '10 minutes' WHERE singleton",
        &[&digest.as_slice()],
    )
    .map_err(|_| database_error())?;
    audit(&mut tx, "bootstrap_issued")?;
    // Preserve the protected file if a network failure makes the commit outcome uncertain.
    tx.commit().map_err(|_| database_error())
}

fn consume(
    client: &mut Client,
    username: &str,
    token_path: &Path,
    password_path: &Path,
) -> io::Result<()> {
    let token = read_private_file(token_path, 128)?;
    let password = read_private_file(password_path, 1024)?;
    if !valid_password(&password) || password == token {
        return Err(crate::invalid_data(
            "use a separate operator password of 12 to 1024 UTF-8 bytes",
        ));
    }
    let provided = std::str::from_utf8(&token)
        .ok()
        .and_then(|token| parse_digest(token, BOOTSTRAP_PREFIX));
    let phc = if provided.is_some() {
        Some(password_hash(&password)?)
    } else {
        None
    };
    let mut tx = client.transaction().map_err(|_| database_error())?;
    let (expected, active) = locked_token(&mut tx)?;
    let valid = expected
        .as_deref()
        .zip(provided.as_ref())
        .is_some_and(|(expected, provided)| matches_digest(expected, provided));
    if active
        && valid
        && !has_owner(&mut tx)?
        && let Some(phc) = phc
    {
        tx.execute(
            "INSERT INTO rusty_fluxer_operator_owner (username, password_phc) VALUES ($1, $2)",
            &[&username, &phc],
        )
        .map_err(|_| database_error())?;
        tx.execute(
            "UPDATE rusty_fluxer_operator_bootstrap SET token_digest = NULL, expires_at = NULL WHERE singleton",
            &[],
        )
        .map_err(|_| database_error())?;
        audit(&mut tx, "bootstrap_consumed")?;
        return tx.commit().map_err(|_| database_error());
    }
    audit(&mut tx, "bootstrap_consume_refused")?;
    tx.commit().map_err(|_| database_error())?;
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "bootstrap token unavailable, expired, or already used",
    ))
}

fn locked_token(tx: &mut Transaction<'_>) -> io::Result<(Option<Vec<u8>>, bool)> {
    let row = tx
        .query_one(
            "SELECT token_digest, COALESCE(expires_at > clock_timestamp(), false)
         FROM rusty_fluxer_operator_bootstrap WHERE singleton FOR UPDATE",
            &[],
        )
        .map_err(|_| database_error())?;
    Ok((
        row.try_get(0).map_err(|_| database_error())?,
        row.try_get(1).map_err(|_| database_error())?,
    ))
}

fn has_owner(tx: &mut Transaction<'_>) -> io::Result<bool> {
    tx.query_one(
        "SELECT EXISTS (SELECT FROM rusty_fluxer_operator_owner WHERE singleton)",
        &[],
    )
    .and_then(|row| row.try_get(0))
    .map_err(|_| database_error())
}

fn database_error() -> io::Error {
    io::Error::other("operator bootstrap database operation failed")
}

pub(crate) fn new_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    check_private(path, false)?;
    Ok(file)
}

pub(crate) fn read_private_file(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    check_private(parent, true)?;
    check_private(path, false)?;
    let mut reader = File::open(path)?.take((maximum + 3) as u64);
    let metadata = reader.get_ref().metadata()?;
    if !metadata.is_file() {
        return Err(crate::invalid_data(
            "operator credential input must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        check_unix_permissions(&metadata)?;
    }
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.pop();
    }
    if bytes.len() > maximum {
        return Err(crate::invalid_data(
            "operator credential file exceeds its limit",
        ));
    }
    Ok(bytes)
}

pub(crate) fn check_private(path: &Path, directory: bool) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err(private_file_required());
    }
    #[cfg(unix)]
    {
        check_unix_permissions(&metadata)?;
    }
    #[cfg(windows)]
    check_windows_acl(path, &metadata)?;
    #[cfg(not(any(unix, windows)))]
    return Err(private_file_required());
    Ok(())
}

fn private_file_required() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "operator files and token output directory must be owner-private and use regular paths",
    )
}

#[cfg(unix)]
fn check_unix_permissions(metadata: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // POSIX geteuid reads process identity without taking any pointers or mutating state.
    let owner = unsafe { geteuid() };
    if metadata.uid() != owner || metadata.permissions().mode() & 0o077 != 0 {
        return Err(private_file_required());
    }
    Ok(())
}

#[cfg(windows)]
fn check_windows_acl(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
    use std::{
        os::windows::fs::MetadataExt as _,
        process::{Command, Stdio},
    };
    const REPARSE_POINT: u32 = 0x400;
    if metadata.file_attributes() & REPARSE_POINT != 0 {
        return Err(private_file_required());
    }
    let script = r#"
$ErrorActionPreference='Stop'
$type=[System.Security.Principal.SecurityIdentifier]
$owner=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$allowed=@($owner,'S-1-5-18','S-1-5-32-544','S-1-3-0')
$path=$env:RUSTY_OPERATOR_PRIVATE_PATH
if ([System.IO.Directory]::Exists($path)) {
  $acl=[System.IO.Directory]::GetAccessControl($path)
} else {
  $acl=[System.IO.File]::GetAccessControl($path)
}
if ($acl.GetOwner($type).Value -notin $allowed) { exit 1 }
foreach ($rule in $acl.GetAccessRules($true,$true,$type)) {
  if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) { exit 1 }
}
exit 0
"#;
    let system = std::env::var_os("SystemRoot").ok_or_else(private_file_required)?;
    let canonical = path.canonicalize()?;
    let canonical = canonical.to_str().ok_or_else(private_file_required)?;
    // Windows PowerShell 5.1 filesystem providers expect an ordinary local path.
    let canonical = canonical.strip_prefix(r"\\?\").unwrap_or(canonical);
    if !canonical
        .as_bytes()
        .get(1)
        .is_some_and(|byte| *byte == b':')
    {
        return Err(private_file_required());
    }
    let status =
        Command::new(Path::new(&system).join("System32/WindowsPowerShell/v1.0/powershell.exe"))
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .env("RUSTY_OPERATOR_PRIVATE_PATH", canonical)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| private_file_required())?;
    if !status.success() {
        return Err(private_file_required());
    }
    Ok(())
}
